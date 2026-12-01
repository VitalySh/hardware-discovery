//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modSetupAPI = windows.NewLazySystemDLL("setupapi.dll")

	procSetupDiGetClassDevsW             = modSetupAPI.NewProc("SetupDiGetClassDevsW")
	procSetupDiEnumDeviceInfo            = modSetupAPI.NewProc("SetupDiEnumDeviceInfo")
	procSetupDiGetDeviceRegistryPropW    = modSetupAPI.NewProc("SetupDiGetDeviceRegistryPropertyW")
	procSetupDiGetDeviceInstanceIdW      = modSetupAPI.NewProc("SetupDiGetDeviceInstanceIdW")
	procSetupDiDestroyDeviceInfoList     = modSetupAPI.NewProc("SetupDiDestroyDeviceInfoList")
	procGetLogicalDriveStringsW          = modKernel32.NewProc("GetLogicalDriveStringsW")
	procGetVolumeInformationW            = modKernel32.NewProc("GetVolumeInformationW")
	procGetDiskFreeSpaceExW              = modKernel32.NewProc("GetDiskFreeSpaceExW")
)

const (
	digcfPresent         = 0x00000002
	digcfAllClasses      = 0x00000004
	spdrpDeviceDesc      = 0x00000000
	spdrpHardwareID      = 0x00000001
	spdrpCompatibleIDs   = 0x00000002
	spdrpService         = 0x00000004
	spdrpMfg             = 0x0000000B
	spdrpFriendlyName    = 0x0000000C
	spdrpBusNumber       = 0x00000015
	spdrpAddress         = 0x0000001C

	ioctlDiskGetLengthInfo        = 0x0007405C
	ioctlStorageQueryProperty     = 0x002D1400
	ioctlVolumeGetDiskExtents     = 0x00560000
	storageDeviceProperty         = 0
	storageDeviceSeekPenaltyProp  = 7
	propertyStandardQuery         = 0
)

type spDevinfoData struct {
	CbSize    uint32
	ClassGuid windows.GUID
	DevInst   uint32
	Reserved  uintptr
}

type storagePropertyQuery struct {
	PropertyID           uint32
	QueryType            uint32
	AdditionalParameters [1]byte
	_                    [3]byte
}

type storageDeviceDescriptor struct {
	Version               uint32
	Size                  uint32
	DeviceType            byte
	DeviceTypeModifier    byte
	RemovableMedia        byte
	CommandQueueing       byte
	VendorIDOffset        uint32
	ProductIDOffset       uint32
	ProductRevisionOffset uint32
	SerialNumberOffset    uint32
	BusType               uint32
	RawPropertiesLength   uint32
	RawDeviceProperties   [1]byte
	_                     [3]byte
}

type deviceSeekPenaltyDescriptor struct {
	Version           uint32
	Size              uint32
	IncursSeekPenalty byte
	_                 [3]byte
}

type diskExtent struct {
	DiskNumber     uint32
	_              uint32
	StartingOffset int64
	ExtentLength   int64
}

type volumeDiskExtents struct {
	NumberOfDiskExtents uint32
	_                   uint32
	Extents             [1]diskExtent
}

// Compile-time ABI size assertions verified across windows/amd64 and windows/arm64 builds.
var (
	_ [32]byte = [unsafe.Sizeof(spDevinfoData{})]byte{}
	_ [12]byte = [unsafe.Sizeof(storagePropertyQuery{})]byte{}
	_ [40]byte = [unsafe.Sizeof(storageDeviceDescriptor{})]byte{}
	_ [12]byte = [unsafe.Sizeof(deviceSeekPenaltyDescriptor{})]byte{}
	_ [24]byte = [unsafe.Sizeof(diskExtent{})]byte{}
	_ [32]byte = [unsafe.Sizeof(volumeDiskExtents{})]byte{}
)

type windowsPCILink struct {
	Slot   string
	Driver string
}

func collectWindowsPCIDevices() ([]PCIDevice, []GPUInfo, map[string]windowsPCILink) {
	enumPtr, err := windows.UTF16PtrFromString("PCI")
	if err != nil {
		return nil, nil, nil
	}
	hDevInfo, _, _ := procSetupDiGetClassDevsW.Call(0, uintptr(unsafe.Pointer(enumPtr)), 0, digcfPresent|digcfAllClasses)
	if hDevInfo == 0 || hDevInfo == uintptr(windows.InvalidHandle) {
		return nil, nil, nil
	}
	defer procSetupDiDestroyDeviceInfoList.Call(hDevInfo)

	var devs []PCIDevice
	var gpus []GPUInfo
	pciByInstance := make(map[string]windowsPCILink)

	for idx := uint32(0); ; idx++ {
		var devData spDevinfoData
		devData.CbSize = uint32(unsafe.Sizeof(devData))
		ok, _, _ := procSetupDiEnumDeviceInfo.Call(hDevInfo, uintptr(idx), uintptr(unsafe.Pointer(&devData)))
		if ok == 0 {
			break
		}

		hwids := getSetupAPIMultiString(hDevInfo, &devData, spdrpHardwareID)
		compatIDs := getSetupAPIMultiString(hDevInfo, &devData, spdrpCompatibleIDs)
		ven, dev, sven, sdev, rev, cls6 := parseWindowsPCIHardwareIDs(hwids, compatIDs)
		if ven == "" || dev == "" {
			continue
		}

		busNum, hasBus := getSetupAPIUint32(hDevInfo, &devData, spdrpBusNumber)
		addr, hasAddr := getSetupAPIUint32(hDevInfo, &devData, spdrpAddress)
		slot := ""
		if hasBus && hasAddr {
			slot = formatWindowsPCISlot(busNum, addr)
		}
		name := getSetupAPIString(hDevInfo, &devData, spdrpFriendlyName)
		if name == "" {
			name = getSetupAPIString(hDevInfo, &devData, spdrpDeviceDesc)
		}
		driver := getSetupAPIString(hDevInfo, &devData, spdrpService)

		if instID := getSetupAPIDeviceInstanceID(hDevInfo, &devData); instID != "" {
			pciByInstance[strings.ToUpper(instID)] = windowsPCILink{
				Slot:   slot,
				Driver: driver,
			}
		}

		pciDev := PCIDevice{
			Slot:           slot,
			Name:           name,
			Class:          cls6,
			VendorID:       ven,
			DeviceID:       dev,
			SubsysVendorID: sven,
			SubsysDeviceID: sdev,
			Revision:       rev,
			Driver:         driver,
		}
		devs = append(devs, pciDev)

		if len(cls6) >= 2 && cls6[:2] == "03" {
			gpus = append(gpus, GPUInfo{
				Name:    name,
				Model:   name,
				PCIAddr: slot,
			})
		}
	}
	return devs, gpus, pciByInstance
}

func getSetupAPIDeviceInstanceID(hDevInfo uintptr, devData *spDevinfoData) string {
	var buf [512]uint16
	var reqSize uint32
	ok, _, _ := procSetupDiGetDeviceInstanceIdW.Call(
		hDevInfo, uintptr(unsafe.Pointer(devData)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&reqSize)),
	)
	if ok == 0 {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(buf[:]))
}

func collectWindowsUSBDevices() []USBDevice {
	enumPtr, err := windows.UTF16PtrFromString("USB")
	if err != nil {
		return nil
	}
	hDevInfo, _, _ := procSetupDiGetClassDevsW.Call(0, uintptr(unsafe.Pointer(enumPtr)), 0, digcfPresent|digcfAllClasses)
	if hDevInfo == 0 || hDevInfo == uintptr(windows.InvalidHandle) {
		return nil
	}
	defer procSetupDiDestroyDeviceInfoList.Call(hDevInfo)

	var devs []USBDevice
	for idx := uint32(0); ; idx++ {
		var devData spDevinfoData
		devData.CbSize = uint32(unsafe.Sizeof(devData))
		ok, _, _ := procSetupDiEnumDeviceInfo.Call(hDevInfo, uintptr(idx), uintptr(unsafe.Pointer(&devData)))
		if ok == 0 {
			break
		}
		hwids := getSetupAPIMultiString(hDevInfo, &devData, spdrpHardwareID)
		vid, pid := parseWindowsUSBHardwareIDs(hwids)
		if vid == "" || pid == "" {
			continue
		}
		product := getSetupAPIString(hDevInfo, &devData, spdrpFriendlyName)
		if product == "" {
			product = getSetupAPIString(hDevInfo, &devData, spdrpDeviceDesc)
		}
		devs = append(devs, USBDevice{
			VendorID:     vid,
			ProductID:    pid,
			Manufacturer: getSetupAPIString(hDevInfo, &devData, spdrpMfg),
			Product:      product,
		})
	}
	return devs
}

func getSetupAPIString(hDevInfo uintptr, devData *spDevinfoData, prop uint32) string {
	var buf [512]uint16
	var reqSize uint32
	ok, _, _ := procSetupDiGetDeviceRegistryPropW.Call(
		hDevInfo, uintptr(unsafe.Pointer(devData)), uintptr(prop),
		0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&reqSize)),
	)
	if ok == 0 {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(buf[:]))
}

func getSetupAPIMultiString(hDevInfo uintptr, devData *spDevinfoData, prop uint32) []string {
	var buf [2048]uint16
	var reqSize uint32
	ok, _, _ := procSetupDiGetDeviceRegistryPropW.Call(
		hDevInfo, uintptr(unsafe.Pointer(devData)), uintptr(prop),
		0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&reqSize)),
	)
	if ok == 0 || reqSize < 2 {
		return nil
	}
	n := int(reqSize / 2)
	if n > len(buf) {
		n = len(buf)
	}
	var out []string
	start := 0
	for i := 0; i < n; i++ {
		if buf[i] == 0 {
			if i == start {
				break
			}
			out = append(out, windows.UTF16ToString(buf[start:i]))
			start = i + 1
		}
	}
	return out
}

func getSetupAPIUint32(hDevInfo uintptr, devData *spDevinfoData, prop uint32) (uint32, bool) {
	var val uint32
	var reqSize uint32
	ok, _, _ := procSetupDiGetDeviceRegistryPropW.Call(
		hDevInfo, uintptr(unsafe.Pointer(devData)), uintptr(prop),
		0, uintptr(unsafe.Pointer(&val)), 4, uintptr(unsafe.Pointer(&reqSize)),
	)
	return val, ok != 0
}

func collectWindowsMounts() []MountInfo {
	var buf [512]uint16
	n, _, _ := procGetLogicalDriveStringsW.Call(uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])))
	if n == 0 || int(n) > len(buf) {
		return nil
	}

	var mounts []MountInfo
	start := 0
	for i := 0; i < int(n); i++ {
		if buf[i] != 0 {
			continue
		}
		if i == start {
			break
		}
		root := windows.UTF16ToString(buf[start:i])
		start = i + 1

		rootPtr, err := windows.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		var fsName [64]uint16
		var avail, total, free uint64
		_, _, _ = procGetVolumeInformationW.Call(
			uintptr(unsafe.Pointer(rootPtr)), 0, 0, 0, 0, 0,
			uintptr(unsafe.Pointer(&fsName[0])), uintptr(len(fsName)),
		)
		r1, _, _ := procGetDiskFreeSpaceExW.Call(
			uintptr(unsafe.Pointer(rootPtr)),
			uintptr(unsafe.Pointer(&avail)),
			uintptr(unsafe.Pointer(&total)),
			uintptr(unsafe.Pointer(&free)),
		)
		if r1 == 0 && total == 0 {
			continue
		}
		mounts = append(mounts, MountInfo{
			Device:     strings.TrimRight(root, `\`),
			MountPoint: root,
			FSType:     strings.ToLower(windows.UTF16ToString(fsName[:])),
			TotalBytes: total,
			FreeBytes:  free,
			AvailBytes: avail,
		})
	}
	return mounts
}

func detectWindowsBootDiskNum() (uint32, bool) {
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	pathPtr, err := windows.UTF16PtrFromString(`\\.\` + strings.TrimRight(sysDrive, `\`))
	if err != nil {
		return 0, false
	}
	h, err := windows.CreateFile(pathPtr, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)

	var ext volumeDiskExtents
	var bytesRet uint32
	if err := windows.DeviceIoControl(h, ioctlVolumeGetDiskExtents, nil, 0, (*byte)(unsafe.Pointer(&ext)), uint32(unsafe.Sizeof(ext)), &bytesRet, nil); err != nil {
		return 0, false
	}
	if ext.NumberOfDiskExtents == 0 {
		return 0, false
	}
	return ext.Extents[0].DiskNumber, true
}

func collectWindowsBlockDevices(_ []MountInfo) []BlockDevice {
	bootNum, hasBootNum := detectWindowsBootDiskNum()
	var devs []BlockDevice

	for i := uint32(0); i < 32; i++ {
		devPath := fmt.Sprintf(`\\.\PhysicalDrive%d`, i)
		pathPtr, err := windows.UTF16PtrFromString(devPath)
		if err != nil {
			continue
		}
		// Open with GENERIC_READ first (required by IOCTL_DISK_GET_LENGTH_INFO); fall back to 0 when unprivileged.
		h, err := windows.CreateFile(pathPtr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			h, err = windows.CreateFile(pathPtr, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
			if err != nil {
				continue
			}
		}

		blk := BlockDevice{
			Name:         fmt.Sprintf("PhysicalDrive%d", i),
			Path:         devPath,
			IsBootDevice: hasBootNum && bootNum == i,
		}

		// Disk size via IOCTL_DISK_GET_LENGTH_INFO.
		var lenBuf [8]byte
		var bytesRet uint32
		if err := windows.DeviceIoControl(h, ioctlDiskGetLengthInfo, nil, 0, &lenBuf[0], 8, &bytesRet, nil); err == nil {
			blk.SizeBytes = binary.LittleEndian.Uint64(lenBuf[:])
		}

		// Storage device descriptor (Vendor, Model, Rev, Serial, BusType, Removable).
		query := storagePropertyQuery{PropertyID: storageDeviceProperty, QueryType: propertyStandardQuery}
		var descBuf [1024]byte
		if err := windows.DeviceIoControl(h, ioctlStorageQueryProperty,
			(*byte)(unsafe.Pointer(&query)), uint32(unsafe.Sizeof(query)),
			&descBuf[0], uint32(len(descBuf)), &bytesRet, nil,
		); err == nil && bytesRet >= uint32(unsafe.Sizeof(storageDeviceDescriptor{})) {
			desc := (*storageDeviceDescriptor)(unsafe.Pointer(&descBuf[0]))
			blk.Removable = desc.RemovableMedia != 0
			blk.Transport = windowsBusTypeToTransport(desc.BusType)
			blk.IsVirtual = blk.Transport == "virtual"
			blk.Vendor = cStringAt(descBuf[:bytesRet], desc.VendorIDOffset)
			blk.Model = cStringAt(descBuf[:bytesRet], desc.ProductIDOffset)
			blk.Rev = cStringAt(descBuf[:bytesRet], desc.ProductRevisionOffset)
			blk.Serial = cStringAt(descBuf[:bytesRet], desc.SerialNumberOffset)
		}

		// Seek penalty (HDD vs SSD/NVMe).
		seekQ := storagePropertyQuery{PropertyID: storageDeviceSeekPenaltyProp, QueryType: propertyStandardQuery}
		var seekDesc deviceSeekPenaltyDescriptor
		if err := windows.DeviceIoControl(h, ioctlStorageQueryProperty,
			(*byte)(unsafe.Pointer(&seekQ)), uint32(unsafe.Sizeof(seekQ)),
			(*byte)(unsafe.Pointer(&seekDesc)), uint32(unsafe.Sizeof(seekDesc)), &bytesRet, nil,
		); err == nil {
			blk.Rotational = seekDesc.IncursSeekPenalty != 0
		}

		windows.CloseHandle(h)

		// Best-effort raw partition/FS probe via shared disk_probe.go (gracefully degrades if unprivileged).
		partTable, diskGUID, wholeFS, parts, ok := probeDiskLayout(devPath, 512)
		if ok {
			blk.PartitionTable = partTable
			blk.DiskGUID = diskGUID
			blk.Filesystem = wholeFS
			blk.Partitions = parts
			blk.IsEmpty = (partTable == "none" && wholeFS == "" && len(parts) == 0)
		} else {
			blk.PartitionTable = "unknown"
		}

		devs = append(devs, blk)
	}
	return devs
}

func cStringAt(buf []byte, off uint32) string {
	if off == 0 || int(off) >= len(buf) {
		return ""
	}
	sub := buf[off:]
	if idx := bytes.IndexByte(sub, 0); idx >= 0 {
		sub = sub[:idx]
	}
	return strings.TrimSpace(string(sub))
}
