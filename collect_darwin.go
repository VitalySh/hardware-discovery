//go:build darwin

package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	mntNowait                 = 2   // MNT_NOWAIT from <sys/mount.h>
	kIORegistryIterateRecurse = 1   // kIORegistryIterateRecursively
	kCFPropertyListXMLFormat  = 100 // kCFPropertyListXMLFormat_v1_0
)

type iokitEntry struct {
	Name     string `json:"name"`
	Class    string `json:"class"`
	PlistXML string `json:"plist_xml"`
}

type darwinMediaNode struct {
	BSDName   string
	Whole     bool
	Leaf      bool
	Size      uint64
	BlockSize uint64
	Content   string
	UUID      string
	Writable  bool
	Removable bool
	Ejectable bool
	PartID    int
	BaseOff   uint64
}

type darwinStorageMeta struct {
	Name         string
	Vendor       string
	Model        string
	Rev          string
	Serial       string
	Interconnect string
	MediumType   string // "Solid State" / "Rotational"
}

func populatePlatformManifest(m *Manifest) *platformArtifacts {
	if os.Geteuid() == 0 {
		m.PrivilegeLevel = "elevated"
	} else {
		m.PrivilegeLevel = "unprivileged"
	}

	m.Kernel = sysctlString("kern.version")
	isVM := false
	if v, ok := sysctlUint32("kern.hv_vmm_present"); ok && v == 1 {
		isVM = true
	}
	m.System = SystemInfo{
		Vendor:       "Apple Inc.",
		Product:      sysctlString("hw.model"),
		BoardName:    sysctlString("hw.targettype"),
		OSVersion:    sysctlString("kern.osproductversion") + " (" + sysctlString("kern.osversion") + ")",
		BIOSVersion:  sysctlString("kern.osrelease"),
		BootMode:     "uefi",
		UEFI:         true,
		AppleSilicon: runtime.GOARCH == "arm64",
		IsVM:         isVM,
	}
	m.CPU = collectDarwinCPU()
	if mem, ok := sysctlUint64("hw.memsize"); ok {
		m.MemoryBytes = mem
	}
	m.Mounts = collectDarwinMounts()
	m.NICs = collectDarwinNICs()

	artifacts := &platformArtifacts{}
	// Walk full IOKit IOService & IODeviceTree registries via purego (zero CGO, zero exec).
	if err := collectDarwinIOKit(m, artifacts); err != nil {
		m.Warnings = append(m.Warnings, "iokit: "+err.Error())
	}
	m.Network = collectDarwinNetworkContext(m.NICs)
	return artifacts
}

func archivePlatformBundle(tw *tar.Writer, addBytes func(string, []byte) error, manifest *Manifest, artifacts *platformArtifacts) {
	if data, err := json.MarshalIndent(collectDarwinSysctlRaw(), "", "  "); err == nil {
		_ = addBytes("raw/darwin_sysctl.json", data)
	}
	if len(manifest.Mounts) > 0 {
		if data, err := json.MarshalIndent(manifest.Mounts, "", "  "); err == nil {
			_ = addBytes("raw/darwin_mounts.json", data)
		}
	}
	if artifacts != nil {
		if len(artifacts.darwinServiceGZ) > 0 && artifacts.darwinServiceSize > 0 {
			if err := addGzippedToTar(tw, "raw/iokit/IOService.ndjson", artifacts.darwinServiceGZ, artifacts.darwinServiceSize); err != nil {
				manifest.Warnings = append(manifest.Warnings, "archive IOService.ndjson: "+err.Error())
			}
		}
		if len(artifacts.darwinDevTreeGZ) > 0 && artifacts.darwinDevTreeSize > 0 {
			if err := addGzippedToTar(tw, "raw/iokit/IODeviceTree.ndjson", artifacts.darwinDevTreeGZ, artifacts.darwinDevTreeSize); err != nil {
				manifest.Warnings = append(manifest.Warnings, "archive IODeviceTree.ndjson: "+err.Error())
			}
		}
	}
}

func addGzippedToTar(tw *tar.Writer, name string, gzData []byte, rawSize int64) error {
	zr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return err
	}
	defer zr.Close()

	if err := tw.WriteHeader(&tar.Header{
		Name:    name,
		Mode:    0o644,
		Size:    rawSize,
		ModTime: time.Now().UTC(),
	}); err != nil {
		return err
	}
	_, err = io.Copy(tw, zr)
	return err
}

// --- Pure-Go IOKit + CoreFoundation Registry Walker ---

type iokitAPI struct {
	createIterator func(mainPort uint32, plane string, options uint32, iter *uint32) int32
	iteratorNext   func(iter uint32) uint32
	objectRelease  func(obj uint32) int32
	getName        func(entry uint32, name *byte) int32
	getClass       func(obj uint32, className *byte) int32
	getParent      func(entry uint32, plane string, parent *uint32) int32
	createCFProps  func(entry uint32, props *uintptr, allocator uintptr, options uint32) int32

	plistCreateData func(allocator, plist uintptr, format int64, options uint64, errOut *uintptr) uintptr
	cfDataGetLen    func(data uintptr) int64
	cfDataGetPtr    func(data uintptr) unsafe.Pointer
	cfRelease       func(cf uintptr)
}

func loadIOKit() (*iokitAPI, error) {
	ioLib, err := purego.Dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", purego.RTLD_LAZY)
	if err != nil {
		return nil, err
	}
	cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY)
	if err != nil {
		return nil, err
	}

	api := &iokitAPI{}
	purego.RegisterLibFunc(&api.createIterator, ioLib, "IORegistryCreateIterator")
	purego.RegisterLibFunc(&api.iteratorNext, ioLib, "IOIteratorNext")
	purego.RegisterLibFunc(&api.objectRelease, ioLib, "IOObjectRelease")
	purego.RegisterLibFunc(&api.getName, ioLib, "IORegistryEntryGetName")
	purego.RegisterLibFunc(&api.getClass, ioLib, "IOObjectGetClass")
	purego.RegisterLibFunc(&api.getParent, ioLib, "IORegistryEntryGetParentEntry")
	purego.RegisterLibFunc(&api.createCFProps, ioLib, "IORegistryEntryCreateCFProperties")

	purego.RegisterLibFunc(&api.plistCreateData, cfLib, "CFPropertyListCreateData")
	purego.RegisterLibFunc(&api.cfDataGetLen, cfLib, "CFDataGetLength")
	purego.RegisterLibFunc(&api.cfDataGetPtr, cfLib, "CFDataGetBytePtr")
	purego.RegisterLibFunc(&api.cfRelease, cfLib, "CFRelease")
	return api, nil
}

type darwinNICMeta struct {
	Driver    string
	PCIAddr   string
	SpeedMbps int
	LinkType  string
}

func collectDarwinIOKit(m *Manifest, artifacts *platformArtifacts) error {
	api, err := loadIOKit()
	if err != nil {
		return err
	}

	var mediaNodes []darwinMediaNode
	metaByBSD := make(map[string]darwinStorageMeta)
	nicMetaByBSD := make(map[string]darwinNICMeta)

	artifacts.darwinServiceGZ, artifacts.darwinServiceSize = walkIOKitPlane(api, "IOService", func(entry uint32, name, class string, xmlBytes []byte) {
		switch {
		case class == "IOMedia":
			kv := parseTopLevelPlist(xmlBytes)
			bsd := kv["BSD Name"]
			if bsd == "" {
				return
			}
			sz, _ := strconv.ParseUint(kv["Size"], 10, 64)
			bs, _ := strconv.ParseUint(kv["Preferred Block Size"], 10, 64)
			pid, _ := strconv.Atoi(kv["Partition ID"])
			baseOff, _ := strconv.ParseUint(kv["Base"], 10, 64)
			whole := kv["Whole"] == "true"
			mediaNodes = append(mediaNodes, darwinMediaNode{
				BSDName:   bsd,
				Whole:     whole,
				Leaf:      kv["Leaf"] == "true",
				Size:      sz,
				BlockSize: bs,
				Content:   kv["Content"],
				UUID:      kv["UUID"],
				Writable:  kv["Writable"] == "true",
				Removable: kv["Removable"] == "true",
				Ejectable: kv["Ejectable"] == "true",
				PartID:    pid,
				BaseOff:   baseOff,
			})
			if whole {
				if sm, ok := findParentStorageMeta(api, entry); ok {
					metaByBSD[bsd] = sm
				}
			}
		case class == "IOEthernetInterface" || class == "IONetworkInterface" || strings.Contains(class, "WiFiInterface"):
			kv := parseTopLevelPlist(xmlBytes)
			bsd := kv["BSD Name"]
			if bsd != "" {
				if nm, ok := findParentNICMeta(api, entry, class); ok {
					nicMetaByBSD[bsd] = nm
				}
			}
		default:
			extractIOKitIntoManifest(m, name, class, xmlBytes)
		}
	})

	// Enrich collected NICs with IOKit PCIAddr, Driver, SpeedMbps, and LinkType.
	for i := range m.NICs {
		if nm, ok := nicMetaByBSD[m.NICs[i].Name]; ok {
			if nm.Driver != "" {
				m.NICs[i].Driver = nm.Driver
			}
			if nm.PCIAddr != "" {
				m.NICs[i].PCIAddr = nm.PCIAddr
			}
			if nm.SpeedMbps > 0 {
				m.NICs[i].SpeedMbps = nm.SpeedMbps
			}
			if nm.LinkType != "" {
				m.NICs[i].LinkType = nm.LinkType
			}
		}
	}

	assembleDarwinBlockDevices(m, mediaNodes, metaByBSD)

	artifacts.darwinDevTreeGZ, artifacts.darwinDevTreeSize = walkIOKitPlane(api, "IODeviceTree", func(_ uint32, name, _ string, xmlBytes []byte) {
		if name == "product" || name == "chosen" || name == "cpus" || name == "rom" {
			extractDeviceTreeIntoManifest(m, name, xmlBytes)
		}
	})
	return nil
}

func findParentNICMeta(api *iokitAPI, startEntry uint32, ifaceClass string) (darwinNICMeta, bool) {
	cur := startEntry
	owned := false
	defer func() {
		if owned && cur != 0 {
			api.objectRelease(cur)
		}
	}()

	var out darwinNICMeta
	if strings.Contains(ifaceClass, "WiFi") {
		out.LinkType = "wifi"
	} else {
		out.LinkType = "ethernet"
	}

	var classBuf [128]byte
	for hop := 0; hop < 12; hop++ {
		var parent uint32
		if kr := api.getParent(cur, "IOService", &parent); kr != 0 || parent == 0 {
			break
		}
		if owned {
			api.objectRelease(cur)
		}
		cur = parent
		owned = true

		classBuf = [128]byte{}
		_ = api.getClass(cur, &classBuf[0])
		class := cString(classBuf[:])

		if out.Driver == "" && (strings.Contains(class, "Controller") || strings.Contains(class, "Ethernet") || strings.Contains(class, "WiFi") || strings.Contains(class, "NIC")) {
			out.Driver = class
			if strings.Contains(class, "WiFi") || strings.Contains(class, "80211") || strings.Contains(class, "AirPort") {
				out.LinkType = "wifi"
			}
			if xmlBytes := readEntryPlistXML(api, cur); len(xmlBytes) > 0 {
				kv := parseTopLevelPlist(xmlBytes)
				if spd, err := strconv.ParseUint(kv["IOLinkSpeed"], 10, 64); err == nil && spd >= 1_000_000 {
					out.SpeedMbps = int(spd / 1_000_000)
				}
			}
		}
		if class == "IOPCIDevice" {
			if xmlBytes := readEntryPlistXML(api, cur); len(xmlBytes) > 0 {
				kv := parseTopLevelPlist(xmlBytes)
				if dbg := kv["pcidebug"]; dbg != "" {
					out.PCIAddr = normalizePCISlot(dbg)
				}
			}
			break
		}
	}
	return out, out.Driver != "" || out.PCIAddr != "" || out.SpeedMbps > 0
}

// findParentStorageMeta walks up to 16 hops on the IOService plane from an IOMedia entry
// to locate its owning IOBlockStorageDevice (e.g., IOMedia -> IOBlockStorageDriver -> IOBlockStorageDevice),
// releasing every intermediate Mach port handle.
func findParentStorageMeta(api *iokitAPI, startEntry uint32) (darwinStorageMeta, bool) {
	cur := startEntry
	owned := false
	defer func() {
		if owned && cur != 0 {
			api.objectRelease(cur)
		}
	}()

	var classBuf, nameBuf [128]byte
	for hop := 0; hop < 16; hop++ {
		var parent uint32
		if kr := api.getParent(cur, "IOService", &parent); kr != 0 || parent == 0 {
			return darwinStorageMeta{}, false
		}
		if owned {
			api.objectRelease(cur)
		}
		cur = parent
		owned = true

		classBuf = [128]byte{}
		_ = api.getClass(cur, &classBuf[0])
		class := cString(classBuf[:])
		if class == "IOBlockStorageDevice" || strings.Contains(class, "BlockStorageDevice") {
			nameBuf = [128]byte{}
			_ = api.getName(cur, &nameBuf[0])
			name := cString(nameBuf[:])
			xmlBytes := readEntryPlistXML(api, cur)
			if len(xmlBytes) == 0 {
				return darwinStorageMeta{}, false
			}
			kv := parseTopLevelPlist(xmlBytes)
			return darwinStorageMeta{
				Name:         name,
				Vendor:       kv["Vendor Name"],
				Model:        firstNonEmpty(kv["Product Name"], name),
				Rev:          kv["Product Revision Level"],
				Serial:       kv["Serial Number"],
				Interconnect: kv["Physical Interconnect"],
				MediumType:   kv["Medium Type"],
			}, true
		}
	}
	return darwinStorageMeta{}, false
}

func readEntryPlistXML(api *iokitAPI, entry uint32) []byte {
	var props uintptr
	if kr := api.createCFProps(entry, &props, 0, 0); kr != 0 || props == 0 {
		return nil
	}
	defer api.cfRelease(props)

	dataRef := api.plistCreateData(0, props, kCFPropertyListXMLFormat, 0, nil)
	if dataRef == 0 {
		return nil
	}
	defer api.cfRelease(dataRef)

	n := api.cfDataGetLen(dataRef)
	ptr := api.cfDataGetPtr(dataRef)
	if n <= 0 || ptr == nil {
		return nil
	}
	return append([]byte(nil), unsafe.Slice((*byte)(ptr), int(n))...)
}

func walkIOKitPlane(api *iokitAPI, plane string, onEntry func(entry uint32, name, class string, plistXML []byte)) ([]byte, int64) {
	var iter uint32
	if kr := api.createIterator(0, plane, kIORegistryIterateRecurse, &iter); kr != 0 || iter == 0 {
		return nil, 0
	}
	defer api.objectRelease(iter)

	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	var rawSize int64
	var nameBuf, classBuf [128]byte

	for {
		entry := api.iteratorNext(iter)
		if entry == 0 {
			break
		}

		nameBuf = [128]byte{}
		classBuf = [128]byte{}
		_ = api.getName(entry, &nameBuf[0])
		_ = api.getClass(entry, &classBuf[0])
		name := cString(nameBuf[:])
		class := cString(classBuf[:])

		if xmlCopy := readEntryPlistXML(api, entry); len(xmlCopy) > 0 {
			if onEntry != nil {
				onEntry(entry, name, class, xmlCopy)
			}
			if line, err := json.Marshal(iokitEntry{Name: name, Class: class, PlistXML: string(xmlCopy)}); err == nil {
				n1, _ := zw.Write(line)
				n2, _ := zw.Write([]byte{'\n'})
				rawSize += int64(n1 + n2)
			}
		}
		api.objectRelease(entry)
	}
	if err := zw.Close(); err != nil {
		return nil, 0
	}
	return gzBuf.Bytes(), rawSize
}

func extractIOKitIntoManifest(m *Manifest, name, class string, xmlBytes []byte) {
	switch {
	case class == "IOPlatformExpertDevice":
		kv := parseTopLevelPlist(xmlBytes)
		if v := kv["IOPlatformUUID"]; v != "" {
			m.System.UUID = v
		}
		if v := kv["IOPlatformSerialNumber"]; v != "" {
			m.System.Serial = v
		}
		if v := kv["model"]; v != "" && m.System.Product == "" {
			m.System.Product = v
		}
		if v := kv["board-id"]; v != "" {
			m.System.BoardName = v
		}
		if v := kv["manufacturer"]; v != "" {
			m.System.Vendor = v
		}

	case class == "IOUSBHostDevice" || class == "AppleUSBDevice":
		kv := parseTopLevelPlist(xmlBytes)
		vid := formatHexID(kv["idVendor"])
		pid := formatHexID(kv["idProduct"])
		if vid == "" && pid == "" {
			return
		}
		m.USBDevices = append(m.USBDevices, USBDevice{
			BusPath:      kv["locationID"],
			VendorID:     vid,
			ProductID:    pid,
			DeviceClass:  kv["bDeviceClass"],
			SpeedMbps:    kv["Device Speed"],
			Manufacturer: kv["USB Vendor Name"],
			Product:      firstNonEmpty(kv["USB Product Name"], name),
			Serial:       kv["USB Serial Number"],
		})

	case class == "IOPCIDevice":
		kv, rawData := parseTopLevelPlistAll(xmlBytes)
		m.PCIDevices = append(m.PCIDevices, PCIDevice{
			Slot:           firstNonEmpty(kv["pcidebug"], name),
			Name:           name,
			VendorID:       pciHexField(kv, rawData, "vendor-id", 4),
			DeviceID:       pciHexField(kv, rawData, "device-id", 4),
			SubsysVendorID: pciHexField(kv, rawData, "subsystem-vendor-id", 4),
			SubsysDeviceID: pciHexField(kv, rawData, "subsystem-id", 4),
			Revision:       pciHexField(kv, rawData, "revision-id", 2),
			Class:          pciHexField(kv, rawData, "class-code", 6),
		})

	case strings.Contains(class, "NVMeController"):
		kv := parseTopLevelPlist(xmlBytes)
		m.NVMeCtrls = append(m.NVMeCtrls, NVMeCtrl{
			Name:        name,
			Model:       kv["Model Number"],
			Serial:      kv["Serial Number"],
			FirmwareRev: kv["Firmware Revision"],
			Transport:   "nvme",
		})

	case strings.Contains(class, "AGXAccelerator") || class == "IOAccelerator":
		kv := parseTopLevelPlist(xmlBytes)
		cores, _ := strconv.Atoi(kv["gpu-core-count"])
		m.GPUs = append(m.GPUs, GPUInfo{
			Name:      name,
			Model:     firstNonEmpty(kv["model"], name),
			CoreCount: cores,
		})

	case class == "AppleSmartBattery":
		kv := parseTopLevelPlist(xmlBytes)
		attrs := make(map[string]string)
		for _, k := range []string{
			"CycleCount", "DesignCapacity", "AppleRawMaxCapacity", "AppleRawCurrentCapacity",
			"MaxCapacity", "CurrentCapacity", "Voltage", "InstantAmperage", "Temperature",
			"IsCharging", "ExternalConnected", "FullyCharged", "BatteryInstalled", "Serial",
		} {
			if v := kv[k]; v != "" {
				attrs[k] = v
			}
		}
		if len(attrs) > 0 {
			m.PowerSupplies = append(m.PowerSupplies, PowerSupplyInfo{
				Name:       name,
				Type:       "Battery",
				Attributes: attrs,
			})
		}
	}
}

func extractDeviceTreeIntoManifest(m *Manifest, name string, xmlBytes []byte) {
	kv := parseTopLevelPlist(xmlBytes)
	switch name {
	case "product":
		if v := kv["product-name"]; v != "" && m.System.Product == "" {
			m.System.Product = v
		}
	case "rom":
		if v := kv["version"]; v != "" {
			m.System.BIOSVersion = v
		}
		if v := kv["release-date"]; v != "" {
			m.System.BIOSDate = v
		}
	}
}

var darwinContentToGUID = map[string]string{
	"EFI":                     "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
	"Apple_APFS":              "7c3457ef-0000-11aa-aa11-00306543ecac",
	"Apple_APFS_ISC":          "69646961-6700-11aa-aa11-00306543ecac",
	"Apple_APFS_Recovery":     "52637672-7900-11aa-aa11-00306543ecac",
	"Apple_HFS":               "48465300-0000-11aa-aa11-00306543ecac",
	"Microsoft Basic Data":    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7",
	"Linux Filesystem":        "0fc63daf-8483-4772-8e79-3d69d8477de4",
	"Linux Swap":              "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f",
}

func assembleDarwinBlockDevices(m *Manifest, media []darwinMediaNode, metaByBSD map[string]darwinStorageMeta) {
	mountByDev := make(map[string]MountInfo, len(m.Mounts))
	for _, mt := range m.Mounts {
		mountByDev[mt.Device] = mt
	}

	rootDisk := ""
	for _, mt := range m.Mounts {
		if mt.MountPoint == "/" && strings.HasPrefix(mt.Device, "/dev/") {
			rootDisk = darwinParentDisk(strings.TrimPrefix(mt.Device, "/dev/"))
			break
		}
	}

	disks := make(map[string]*BlockDevice)
	var parts []darwinMediaNode

	for _, n := range media {
		if n.Whole {
			pt := "none"
			isVirtual := false
			switch {
			case strings.Contains(n.Content, "GUID_partition_scheme"):
				pt = "gpt"
			case strings.Contains(n.Content, "FDisk_partition_scheme"):
				pt = "mbr"
			case strings.Contains(n.Content, "APFS"):
				pt = "none"
				isVirtual = true
			}
			disks[n.BSDName] = &BlockDevice{
				Name:            n.BSDName,
				Path:            "/dev/" + n.BSDName,
				SizeBytes:       n.Size,
				LogicalSecSize:  n.BlockSize,
				PhysicalSecSize: n.BlockSize,
				Removable:       n.Removable || n.Ejectable,
				ReadOnly:        !n.Writable,
				IsVirtual:       isVirtual,
				IsBootDevice:    n.BSDName == rootDisk,
				PartitionTable:  pt,
				DiskGUID:        n.UUID,
			}
		} else {
			parts = append(parts, n)
		}
	}

	// Attach partitions (e.g., disk0s1 -> disk0, disk3s1s1 -> disk3).
	for _, p := range parts {
		parent := darwinParentDisk(p.BSDName)
		blk, ok := disks[parent]
		if !ok {
			continue
		}
		pPath := "/dev/" + p.BSDName
		pi := PartitionInfo{
			Name:       p.BSDName,
			Path:       pPath,
			Number:     p.PartID,
			StartBytes: p.BaseOff,
			SizeBytes:  p.Size,
			TypeGUID:   darwinContentToGUID[p.Content],
			TypeName:   p.Content,
			PartUUID:   p.UUID,
		}
		if mt, ok := mountByDev[pPath]; ok {
			pi.MountPoint = mt.MountPoint
			pi.Filesystem = mt.FSType
		}
		blk.Partitions = append(blk.Partitions, pi)
	}

	// Sort whole disks numerically (disk0, disk1, disk2, ..., disk10) and attach parent IOBlockStorageDevice metadata.
	names := make([]string, 0, len(disks))
	for k := range disks {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool { return compareDarwinDiskName(names[i], names[j]) })

	for _, name := range names {
		blk := disks[name]
		sort.Slice(blk.Partitions, func(i, j int) bool { return blk.Partitions[i].Number < blk.Partitions[j].Number })
		blk.IsEmpty = (blk.PartitionTable == "none" && len(blk.Partitions) == 0 && !blk.IsVirtual)

		if blk.IsVirtual {
			blk.MediaType = "virtual"
			blk.Transport = "virtual"
		} else if sm, ok := metaByBSD[name]; ok {
			blk.Vendor = sm.Vendor
			blk.Model = sm.Model
			blk.Rev = sm.Rev
			blk.Serial = sm.Serial
			blk.Transport = strings.ToLower(sm.Interconnect)
			blk.Rotational = strings.EqualFold(sm.MediumType, "Rotational")
			if blk.Rotational {
				blk.MediaType = "hdd"
			} else if strings.Contains(strings.ToLower(sm.Interconnect), "pci") || strings.Contains(strings.ToLower(sm.Interconnect), "nvme") || strings.Contains(strings.ToLower(sm.Interconnect), "apple fabric") {
				blk.MediaType = "nvme"
			} else {
				blk.MediaType = "ssd"
			}
		} else if len(m.NVMeCtrls) > 0 && name == "disk0" {
			blk.MediaType = "nvme"
			blk.Transport = "nvme"
			blk.Model = m.NVMeCtrls[0].Model
			blk.Serial = m.NVMeCtrls[0].Serial
			blk.Rev = m.NVMeCtrls[0].FirmwareRev
		}

		// Best-effort raw disk probe when running with privileges (SIP-safe: falls back cleanly to IOKit).
		if !blk.IsVirtual && os.Geteuid() == 0 {
			if _, diskGUID, wholeFS, probedParts, ok := probeDiskLayout("/dev/r"+name, blk.LogicalSecSize); ok {
				if blk.DiskGUID == "" && diskGUID != "" {
					blk.DiskGUID = diskGUID
				}
				if blk.Filesystem == "" && wholeFS != "" {
					blk.Filesystem = wholeFS
				}
				byNum := make(map[int]PartitionInfo, len(probedParts))
				for _, pp := range probedParts {
					byNum[pp.Number] = pp
				}
				for i := range blk.Partitions {
					if pp, ok := byNum[blk.Partitions[i].Number]; ok {
						if blk.Partitions[i].Filesystem == "" && pp.Filesystem != "" {
							blk.Partitions[i].Filesystem = pp.Filesystem
						}
						if blk.Partitions[i].TypeGUID == "" && pp.TypeGUID != "" {
							blk.Partitions[i].TypeGUID = pp.TypeGUID
						}
					}
				}
			}
		}

		m.BlockDevices = append(m.BlockDevices, *blk)
	}
}

func compareDarwinDiskName(a, b string) bool {
	na, okA := parseDarwinDiskNum(a)
	nb, okB := parseDarwinDiskNum(b)
	if okA && okB && na != nb {
		return na < nb
	}
	return a < b
}

func parseDarwinDiskNum(name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, "disk")
	if !ok || rest == "" {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil
}

func darwinParentDisk(bsdName string) string {
	rest, ok := strings.CutPrefix(bsdName, "disk")
	if !ok {
		return bsdName
	}
	if idx := strings.IndexByte(rest, 's'); idx > 0 {
		return "disk" + rest[:idx]
	}
	return bsdName
}

// parseTopLevelPlist parses top-level key/value pairs from a CoreFoundation XML plist.
func parseTopLevelPlist(xmlBytes []byte) map[string]string {
	kv, _ := parseTopLevelPlistAll(xmlBytes)
	return kv
}

// parseTopLevelPlistAll returns both formatted string values and raw decoded bytes for <data> entries.
func parseTopLevelPlistAll(xmlBytes []byte) (map[string]string, map[string][]byte) {
	out := make(map[string]string)
	rawData := make(map[string][]byte)
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	depth := 0
	var curKey string

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict", "array":
				depth++
			case "key":
				if depth == 1 {
					var k string
					if dec.DecodeElement(&k, &t) == nil {
						curKey = k
					}
				}
			case "string", "integer", "real", "date":
				if depth == 1 && curKey != "" {
					var v string
					if dec.DecodeElement(&v, &t) == nil {
						out[curKey] = strings.TrimSpace(v)
					}
					curKey = ""
				}
			case "true":
				if depth == 1 && curKey != "" {
					out[curKey] = "true"
					curKey = ""
				}
			case "false":
				if depth == 1 && curKey != "" {
					out[curKey] = "false"
					curKey = ""
				}
			case "data":
				if depth == 1 && curKey != "" {
					var b64 string
					if dec.DecodeElement(&b64, &t) == nil {
						if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64)); err == nil {
							rawData[curKey] = raw
							out[curKey] = formatPlistData(raw)
						}
					}
					curKey = ""
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" || t.Name.Local == "array" {
				depth--
				if depth == 1 {
					curKey = ""
				}
			}
		}
	}
	return out, rawData
}

// pciHexField decodes binary little-endian PCI register properties (vendor-id, device-id, class-code, etc.)
// directly from raw <data> bytes so printable ASCII byte patterns are never misinterpreted as strings.
func pciHexField(kv map[string]string, rawData map[string][]byte, key string, width int) string {
	if raw, ok := rawData[key]; ok && len(raw) > 0 {
		switch len(raw) {
		case 1:
			return fmt.Sprintf("0x%0*x", width, uint64(raw[0]))
		case 2:
			return fmt.Sprintf("0x%0*x", width, uint64(binary.LittleEndian.Uint16(raw)))
		case 4:
			return fmt.Sprintf("0x%0*x", width, uint64(binary.LittleEndian.Uint32(raw)))
		case 8:
			return fmt.Sprintf("0x%0*x", width, binary.LittleEndian.Uint64(raw))
		}
	}
	return kv[key]
}

func formatPlistData(raw []byte) string {
	trimmed := bytes.TrimRight(raw, "\x00")
	if len(trimmed) > 0 && isPrintableASCII(trimmed) {
		return string(trimmed)
	}
	if len(raw) == 4 {
		return fmt.Sprintf("0x%04x", binary.LittleEndian.Uint32(raw))
	}
	return fmt.Sprintf("0x%x", raw)
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

func formatHexID(dec string) string {
	if dec == "" {
		return ""
	}
	if v, err := strconv.ParseUint(dec, 10, 16); err == nil {
		return fmt.Sprintf("%04x", v)
	}
	return dec
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// --- Sysctl, Mounts, NICs ---

func collectDarwinCPU() CPUInfo {
	info := CPUInfo{
		Arch:         runtime.GOARCH,
		LogicalCores: runtime.NumCPU(),
		Model:        sysctlString("machdep.cpu.brand_string"),
		VendorID:     sysctlString("machdep.cpu.vendor"),
	}
	if info.VendorID == "" && runtime.GOARCH == "arm64" {
		info.VendorID = "Apple"
	}
	if v, ok := sysctlUint32("hw.physicalcpu"); ok {
		info.PhysicalCores = int(v)
	}
	if v, ok := sysctlUint32("hw.packages"); ok {
		info.PhysicalSockets = int(v)
	} else {
		info.PhysicalSockets = 1
	}
	if v, ok := sysctlUint64("hw.l1icachesize"); ok {
		info.L1ICacheBytes = v
	}
	if v, ok := sysctlUint64("hw.l1dcachesize"); ok {
		info.L1DCacheBytes = v
	}
	if v, ok := sysctlUint64("hw.l2cachesize"); ok {
		info.L2CacheBytes = v
	}
	if v, ok := sysctlUint64("hw.l3cachesize"); ok {
		info.L3CacheBytes = v
	}
	if v, ok := sysctlUint64("hw.pagesize"); ok {
		info.PageSizeBytes = v
	}

	for _, key := range []string{"machdep.cpu.features", "machdep.cpu.extfeatures", "machdep.cpu.leaf7_features"} {
		if s := sysctlString(key); s != "" {
			info.Flags = append(info.Flags, strings.Fields(s)...)
		}
	}
	if len(info.Flags) == 0 && runtime.GOARCH == "arm64" {
		for _, k := range []string{
			"hw.optional.neon", "hw.optional.arm.FEAT_AES", "hw.optional.arm.FEAT_PMULL",
			"hw.optional.arm.FEAT_SHA1", "hw.optional.arm.FEAT_SHA256", "hw.optional.arm.FEAT_SHA512",
			"hw.optional.arm.FEAT_CRC32", "hw.optional.arm.FEAT_LSE", "hw.optional.arm.FEAT_FP16",
			"hw.optional.arm.FEAT_BF16", "hw.optional.arm.FEAT_DotProd", "hw.optional.arm.FEAT_PAuth",
			"hw.optional.arm.FEAT_SME", "hw.optional.arm.FEAT_SME2",
		} {
			if v, ok := sysctlUint32(k); ok && v == 1 {
				info.Flags = append(info.Flags, strings.TrimPrefix(k, "hw.optional."))
			}
		}
	}
	return info
}

func collectDarwinMounts() []MountInfo {
	n, err := syscall.Getfsstat(nil, mntNowait)
	if err != nil || n <= 0 {
		return nil
	}
	buf := make([]syscall.Statfs_t, n)
	n, err = syscall.Getfsstat(buf, mntNowait)
	if err != nil {
		return nil
	}

	mounts := make([]MountInfo, 0, n)
	for _, fs := range buf[:n] {
		bsize := uint64(fs.Bsize)
		mounts = append(mounts, MountInfo{
			Device:     int8ToString(fs.Mntfromname[:]),
			MountPoint: int8ToString(fs.Mntonname[:]),
			FSType:     int8ToString(fs.Fstypename[:]),
			TotalBytes: fs.Blocks * bsize,
			FreeBytes:  fs.Bfree * bsize,
			AvailBytes: fs.Bavail * bsize,
		})
	}
	return mounts
}

func collectDarwinNICs() []NICInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	nics := make([]NICInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		state := "down"
		if iface.Flags&net.FlagUp != 0 {
			state = "up"
		}
		nic := NICInfo{
			Name:      iface.Name,
			MAC:       iface.HardwareAddr.String(),
			OperState: state,
			MTU:       iface.MTU,
			Flags:     iface.Flags.String(),
		}
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				nic.Addrs = append(nic.Addrs, a.String())
			}
		}
		nics = append(nics, nic)
	}
	return nics
}

func collectDarwinSysctlRaw() map[string]any {
	out := make(map[string]any)
	strKeys := []string{
		"kern.ostype", "kern.osrelease", "kern.osversion", "kern.osproductversion",
		"kern.version", "kern.hostname", "kern.bootargs", "kern.bootsessionuuid",
		"hw.machine", "hw.model", "hw.targettype", "hw.product",
		"machdep.cpu.brand_string", "machdep.cpu.vendor",
		"hw.perflevel0.name", "hw.perflevel1.name",
	}
	for _, k := range strKeys {
		if v := sysctlString(k); v != "" {
			out[k] = v
		}
	}
	u32Keys := []string{
		"hw.ncpu", "hw.activecpu", "hw.physicalcpu", "hw.physicalcpu_max",
		"hw.logicalcpu", "hw.logicalcpu_max", "hw.packages", "hw.nperflevels",
		"hw.perflevel0.physicalcpu", "hw.perflevel0.logicalcpu", "hw.perflevel0.cpusperl2",
		"hw.perflevel1.physicalcpu", "hw.perflevel1.logicalcpu", "hw.perflevel1.cpusperl2",
		"hw.cachelinesize", "hw.pagesize", "hw.tbfrequency", "kern.hv_support",
		"kern.secure_kernel", "security.mac.amfi.enabled",
	}
	for _, k := range u32Keys {
		if v, ok := sysctlUint32(k); ok {
			out[k] = v
		}
	}
	u64Keys := []string{
		"hw.memsize", "hw.memsize_usable", "hw.l1icachesize", "hw.l1dcachesize",
		"hw.l2cachesize", "hw.l3cachesize",
		"hw.perflevel0.l1icachesize", "hw.perflevel0.l1dcachesize", "hw.perflevel0.l2cachesize",
		"hw.perflevel1.l1icachesize", "hw.perflevel1.l1dcachesize", "hw.perflevel1.l2cachesize",
	}
	for _, k := range u64Keys {
		if v, ok := sysctlUint64(k); ok {
			out[k] = v
		}
	}
	return out
}

func sysctlString(name string) string {
	s, err := syscall.Sysctl(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(s, "\x00"))
}

func sysctlUint32(name string) (uint32, bool) {
	v, err := syscall.SysctlUint32(name)
	if err != nil {
		return 0, false
	}
	return v, true
}

func sysctlUint64(name string) (uint64, bool) {
	s, err := syscall.Sysctl(name)
	if err != nil {
		return 0, false
	}
	switch len(s) {
	case 7, 8:
		var b [8]byte
		copy(b[:], s)
		return binary.LittleEndian.Uint64(b[:]), true
	case 3, 4:
		var b [4]byte
		copy(b[:], s)
		return uint64(binary.LittleEndian.Uint32(b[:])), true
	default:
		return 0, false
	}
}

func collectDarwinNetworkContext(nics []NICInfo) *NetworkContext {
	nc := &NetworkContext{}
	if f, err := os.Open("/etc/resolv.conf"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 && fields[0] == "nameserver" {
				nc.DNSServers = append(nc.DNSServers, fields[1])
			}
		}
		f.Close()
	}
	for _, n := range nics {
		if !n.IsVirtual && n.OperState == "up" && len(n.Addrs) > 0 {
			nc.BootInterface = n.Name
			break
		}
	}
	if nc.BootInterface == "" && len(nc.DNSServers) == 0 {
		return nil
	}
	return nc
}

func int8ToString(bs []int8) string {
	b := make([]byte, 0, len(bs))
	for _, v := range bs {
		if v == 0 {
			break
		}
		b = append(b, byte(v))
	}
	return string(b)
}
