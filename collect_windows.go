//go:build windows

package main

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetSystemFirmwareTable = modKernel32.NewProc("GetSystemFirmwareTable")
	procGetFirmwareType        = modKernel32.NewProc("GetFirmwareType")
	procGlobalMemoryStatusEx   = modKernel32.NewProc("GlobalMemoryStatusEx")
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// Compile-time ABI size assertion verified across windows/amd64 and windows/arm64 builds.
var _ [64]byte = [unsafe.Sizeof(memoryStatusEx{})]byte{}

func populatePlatformManifest(m *Manifest) *platformArtifacts {
	if windows.GetCurrentProcessToken().IsElevated() {
		m.PrivilegeLevel = "elevated"
	} else {
		m.PrivilegeLevel = "unprivileged"
	}

	artifacts := &platformArtifacts{
		windowsRawSnapshots: make(map[string][]byte),
	}

	m.Kernel = readWindowsKernelVersion()
	uefi := detectWindowsUEFI()
	bootMode := "bios"
	if uefi {
		bootMode = "uefi"
	}

	m.System = SystemInfo{
		OSVersion:  readWindowsOSVersion(),
		BootMode:   bootMode,
		UEFI:       uefi,
		SecureBoot: readWindowsSecureBoot(),
		TPMVersion: readWindowsTPMVersion(),
	}

	// Read raw SMBIOS table via GetSystemFirmwareTable('RSMB', 0) and parse with shared smbios.go.
	if rawSMBIOS := readWindowsRawSMBIOS(); len(rawSMBIOS) > 0 {
		artifacts.windowsSMBIOSRaw = rawSMBIOS
		smbios := parseSMBIOSTable(rawSMBIOS)
		m.System.UUID = smbios.SysUUID
		m.System.Serial = smbios.SysSerial
		m.System.Vendor = smbios.SysVendor
		m.System.Product = smbios.SysProduct
		m.System.BoardVendor = smbios.BoardVendor
		m.System.BoardName = smbios.BoardName
		m.System.BoardSerial = smbios.BoardSerial
		m.System.ChassisType = smbios.ChassisType
		m.System.BIOSVersion = smbios.BIOSVersion
		m.System.BIOSDate = smbios.BIOSDate
		m.DIMMs = smbios.DIMMs
		m.SMBIOS = smbios.Summary
	}

	m.CPU = CPUInfo{
		Arch:          runtime.GOARCH,
		LogicalCores:  runtime.NumCPU(),
		PageSizeBytes: uint64(os.Getpagesize()),
	}
	if m.SMBIOS != nil && len(m.SMBIOS.Processors) > 0 {
		m.CPU.PhysicalSockets = len(m.SMBIOS.Processors)
	} else {
		m.CPU.PhysicalSockets = 1
	}

	m.MemoryBytes = readWindowsMemoryBytes()
	var pciByInstance map[string]windowsPCILink
	m.PCIDevices, m.GPUs, pciByInstance = collectWindowsPCIDevices()
	m.USBDevices = collectWindowsUSBDevices()
	m.Mounts = collectWindowsMounts()
	m.BlockDevices = collectWindowsBlockDevices(m.Mounts)
	m.NICs, m.Network = collectWindowsNetwork(pciByInstance)

	if data, err := json.MarshalIndent(m.System, "", "  "); err == nil {
		artifacts.windowsRawSnapshots["raw/windows/system.json"] = data
	}
	return artifacts
}

func archivePlatformBundle(_ *tar.Writer, addBytes func(string, []byte) error, manifest *Manifest, artifacts *platformArtifacts) {
	if artifacts == nil {
		return
	}
	if len(artifacts.windowsSMBIOSRaw) > 0 {
		if err := addBytes("raw/dmi_tables/DMI", artifacts.windowsSMBIOSRaw); err != nil {
			manifest.Warnings = append(manifest.Warnings, "archive raw/dmi_tables/DMI: "+err.Error())
		}
	}
	for name, data := range artifacts.windowsRawSnapshots {
		if err := addBytes(name, data); err != nil {
			manifest.Warnings = append(manifest.Warnings, "archive "+name+": "+err.Error())
		}
	}
}

func readWindowsRawSMBIOS() []byte {
	// 'RSMB' in little-endian = 0x52534D42
	const rsmbProvider = 0x52534D42
	size, _, _ := procGetSystemFirmwareTable.Call(rsmbProvider, 0, 0, 0)
	if size <= 8 || size > 4<<20 {
		return nil
	}
	buf := make([]byte, size)
	n, _, _ := procGetSystemFirmwareTable.Call(rsmbProvider, 0, uintptr(unsafe.Pointer(&buf[0])), size)
	if n <= 8 {
		return nil
	}
	// Strip the 8-byte RawSMBIOSData header (Used20CallingMethod, Major, Minor, DmiRev, Length).
	return buf[8:n]
}

func detectWindowsUEFI() bool {
	var fwType uint32
	r1, _, _ := procGetFirmwareType.Call(uintptr(unsafe.Pointer(&fwType)))
	if r1 != 0 {
		return fwType == 2 // FirmwareTypeUefi
	}
	return false
}

func readWindowsSecureBoot() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("UEFISecureBootEnabled")
	return err == nil && v == 1
}

func readWindowsOSVersion() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	prod, _, _ := k.GetStringValue("ProductName")
	disp, _, _ := k.GetStringValue("DisplayVersion")
	build, _, _ := k.GetStringValue("CurrentBuildNumber")
	parts := make([]string, 0, 3)
	if prod != "" {
		parts = append(parts, prod)
	}
	if disp != "" {
		parts = append(parts, disp)
	}
	if build != "" {
		parts = append(parts, "(Build "+build+")")
	}
	return strings.Join(parts, " ")
}

func readWindowsKernelVersion() string {
	maj, min, build := windows.RtlGetNtVersionNumbers()
	return fmt.Sprintf("Windows NT %d.%d.%d", maj, min, build)
}

func readWindowsTPMVersion() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\TPM\WMI`, registry.QUERY_VALUE)
	if err == nil {
		k.Close()
		return "2.0"
	}
	k2, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\TPM`, registry.QUERY_VALUE)
	if err == nil {
		k2.Close()
		return "present"
	}
	return "none"
}

func readWindowsMemoryBytes() uint64 {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r1 == 0 {
		return 0
	}
	return ms.TotalPhys
}

func collectWindowsNetwork(pciByInstance map[string]windowsPCILink) ([]NICInfo, *NetworkContext) {
	flags := uint32(windows.GAA_FLAG_INCLUDE_PREFIX | windows.GAA_FLAG_INCLUDE_GATEWAYS)
	var size uint32 = 32768
	var buf []byte
	var lastErr error
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		lastErr = windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if lastErr == nil {
			break
		}
		if lastErr != windows.ERROR_BUFFER_OVERFLOW {
			return nil, nil
		}
	}
	if lastErr != nil || len(buf) == 0 {
		return nil, nil
	}

	var nics []NICInfo
	nc := &NetworkContext{}
	seenDNS := make(map[string]struct{})

	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		adapterGUID := windows.BytePtrToString(aa.AdapterName)
		name := windows.UTF16PtrToString(aa.FriendlyName)
		if name == "" {
			name = adapterGUID
		}

		var mac string
		if aa.PhysicalAddressLength > 0 && int(aa.PhysicalAddressLength) <= len(aa.PhysicalAddress) {
			mac = net.HardwareAddr(aa.PhysicalAddress[:aa.PhysicalAddressLength]).String()
		}

		operState := "down"
		carrier := "0"
		if aa.OperStatus == windows.IfOperStatusUp {
			operState = "up"
			carrier = "1"
		}

		linkType := "ethernet"
		isVirtual := false
		switch aa.IfType {
		case windows.IF_TYPE_IEEE80211:
			linkType = "wifi"
		case windows.IF_TYPE_TUNNEL:
			linkType = "virtual"
			isVirtual = true
		}
		descLow := strings.ToLower(windows.UTF16PtrToString(aa.Description))
		if strings.Contains(descLow, "virtual") || strings.Contains(descLow, "loopback") ||
			strings.Contains(descLow, "tap-") || strings.Contains(descLow, "wireguard") ||
			(strings.Contains(descLow, "hyper-v") && strings.Contains(descLow, "switch")) {
			linkType = "virtual"
			isVirtual = true
		}

		speedMbps := 0
		if aa.TransmitLinkSpeed != math.MaxUint64 && aa.TransmitLinkSpeed > 0 {
			mbps := aa.TransmitLinkSpeed / 1_000_000
			if mbps <= math.MaxInt {
				speedMbps = int(mbps)
			}
		}

		var pciAddr, driver string
		if pnpID := readWindowsAdapterPnpInstanceID(adapterGUID); pnpID != "" {
			if link, ok := pciByInstance[strings.ToUpper(pnpID)]; ok {
				pciAddr = link.Slot
				driver = link.Driver
			}
		}

		nic := NICInfo{
			Name:      name,
			MAC:       mac,
			OperState: operState,
			Carrier:   carrier,
			MTU:       int(aa.Mtu),
			IsVirtual: isVirtual,
			LinkType:  linkType,
			SpeedMbps: speedMbps,
			Driver:    driver,
			PCIAddr:   pciAddr,
		}

		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ip := sockaddrToIP(ua.Address.Sockaddr); ip != nil {
				nic.Addrs = append(nic.Addrs, fmt.Sprintf("%s/%d", ip.String(), ua.OnLinkPrefixLength))
			}
		}

		if operState == "up" && !isVirtual {
			for gw := aa.FirstGatewayAddress; gw != nil; gw = gw.Next {
				if ip := sockaddrToIP(gw.Address.Sockaddr); ip != nil && nc.DefaultGateway == "" {
					nc.DefaultGateway = ip.String()
					if nc.BootInterface == "" {
						nc.BootInterface = name
					}
				}
			}
			for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
				if ip := sockaddrToIP(dns.Address.Sockaddr); ip != nil {
					s := ip.String()
					if _, dup := seenDNS[s]; !dup {
						seenDNS[s] = struct{}{}
						nc.DNSServers = append(nc.DNSServers, s)
					}
				}
			}
		}

		nics = append(nics, nic)
	}

	if nc.BootInterface == "" && nc.DefaultGateway == "" && len(nc.DNSServers) == 0 {
		return nics, nil
	}
	return nics, nc
}

func readWindowsAdapterPnpInstanceID(adapterGUID string) string {
	if adapterGUID == "" {
		return ""
	}
	subkey := `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\` + adapterGUID + `\Connection`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, subkey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("PnpInstanceID")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

func sockaddrToIP(sa *syscall.RawSockaddrAny) net.IP {
	if sa == nil {
		return nil
	}
	switch sa.Addr.Family {
	case syscall.AF_INET:
		in4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(sa))
		return net.IPv4(in4.Addr[0], in4.Addr[1], in4.Addr[2], in4.Addr[3])
	case syscall.AF_INET6:
		in6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(sa))
		ip := make(net.IP, net.IPv6len)
		copy(ip, in6.Addr[:])
		return ip
	default:
		return nil
	}
}
