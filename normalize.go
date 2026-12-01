package main

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/klauspost/cpuid/v2"
)

var (
	pciBDFRe      = regexp.MustCompile(`^(?:([0-9a-fA-F]{4}):)?([0-9a-fA-F]{1,2}):([0-9a-fA-F]{1,2})\.([0-7])$`)
	darwinDebugRe = regexp.MustCompile(`^([0-9a-fA-F]{1,2}):([0-9a-fA-F]{1,2}):([0-7])(?:\(|$)`)
)

// normalizeManifest enforces canonical cross-OS representations across Linux, macOS, and Windows
// before offline PCI/USB enrichment and target-plan generation.
func normalizeManifest(m *Manifest) {
	if m.PrivilegeLevel == "" {
		m.PrivilegeLevel = "unprivileged"
	}

	enrichCPUFromCPUID(m)
	m.CPU.Flags = normalizeCPUFlags(m.CPU.Flags)
	if m.CPU.ISALevel == "" {
		m.CPU.ISALevel = computeISALevel(m.Arch, m.CPU.Flags)
	}

	// Normalize System boot mode & virtualization detection.
	if m.System.BootMode == "" {
		if m.System.UEFI || m.OS == "darwin" {
			m.System.UEFI = true
			m.System.BootMode = "uefi"
		} else {
			m.System.BootMode = "bios"
		}
	} else {
		m.System.BootMode = strings.ToLower(m.System.BootMode)
		if m.System.BootMode == "uefi" {
			m.System.UEFI = true
		}
	}
	if !m.System.IsVM {
		if hv := detectHypervisorFromSystem(m); hv != "" {
			m.System.IsVM = true
			m.System.Hypervisor = hv
		}
	}

	// Normalize PCI slots.
	for i := range m.PCIDevices {
		m.PCIDevices[i].Slot = normalizePCISlot(m.PCIDevices[i].Slot)
	}

	// Normalize USB speeds.
	for i := range m.USBDevices {
		m.USBDevices[i].SpeedMbps = normalizeUSBSpeedMbps(m.USBDevices[i].SpeedMbps)
	}

	// Normalize BlockDevices.
	for i := range m.BlockDevices {
		b := &m.BlockDevices[i]
		b.PCIAddr = normalizePCISlot(b.PCIAddr)
		b.Serial = normalizeDiskSerial(b.Serial)
		b.WWID = strings.TrimSpace(b.WWID)
		b.Transport = normalizeTransport(b.Transport, b.Name, b.IsVirtual)
		b.MediaType = normalizeMediaType(b.MediaType, b.Transport, b.Rotational, b.IsVirtual)
		b.PartitionTable = normalizePartitionTable(b.PartitionTable)
		if b.MediaType == "virtual" || b.Transport == "virtual" {
			b.IsVirtual = true
		}
	}

	// Normalize NICs.
	for i := range m.NICs {
		n := &m.NICs[i]
		n.MAC = strings.ToLower(strings.TrimSpace(n.MAC))
		n.PCIAddr = normalizePCISlot(n.PCIAddr)
		n.OperState = strings.ToLower(strings.TrimSpace(n.OperState))
		if n.LinkType == "" {
			n.LinkType = inferNICLinkType(n)
		}
		if n.LinkType == "virtual" || n.LinkType == "bridge" || n.LinkType == "bond" || n.LinkType == "vlan" {
			n.IsVirtual = true
		}
	}

	// Build release-agnostic Capabilities summary.
	m.Capabilities = buildCapabilities(m)
}

func enrichCPUFromCPUID(m *Manifest) {
	if runtime.GOARCH != m.Arch {
		return
	}
	c := cpuid.CPU
	if m.CPU.Model == "" && c.BrandName != "" {
		m.CPU.Model = strings.TrimSpace(c.BrandName)
	}
	if m.CPU.VendorID == "" && c.VendorString != "" {
		m.CPU.VendorID = c.VendorString
	}
	if m.CPU.PhysicalCores == 0 && c.PhysicalCores > 0 {
		m.CPU.PhysicalCores = c.PhysicalCores
	}
	if m.CPU.L1ICacheBytes == 0 && c.Cache.L1I > 0 {
		m.CPU.L1ICacheBytes = uint64(c.Cache.L1I)
	}
	if m.CPU.L1DCacheBytes == 0 && c.Cache.L1D > 0 {
		m.CPU.L1DCacheBytes = uint64(c.Cache.L1D)
	}
	if m.CPU.L2CacheBytes == 0 && c.Cache.L2 > 0 {
		m.CPU.L2CacheBytes = uint64(c.Cache.L2)
	}
	if m.CPU.L3CacheBytes == 0 && c.Cache.L3 > 0 {
		m.CPU.L3CacheBytes = uint64(c.Cache.L3)
	}

	// Merge cpuid feature names into CPU.Flags.
	for _, f := range c.FeatureSet() {
		m.CPU.Flags = append(m.CPU.Flags, f)
	}
	if c.VM() {
		m.System.IsVM = true
		if m.System.Hypervisor == "" && c.HypervisorVendorString != "" {
			m.System.Hypervisor = normalizeHypervisorName(c.HypervisorVendorString)
		}
	}
	if m.Arch == "amd64" && c.X64Level() > 0 {
		m.CPU.ISALevel = fmt.Sprintf("x86-64-v%d", c.X64Level())
	}
}

var cpuFlagAliases = map[string]string{
	"sse4.1":    "sse4_1",
	"sse4.2":    "sse4_2",
	"sse4_1":    "sse4_1",
	"sse4_2":    "sse4_2",
	"popcnt":    "popcnt",
	"cx16":      "cx16",
	"cmpxchg16": "cx16",
	"lahf":      "lahf_lm",
	"lahfsahf":  "lahf_lm",
	"lahf_lm":   "lahf_lm",
	"ssse3":     "ssse3",
	"avx":       "avx",
	"avx2":      "avx2",
	"bmi1":      "bmi1",
	"bmi2":      "bmi2",
	"f16c":      "f16c",
	"fma":       "fma",
	"fma3":      "fma",
	"lzcnt":     "abm",
	"abm":       "abm",
	"movbe":     "movbe",
	"osxsave":   "osxsave",
	"xsave":     "xsave",
	"avx512f":   "avx512f",
	"avx512bw":  "avx512bw",
	"avx512cd":  "avx512cd",
	"avx512dq":  "avx512dq",
	"avx512vl":  "avx512vl",
	"vmx":       "vmx",
	"svm":       "svm",
	"aes":       "aes",
	"aesni":     "aes",
	"hypervisor": "hypervisor",
}

func normalizeCPUFlags(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, f := range raw {
		low := strings.ToLower(strings.TrimSpace(f))
		if low == "" {
			continue
		}
		low = strings.TrimPrefix(low, "arm.feat_")
		if mapped, ok := cpuFlagAliases[low]; ok {
			low = mapped
		} else {
			low = strings.ReplaceAll(low, ".", "_")
		}
		if _, dup := seen[low]; !dup {
			seen[low] = struct{}{}
			out = append(out, low)
		}
	}
	sort.Strings(out)
	return out
}

func computeISALevel(arch string, flags []string) string {
	switch arch {
	case "amd64", "x86_64":
		hasAll := func(req ...string) bool {
			for _, r := range req {
				if !slices.Contains(flags, r) {
					return false
				}
			}
			return true
		}
		v2 := hasAll("cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3")
		v3 := v2 && hasAll("avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe")
		v4 := v3 && hasAll("avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl")
		switch {
		case v4:
			return "x86-64-v4"
		case v3:
			return "x86-64-v3"
		case v2:
			return "x86-64-v2"
		default:
			return "x86-64-v1"
		}
	case "arm64", "aarch64":
		if slices.Contains(flags, "sve2") || slices.Contains(flags, "sme") {
			return "armv9"
		}
		return "armv8"
	default:
		return ""
	}
}

func detectHypervisorFromSystem(m *Manifest) string {
	joined := strings.ToLower(m.System.Vendor + " " + m.System.Product + " " + m.System.BoardVendor + " " + m.System.BIOSVersion)
	switch {
	case strings.Contains(joined, "qemu") || strings.Contains(joined, "kvm"):
		return "kvm"
	case strings.Contains(joined, "vmware"):
		return "vmware"
	case strings.Contains(joined, "microsoft corporation") && strings.Contains(joined, "virtual"):
		return "hyperv"
	case strings.Contains(joined, "xen"):
		return "xen"
	case strings.Contains(joined, "virtualbox") || strings.Contains(joined, "innotek"):
		return "virtualbox"
	case strings.Contains(joined, "parallels"):
		return "parallels"
	case strings.Contains(joined, "amazon ec2"):
		return "aws"
	case strings.Contains(joined, "google compute"):
		return "gcp"
	case slices.Contains(m.CPU.Flags, "hypervisor"):
		return "unknown"
	default:
		return ""
	}
}

func normalizeHypervisorName(vendor string) string {
	low := strings.ToLower(strings.TrimSpace(vendor))
	switch {
	case strings.Contains(low, "kvm"):
		return "kvm"
	case strings.Contains(low, "vmware"):
		return "vmware"
	case strings.Contains(low, "microsoft"):
		return "hyperv"
	case strings.Contains(low, "xen"):
		return "xen"
	case strings.Contains(low, "bhyve"):
		return "bhyve"
	case strings.Contains(low, "acrn"):
		return "acrn"
	case low == "":
		return ""
	default:
		return low
	}
}

// normalizePCISlot converts standard BDFs ("01:00.0", "0000:1:0.0") or macOS pcidebug ("0:1:0(14e4:16bc)")
// into canonical lowercase DDDD:BB:DD.F ("0000:01:00.0"). Non-PCI names are returned unchanged.
func normalizePCISlot(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if m := pciBDFRe.FindStringSubmatch(s); m != nil {
		dom := m[1]
		if dom == "" {
			dom = "0000"
		}
		bus, _ := strconv.ParseUint(m[2], 16, 8)
		dev, _ := strconv.ParseUint(m[3], 16, 8)
		fn, _ := strconv.ParseUint(m[4], 16, 8)
		return fmt.Sprintf("%04s:%02x:%02x.%x", strings.ToLower(dom), bus, dev, fn)
	}
	if m := darwinDebugRe.FindStringSubmatch(s); m != nil {
		bus, _ := strconv.ParseUint(m[1], 16, 8)
		dev, _ := strconv.ParseUint(m[2], 16, 8)
		fn, _ := strconv.ParseUint(m[3], 16, 8)
		return fmt.Sprintf("0000:%02x:%02x.%x", bus, dev, fn)
	}
	return s
}

func isCanonicalPCISlot(s string) bool {
	if len(s) != 12 || s[4] != ':' || s[7] != ':' || s[10] != '.' {
		return false
	}
	return pciBDFRe.MatchString(s)
}

// normalizeUSBSpeedMbps normalizes Linux sysfs speeds ("480", "5000") and macOS IOKit speed enums ("0".."5").
func normalizeUSBSpeedMbps(raw string) string {
	s := strings.TrimSpace(raw)
	switch s {
	case "0":
		return "1.5"
	case "1":
		return "12"
	case "2":
		return "480"
	case "3":
		return "5000"
	case "4":
		return "10000"
	case "5":
		return "20000"
	default:
		return s
	}
}

func normalizeTransport(raw, devName string, isVirtual bool) string {
	if isVirtual {
		return "virtual"
	}
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(low, "nvme") || strings.Contains(low, "pci") || strings.Contains(low, "apple fabric"):
		return "nvme"
	case strings.Contains(low, "sata") || strings.Contains(low, "ata"):
		return "sata"
	case strings.Contains(low, "sas") || strings.Contains(low, "spi") || strings.Contains(low, "scsi"):
		return "sas"
	case strings.Contains(low, "usb"):
		return "usb"
	case strings.Contains(low, "virtio"):
		return "virtio"
	case strings.Contains(low, "xen"):
		return "xen"
	case strings.Contains(low, "fc") || strings.Contains(low, "fibre"):
		return "fc"
	case strings.Contains(low, "iscsi"):
		return "iscsi"
	case strings.Contains(low, "mmc") || strings.Contains(low, "sd"):
		return "mmc"
	case strings.Contains(low, "apfs") || strings.Contains(low, "virtual"):
		return "virtual"
	}
	switch {
	case strings.HasPrefix(devName, "nvme"):
		return "nvme"
	case strings.HasPrefix(devName, "vd"):
		return "virtio"
	case strings.HasPrefix(devName, "xvd"):
		return "xen"
	case strings.HasPrefix(devName, "mmcblk"):
		return "mmc"
	case strings.HasPrefix(devName, "dm-") || strings.HasPrefix(devName, "md"):
		return "virtual"
	default:
		return "unknown"
	}
}

func normalizeMediaType(raw, transport string, rotational, isVirtual bool) string {
	if isVirtual || transport == "virtual" {
		return "virtual"
	}
	low := strings.ToLower(strings.TrimSpace(raw))
	switch low {
	case "nvme", "ssd", "hdd", "virtual":
		return low
	}
	switch {
	case transport == "nvme":
		return "nvme"
	case transport == "virtio" || transport == "xen":
		return "virtual"
	case rotational:
		return "hdd"
	case transport != "" && transport != "unknown":
		return "ssd"
	default:
		return "unknown"
	}
}

func normalizePartitionTable(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch low {
	case "gpt", "mbr", "none", "unknown":
		return low
	case "apfs_container":
		return "none"
	default:
		return "unknown"
	}
}

// normalizeDiskSerial trims whitespace and decodes Windows hex-encoded ASCII serials when applicable.
func normalizeDiskSerial(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 8 && len(s)%2 == 0 && len(s) <= 64 {
		if decoded, err := hex.DecodeString(s); err == nil {
			printable := true
			for _, b := range decoded {
				if b < 0x20 || b > 0x7e {
					printable = false
					break
				}
			}
			if printable {
				trimmed := strings.TrimSpace(string(decoded))
				if len(trimmed) >= 4 {
					return trimmed
				}
			}
		}
	}
	return s
}

func inferNICLinkType(n *NICInfo) string {
	name := strings.ToLower(n.Name)
	switch {
	case strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "awdl") ||
		strings.HasPrefix(name, "llw") || strings.HasPrefix(name, "anpi") ||
		strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "veth") ||
		strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "wg") ||
		strings.HasPrefix(name, "tailscale") || strings.HasPrefix(name, "tun") ||
		strings.HasPrefix(name, "tap") || strings.HasPrefix(name, "virbr") ||
		strings.HasPrefix(name, "gif") || strings.HasPrefix(name, "stf"):
		return "virtual"
	case strings.HasPrefix(name, "br") || strings.HasPrefix(name, "bridge"):
		return "bridge"
	case strings.HasPrefix(name, "bond"):
		return "bond"
	case strings.Contains(name, "."):
		return "vlan"
	case strings.HasPrefix(name, "ib"):
		return "infiniband"
	case strings.HasPrefix(name, "wl"):
		return "wifi"
	case n.IsVirtual:
		return "virtual"
	case n.PCIAddr != "" || strings.HasPrefix(name, "eth") || strings.HasPrefix(name, "en"):
		return "ethernet"
	default:
		return "unknown"
	}
}

func buildCapabilities(m *Manifest) *Capabilities {
	return &Capabilities{
		Arch:         m.Arch,
		ISALevel:     m.CPU.ISALevel,
		BootMode:     m.System.BootMode,
		UEFI:         m.System.UEFI,
		SecureBoot:   m.System.SecureBoot,
		SetupMode:    m.System.SetupMode,
		TPMVersion:   m.System.TPMVersion,
		VirtHost:     detectVirtCaps(m),
		IsVM:         m.System.IsVM,
		Hypervisor:   m.System.Hypervisor,
		AppleSilicon: m.System.AppleSilicon,
	}
}
