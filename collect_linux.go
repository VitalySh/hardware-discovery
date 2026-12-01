//go:build linux

package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func populatePlatformManifest(m *Manifest) *platformArtifacts {
	if os.Geteuid() == 0 {
		m.PrivilegeLevel = "elevated"
	} else {
		m.PrivilegeLevel = "unprivileged"
	}

	m.Kernel = readTrim("/proc/version")
	uefi := dirExists("/sys/firmware/efi")
	bootMode := "bios"
	if uefi {
		bootMode = "uefi"
	}
	product := readTrim("/sys/class/dmi/id/product_name")
	if product == "" {
		// ARM64 Device Tree fallback when SMBIOS/DMI is unavailable.
		product = strings.TrimRight(readTrim("/sys/firmware/devicetree/base/model"), "\x00")
	}

	m.System = SystemInfo{
		UUID:          readTrim("/sys/class/dmi/id/product_uuid"),
		Serial:        readTrim("/sys/class/dmi/id/product_serial"),
		Vendor:        readTrim("/sys/class/dmi/id/sys_vendor"),
		Product:       product,
		BoardVendor:   readTrim("/sys/class/dmi/id/board_vendor"),
		BoardName:     readTrim("/sys/class/dmi/id/board_name"),
		BoardSerial:   readTrim("/sys/class/dmi/id/board_serial"),
		ChassisType:   readTrim("/sys/class/dmi/id/chassis_type"),
		BIOSVersion:   readTrim("/sys/class/dmi/id/bios_version"),
		BIOSDate:      readTrim("/sys/class/dmi/id/bios_date"),
		OSVersion:     readLinuxOSVersion(),
		BootMode:      bootMode,
		UEFI:          uefi,
		UEFIBits:      readTrim("/sys/firmware/efi/fw_platform_size"),
		SecureBoot:    detectEFIBoolVar("SecureBoot-*"),
		SetupMode:     detectEFIBoolVar("SetupMode-*"),
		TPMVersion:    readTrimDefault("/sys/class/tpm/tpm0/tpm_version_major", "none"),
		SerialConsole: detectLinuxSerialConsole(),
	}
	m.CPU = collectLinuxCPU()
	m.MemoryBytes = parseMemTotalBytes()
	if rawDMI, err := os.ReadFile("/sys/firmware/dmi/tables/DMI"); err == nil {
		smbios := parseSMBIOSTable(rawDMI)
		m.DIMMs = smbios.DIMMs
		m.SMBIOS = smbios.Summary
	}
	m.NUMANodes = collectNUMANodes()
	m.PCIDevices = collectPCIDevices()
	m.GPUs = collectLinuxGPUs(m.PCIDevices)
	m.USBDevices = collectUSBDevices()
	m.Mounts = collectLinuxMounts()
	m.BlockDevices = collectBlockDevices()
	m.NVMeCtrls = collectNVMeCtrls()
	m.FCHosts = collectFCHosts()
	m.NICs = collectLinuxNICs()
	m.Network = collectLinuxNetworkContext(m.NICs)
	m.RDMADevices = collectRDMADevices()
	m.IPMI = collectIPMIDevices(m.SMBIOS)
	m.PowerSupplies = collectLinuxPowerSupplies()
	m.ThermalZones = collectLinuxThermalZones()
	m.Sensors = collectHWMonSensors()
	return nil
}

func archivePlatformBundle(tw *tar.Writer, addBytes func(string, []byte) error, manifest *Manifest, _ *platformArtifacts) {
	warnErr := func(name string, err error) {
		if err != nil {
			manifest.Warnings = append(manifest.Warnings, "archive "+name+": "+err.Error())
		}
	}

	procFiles := []string{
		"/proc/cpuinfo", "/proc/meminfo", "/proc/version",
		"/proc/partitions", "/proc/mdstat", "/proc/mounts", "/proc/iomem",
		"/proc/ioports", "/proc/interrupts", "/proc/modules",
		"/proc/net/dev", "/proc/net/route", "/proc/net/arp",
	}
	for _, p := range procFiles {
		dst := "raw/proc/" + strings.TrimPrefix(p, "/proc/")
		warnErr(dst, archiveSingleFile(tw, p, dst, 4<<20))
	}
	if cmdline, err := os.ReadFile("/proc/cmdline"); err == nil && len(cmdline) > 0 {
		warnErr("raw/proc/cmdline", addBytes("raw/proc/cmdline", redactSecrets(cmdline)))
	}
	archiveDir(tw, "/proc/net/bonding", "raw/proc/net/bonding", 512<<10, manifest)

	if kmsg, err := readKmsg(4 << 20); err == nil {
		warnErr("raw/kmsg.txt", addBytes("raw/kmsg.txt", redactSecrets(kmsg)))
	} else {
		manifest.Warnings = append(manifest.Warnings, "kmsg: "+err.Error())
	}

	archiveDir(tw, "/sys/class/dmi/id", "raw/dmi_id", 64<<10, manifest)
	archiveDir(tw, "/sys/firmware/dmi/tables", "raw/dmi_tables", 2<<20, manifest)
	archiveDir(tw, "/sys/firmware/acpi/tables", "raw/acpi_tables", 4<<20, manifest)
	archiveDir(tw, "/sys/firmware/acpi/tables/dynamic", "raw/acpi_tables/dynamic", 4<<20, manifest)
	archiveDir(tw, "/sys/devices/system/cpu/vulnerabilities", "raw/cpu_vulnerabilities", 64<<10, manifest)
	archiveDir(tw, "/sys/class/tpm/tpm0/pcr-sha256", "raw/tpm/pcr-sha256", 16<<10, manifest)
	archiveDir(tw, "/sys/class/tpm/tpm0/pcr-sha384", "raw/tpm/pcr-sha384", 16<<10, manifest)

	for _, pat := range []string{
		"/sys/firmware/efi/efivars/SecureBoot-*",
		"/sys/firmware/efi/efivars/SetupMode-*",
		"/sys/firmware/efi/efivars/BootOrder-*",
		"/sys/firmware/efi/efivars/Boot[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]-*",
		"/sys/firmware/efi/efivars/PK-*",
		"/sys/firmware/efi/efivars/KEK-*",
		"/sys/firmware/efi/efivars/db-*",
		"/sys/firmware/efi/efivars/dbx-*",
	} {
		archiveGlob(tw, pat, "raw/efivars", 512<<10, manifest)
	}

	for _, dev := range manifest.PCIDevices {
		cfgPath := filepath.Join("/sys/bus/pci/devices", dev.Slot, "config")
		dst := "raw/pci_config/" + dev.Slot + ".bin"
		warnErr(dst, archiveSingleFile(tw, cfgPath, dst, 4096))
	}

	if iommu := collectIOMMUGroups(); len(iommu) > 0 {
		warnErr("raw/iommu_groups.txt", addBytes("raw/iommu_groups.txt", iommu))
	}
	if edac := collectEDACSummary(); len(edac) > 0 {
		warnErr("raw/edac.txt", addBytes("raw/edac.txt", edac))
	}
}

func detectEFIBoolVar(pattern string) bool {
	matches, _ := filepath.Glob(filepath.Join("/sys/firmware/efi/efivars", pattern))
	for _, p := range matches {
		b, err := os.ReadFile(p)
		if err == nil && len(b) >= 5 && b[len(b)-1] == 1 {
			return true
		}
	}
	return false
}

func readLinuxOSVersion() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

func detectLinuxSerialConsole() string {
	data, err := os.ReadFile("/proc/cmdline")
	if err == nil {
		var last string
		for _, field := range strings.Fields(string(data)) {
			if v, ok := strings.CutPrefix(field, "console="); ok {
				if strings.HasPrefix(v, "ttyS") || strings.HasPrefix(v, "ttyAMA") || strings.HasPrefix(v, "hvc") {
					last = v
				}
			}
		}
		if last != "" {
			return last
		}
	}
	if _, err := os.Stat("/sys/firmware/acpi/tables/SPCR"); err == nil {
		return "acpi-spcr"
	}
	return ""
}

func collectLinuxCPU() CPUInfo {
	info := CPUInfo{
		Arch:          runtime.GOARCH,
		LogicalCores:  runtime.NumCPU(),
		SMTActive:     readTrim("/sys/devices/system/cpu/smt/active"),
		PageSizeBytes: uint64(os.Getpagesize()),
	}
	f, err := os.Open("/proc/cpuinfo")
	if err == nil {
		defer f.Close()
		sockets := make(map[string]struct{})
		cores := make(map[string]struct{})
		var curPhysID string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.TrimSpace(line) == "" {
				curPhysID = ""
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "model name":
				if info.Model == "" {
					info.Model = v
				}
			case "vendor_id":
				if info.VendorID == "" {
					info.VendorID = v
				}
			case "microcode":
				if info.Microcode == "" {
					info.Microcode = v
				}
			case "flags", "Features":
				if len(info.Flags) == 0 {
					info.Flags = strings.Fields(v)
				}
			case "physical id":
				curPhysID = v
				sockets[v] = struct{}{}
			case "core id":
				cores[curPhysID+":"+v] = struct{}{}
			}
		}
		if len(sockets) > 0 {
			info.PhysicalSockets = len(sockets)
		} else {
			info.PhysicalSockets = 1
		}
		if len(cores) > 0 {
			info.PhysicalCores = len(cores)
		}
	}

	// Collect CPU cache hierarchy from sysfs.
	cacheDirs, _ := filepath.Glob("/sys/devices/system/cpu/cpu0/cache/index[0-9]*")
	sort.Strings(cacheDirs)
	for _, dir := range cacheDirs {
		lvl := readTrim(filepath.Join(dir, "level"))
		typ := readTrim(filepath.Join(dir, "type"))
		szStr := readTrim(filepath.Join(dir, "size"))
		ways := readTrim(filepath.Join(dir, "ways_of_associativity"))
		if lvl == "" || szStr == "" {
			continue
		}
		info.Caches = append(info.Caches, CacheInfo{
			Level: "L" + lvl,
			Type:  typ,
			Size:  szStr,
			Ways:  ways,
		})
		szBytes := parseSysfsSizeBytes(szStr)
		switch {
		case lvl == "1" && strings.EqualFold(typ, "Instruction"):
			info.L1ICacheBytes = szBytes
		case lvl == "1" && strings.EqualFold(typ, "Data"):
			info.L1DCacheBytes = szBytes
		case lvl == "2":
			info.L2CacheBytes = szBytes
		case lvl == "3":
			info.L3CacheBytes = szBytes
		}
	}
	return info
}

func parseSysfsSizeBytes(s string) uint64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	mult := uint64(1)
	switch s[len(s)-1] {
	case 'K', 'k':
		mult = 1024
		s = s[:len(s)-1]
	case 'M', 'm':
		mult = 1024 * 1024
		s = s[:len(s)-1]
	case 'G', 'g':
		mult = 1024 * 1024 * 1024
		s = s[:len(s)-1]
	}
	v, _ := strconv.ParseUint(s, 10, 64)
	return v * mult
}

func parseMemTotalBytes() uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "MemTotal:") {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}

func collectLinuxGPUs(pciDevs []PCIDevice) []GPUInfo {
	var gpus []GPUInfo
	seenPCI := make(map[string]struct{})

	cards, _ := filepath.Glob("/sys/class/drm/card[0-9]*")
	sort.Strings(cards)
	for _, card := range cards {
		base := filepath.Base(card)
		if strings.Contains(base, "-") {
			continue
		}
		pciAddr := ""
		if target, err := os.Readlink(filepath.Join(card, "device")); err == nil {
			pciAddr = filepath.Base(target)
			seenPCI[pciAddr] = struct{}{}
		}
		var connectors []string
		conns, _ := filepath.Glob(filepath.Join(card, base+"-*"))
		for _, c := range conns {
			status := readTrim(filepath.Join(c, "status"))
			cName := strings.TrimPrefix(filepath.Base(c), base+"-")
			if status != "" {
				connectors = append(connectors, cName+":"+status)
			} else {
				connectors = append(connectors, cName)
			}
		}
		sort.Strings(connectors)
		gpus = append(gpus, GPUInfo{
			Name:       base,
			PCIAddr:    pciAddr,
			Connectors: connectors,
		})
	}

	for _, d := range pciDevs {
		if len(d.Class) >= 2 && d.Class[:2] == "03" {
			if _, ok := seenPCI[d.Slot]; !ok {
				gpus = append(gpus, GPUInfo{
					Name:    d.Slot,
					PCIAddr: d.Slot,
				})
			}
		}
	}
	return gpus
}

func collectLinuxMounts() []MountInfo {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()

	var mounts []MountInfo
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		dev, mp, fsType := fields[0], fields[1], fields[2]
		if !strings.HasPrefix(dev, "/dev/") && mp != "/" {
			continue
		}
		var st syscall.Statfs_t
		var total, free, avail uint64
		if err := syscall.Statfs(mp, &st); err == nil {
			bsize := uint64(st.Bsize)
			total = st.Blocks * bsize
			free = st.Bfree * bsize
			avail = st.Bavail * bsize
		}
		mounts = append(mounts, MountInfo{
			Device:     dev,
			MountPoint: mp,
			FSType:     fsType,
			TotalBytes: total,
			FreeBytes:  free,
			AvailBytes: avail,
		})
	}
	return mounts
}

func detectLinuxBootDiskNames(mounts map[string]string) map[string]bool {
	out := make(map[string]bool)
	for dev, mp := range mounts {
		if mp != "/" && mp != "/run/live/medium" && mp != "/cdrom" {
			continue
		}
		if !strings.HasPrefix(dev, "/dev/") {
			continue
		}
		base := filepath.Base(dev)
		// Strip partition suffix to find parent whole-disk name (e.g. sda1 -> sda, nvme0n1p2 -> nvme0n1).
		if _, err := os.Stat(filepath.Join("/sys/block", base)); err == nil {
			out[base] = true
			continue
		}
		if matches, _ := filepath.Glob(filepath.Join("/sys/block/*", base)); len(matches) > 0 {
			out[filepath.Base(filepath.Dir(matches[0]))] = true
		}
	}
	return out
}

func collectNUMANodes() []NUMANode {
	matches, _ := filepath.Glob("/sys/devices/system/node/node[0-9]*")
	sort.Strings(matches)
	nodes := make([]NUMANode, 0, len(matches))
	for _, dir := range matches {
		idStr := strings.TrimPrefix(filepath.Base(dir), "node")
		id, err := strconv.Atoi(idStr)
		if err != nil {
			continue
		}
		nodes = append(nodes, NUMANode{
			ID:       id,
			CPUList:  readTrim(filepath.Join(dir, "cpulist")),
			Distance: readTrim(filepath.Join(dir, "distance")),
		})
	}
	return nodes
}

func collectPCIDevices() []PCIDevice {
	entries, err := os.ReadDir("/sys/bus/pci/devices")
	if err != nil {
		return nil
	}
	devs := make([]PCIDevice, 0, len(entries))
	for _, e := range entries {
		base := filepath.Join("/sys/bus/pci/devices", e.Name())
		driver := ""
		if target, err := os.Readlink(filepath.Join(base, "driver")); err == nil {
			driver = filepath.Base(target)
		}
		iommu := ""
		if target, err := os.Readlink(filepath.Join(base, "iommu_group")); err == nil {
			iommu = filepath.Base(target)
		}
		numa, err := strconv.Atoi(readTrim(filepath.Join(base, "numa_node")))
		if err != nil {
			numa = -1
		}
		totalVFs, _ := strconv.Atoi(readTrim(filepath.Join(base, "sriov_totalvfs")))
		numVFs, _ := strconv.Atoi(readTrim(filepath.Join(base, "sriov_numvfs")))

		devs = append(devs, PCIDevice{
			Slot:           e.Name(),
			Class:          strings.TrimPrefix(readTrim(filepath.Join(base, "class")), "0x"),
			VendorID:       strings.TrimPrefix(readTrim(filepath.Join(base, "vendor")), "0x"),
			DeviceID:       strings.TrimPrefix(readTrim(filepath.Join(base, "device")), "0x"),
			SubsysVendorID: strings.TrimPrefix(readTrim(filepath.Join(base, "subsystem_vendor")), "0x"),
			SubsysDeviceID: strings.TrimPrefix(readTrim(filepath.Join(base, "subsystem_device")), "0x"),
			Revision:       strings.TrimPrefix(readTrim(filepath.Join(base, "revision")), "0x"),
			NUMANode:       numa,
			IOMMUGroup:     iommu,
			LinkSpeed:      readTrim(filepath.Join(base, "current_link_speed")),
			LinkWidth:      readTrim(filepath.Join(base, "current_link_width")),
			MaxLinkSpeed:   readTrim(filepath.Join(base, "max_link_speed")),
			MaxLinkWidth:   readTrim(filepath.Join(base, "max_link_width")),
			SRIOVTotalVFs:  totalVFs,
			SRIOVNumVFs:    numVFs,
			Driver:         driver,
		})
	}
	return devs
}

func collectUSBDevices() []USBDevice {
	entries, err := os.ReadDir("/sys/bus/usb/devices")
	if err != nil {
		return nil
	}
	var devs []USBDevice
	for _, e := range entries {
		if strings.Contains(e.Name(), ":") {
			continue
		}
		base := filepath.Join("/sys/bus/usb/devices", e.Name())
		vid := readTrim(filepath.Join(base, "idVendor"))
		pid := readTrim(filepath.Join(base, "idProduct"))
		if vid == "" || pid == "" {
			continue
		}
		devs = append(devs, USBDevice{
			BusPath:      e.Name(),
			VendorID:     vid,
			ProductID:    pid,
			DeviceClass:  readTrim(filepath.Join(base, "bDeviceClass")),
			SpeedMbps:    readTrim(filepath.Join(base, "speed")),
			Manufacturer: readTrim(filepath.Join(base, "manufacturer")),
			Product:      readTrim(filepath.Join(base, "product")),
			Serial:       readTrim(filepath.Join(base, "serial")),
		})
	}
	return devs
}

func collectBlockDevices() []BlockDevice {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil
	}

	byID := indexDevLinks("/dev/disk/by-id")
	byPath := indexDevLinks("/dev/disk/by-path")
	mounts := parseProcMounts()
	bootDisks := detectLinuxBootDiskNames(mounts)

	var devs []BlockDevice
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") {
			continue
		}
		base := filepath.Join("/sys/block", name)
		sectors, _ := strconv.ParseUint(readTrim(filepath.Join(base, "size")), 10, 64)
		logSec, _ := strconv.ParseUint(readTrim(filepath.Join(base, "queue/logical_block_size")), 10, 64)
		physSec, _ := strconv.ParseUint(readTrim(filepath.Join(base, "queue/physical_block_size")), 10, 64)
		optIO, _ := strconv.ParseUint(readTrim(filepath.Join(base, "queue/optimal_io_size")), 10, 64)
		discard, _ := strconv.ParseUint(readTrim(filepath.Join(base, "queue/discard_max_bytes")), 10, 64)
		qDepth, _ := strconv.ParseUint(readTrim(filepath.Join(base, "queue/nr_requests")), 10, 64)

		rotational := readTrim(filepath.Join(base, "queue/rotational")) == "1"
		transport := readTrim(filepath.Join(base, "device/transport"))
		if transport == "" {
			switch {
			case strings.HasPrefix(name, "nvme"):
				transport = "nvme"
			case strings.HasPrefix(name, "vd"):
				transport = "virtio"
			case strings.HasPrefix(name, "xvd"):
				transport = "xen"
			case strings.HasPrefix(name, "mmcblk"):
				transport = "mmc"
			}
		}

		mediaType := "ssd"
		switch {
		case transport == "nvme":
			mediaType = "nvme"
		case transport == "virtio" || transport == "xen":
			mediaType = "virtual"
		case rotational:
			mediaType = "hdd"
		}

		pciAddr, hctl := resolveBlockPCIAndHCTL(base)
		devPath := "/dev/" + name

		isVirtual := strings.HasPrefix(name, "dm-") || strings.HasPrefix(name, "md")
		blk := BlockDevice{
			Name:            name,
			Path:            devPath,
			ByIDPaths:       byID[name],
			ByPathPaths:     byPath[name],
			MediaType:       mediaType,
			Transport:       transport,
			PCIAddr:         pciAddr,
			HCTL:            hctl,
			NVMeNSID:        readTrim(filepath.Join(base, "nsid")),
			SizeBytes:       sectors * 512,
			Rotational:      rotational,
			Removable:       readTrim(filepath.Join(base, "removable")) == "1",
			ReadOnly:        readTrim(filepath.Join(base, "ro")) == "1",
			IsBootDevice:    bootDisks[name],
			IsVirtual:       isVirtual,
			LogicalSecSize:  logSec,
			PhysicalSecSize: physSec,
			OptimalIOSize:   optIO,
			DiscardMaxBytes: discard,
			QueueDepth:      qDepth,
			WriteCache:      readTrim(filepath.Join(base, "queue/write_cache")),
			Scheduler:       activeScheduler(readTrim(filepath.Join(base, "queue/scheduler"))),
			Zoned:           readTrim(filepath.Join(base, "queue/zoned")),
			Vendor:          readTrim(filepath.Join(base, "device/vendor")),
			Model:           readTrim(filepath.Join(base, "device/model")),
			Rev:             firstNonEmptyStr(readTrim(filepath.Join(base, "device/rev")), readTrim(filepath.Join(base, "device/firmware_rev"))),
			Serial:          readTrim(filepath.Join(base, "device/serial")),
			WWID:            firstNonEmptyStr(readTrim(filepath.Join(base, "wwid")), readTrim(filepath.Join(base, "device/wwid"))),
			EUI64:           readTrim(filepath.Join(base, "eui")),
			NGUID:           readTrim(filepath.Join(base, "nguid")),
			Slaves:          listDirNames(filepath.Join(base, "slaves")),
			Holders:         listDirNames(filepath.Join(base, "holders")),
		}

		// Probe raw GPT/MBR & filesystem signatures; merge with sysfs partition nodes & mounts.
		partTable, diskGUID, wholeFS, probedParts, probedOK := probeDiskLayout(devPath, logSec)
		blk.PartitionTable = partTable
		blk.DiskGUID = diskGUID
		blk.Filesystem = wholeFS

		sysParts := collectSysfsPartitions(base, name, mounts)
		if probedOK && len(probedParts) > 0 {
			sysByNum := make(map[int]PartitionInfo, len(sysParts))
			for _, sp := range sysParts {
				sysByNum[sp.Number] = sp
			}
			for i := range probedParts {
				p := &probedParts[i]
				if sp, ok := sysByNum[p.Number]; ok {
					p.Name = sp.Name
					p.Path = sp.Path
					p.MountPoint = sp.MountPoint
					p.Holders = sp.Holders
				} else {
					p.Name = linuxPartName(name, p.Number)
					p.Path = "/dev/" + p.Name
					p.MountPoint = mounts[p.Path]
				}
			}
			blk.Partitions = probedParts
		} else {
			blk.Partitions = sysParts
		}

		blk.IsEmpty = (blk.PartitionTable == "none" && blk.Filesystem == "" && len(blk.Partitions) == 0 && len(blk.Holders) == 0)
		devs = append(devs, blk)
	}
	return devs
}

func collectSysfsPartitions(diskBase, diskName string, mounts map[string]string) []PartitionInfo {
	entries, err := os.ReadDir(diskBase)
	if err != nil {
		return nil
	}
	var parts []PartitionInfo
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), diskName) {
			continue
		}
		pBase := filepath.Join(diskBase, e.Name())
		numStr := readTrim(filepath.Join(pBase, "partition"))
		if numStr == "" {
			continue
		}
		num, _ := strconv.Atoi(numStr)
		startSec, _ := strconv.ParseUint(readTrim(filepath.Join(pBase, "start")), 10, 64)
		sizeSec, _ := strconv.ParseUint(readTrim(filepath.Join(pBase, "size")), 10, 64)
		pPath := "/dev/" + e.Name()
		parts = append(parts, PartitionInfo{
			Name:       e.Name(),
			Path:       pPath,
			Number:     num,
			StartBytes: startSec * 512,
			SizeBytes:  sizeSec * 512,
			MountPoint: mounts[pPath],
			Holders:    listDirNames(filepath.Join(pBase, "holders")),
		})
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].Number < parts[j].Number })
	return parts
}

func indexDevLinks(dir string) map[string][]string {
	out := make(map[string][]string)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		resolved, err := filepath.EvalSymlinks(full)
		if err != nil {
			continue
		}
		base := filepath.Base(resolved)
		out[base] = append(out[base], full)
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

func parseProcMounts() map[string]string {
	out := make(map[string]string)
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && strings.HasPrefix(fields[0], "/dev/") {
			if realDev, err := filepath.EvalSymlinks(fields[0]); err == nil {
				out[realDev] = fields[1]
			}
			out[fields[0]] = fields[1]
		}
	}
	return out
}

func resolveBlockPCIAndHCTL(diskBase string) (pciAddr, hctl string) {
	resolved, err := filepath.EvalSymlinks(filepath.Join(diskBase, "device"))
	if err != nil {
		return "", ""
	}
	for _, seg := range strings.Split(resolved, "/") {
		// PCI address pattern: 0000:01:00.0
		if len(seg) == 12 && seg[4] == ':' && seg[7] == ':' && seg[10] == '.' {
			pciAddr = seg
		}
		// SCSI HCTL pattern: 0:0:0:0
		if strings.Count(seg, ":") == 3 {
			parts := strings.Split(seg, ":")
			allNum := true
			for _, p := range parts {
				if _, err := strconv.Atoi(p); err != nil {
					allNum = false
					break
				}
			}
			if allNum {
				hctl = seg
			}
		}
	}
	return pciAddr, hctl
}

func listDirNames(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func activeScheduler(raw string) string {
	start := strings.IndexByte(raw, '[')
	end := strings.IndexByte(raw, ']')
	if start >= 0 && end > start {
		return raw[start+1 : end]
	}
	return raw
}

func linuxPartName(disk string, num int) string {
	if len(disk) > 0 && disk[len(disk)-1] >= '0' && disk[len(disk)-1] <= '9' {
		return fmt.Sprintf("%sp%d", disk, num)
	}
	return fmt.Sprintf("%s%d", disk, num)
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func collectNVMeCtrls() []NVMeCtrl {
	entries, err := os.ReadDir("/sys/class/nvme")
	if err != nil {
		return nil
	}
	ctrls := make([]NVMeCtrl, 0, len(entries))
	for _, e := range entries {
		base := filepath.Join("/sys/class/nvme", e.Name())
		ctrls = append(ctrls, NVMeCtrl{
			Name:        e.Name(),
			Model:       readTrim(filepath.Join(base, "model")),
			Serial:      readTrim(filepath.Join(base, "serial")),
			FirmwareRev: readTrim(filepath.Join(base, "firmware_rev")),
			Transport:   readTrim(filepath.Join(base, "transport")),
			Address:     readTrim(filepath.Join(base, "address")),
			State:       readTrim(filepath.Join(base, "state")),
			SubsysNQN:   readTrim(filepath.Join(base, "subsysnqn")),
			SMART:       probeLinuxNVMeSMART(filepath.Join("/dev", e.Name())),
		})
	}
	return ctrls
}

func collectFCHosts() []FCHost {
	entries, err := os.ReadDir("/sys/class/fc_host")
	if err != nil {
		return nil
	}
	hosts := make([]FCHost, 0, len(entries))
	for _, e := range entries {
		base := filepath.Join("/sys/class/fc_host", e.Name())
		hosts = append(hosts, FCHost{
			Name:      e.Name(),
			PortName:  readTrim(filepath.Join(base, "port_name")),
			NodeName:  readTrim(filepath.Join(base, "node_name")),
			Speed:     readTrim(filepath.Join(base, "speed")),
			PortState: readTrim(filepath.Join(base, "port_state")),
		})
	}
	return hosts
}

func collectLinuxNICs() []NICInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	nics := make([]NICInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		base := filepath.Join("/sys/class/net", iface.Name)
		hasDevice := dirExists(filepath.Join(base, "device"))
		linkType := classifyLinuxNIC(base, iface.Name, hasDevice)
		isVirtual := !hasDevice || linkType == "virtual" || linkType == "bridge" || linkType == "bond" || linkType == "vlan"
		nic := NICInfo{
			Name:      iface.Name,
			MAC:       iface.HardwareAddr.String(),
			OperState: readTrim(filepath.Join(base, "operstate")),
			Carrier:   readTrim(filepath.Join(base, "carrier")),
			MTU:       iface.MTU,
			Flags:     iface.Flags.String(),
			IsVirtual: isVirtual,
			LinkType:  linkType,
			Duplex:    readTrim(filepath.Join(base, "duplex")),
		}
		if spd, err := strconv.Atoi(readTrim(filepath.Join(base, "speed"))); err == nil && spd > 0 {
			nic.SpeedMbps = spd
		}
		if drv, err := os.Readlink(filepath.Join(base, "device/driver")); err == nil {
			nic.Driver = filepath.Base(drv)
		}
		if etDrv, etVer, etFW := queryEthtoolDrvInfo(iface.Name); etDrv != "" || etVer != "" || etFW != "" {
			if nic.Driver == "" && etDrv != "" {
				nic.Driver = etDrv
			}
			nic.DriverVersion = etVer
			nic.FirmwareVersion = etFW
		}
		if dev, err := os.Readlink(filepath.Join(base, "device")); err == nil {
			nic.PCIAddr = filepath.Base(dev)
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

func collectRDMADevices() []RDMADevice {
	entries, err := os.ReadDir("/sys/class/infiniband")
	if err != nil {
		return nil
	}
	devs := make([]RDMADevice, 0, len(entries))
	for _, e := range entries {
		base := filepath.Join("/sys/class/infiniband", e.Name())
		devs = append(devs, RDMADevice{
			Name:     e.Name(),
			HCAType:  readTrim(filepath.Join(base, "hca_type")),
			FWVer:    readTrim(filepath.Join(base, "fw_ver")),
			NodeGUID: readTrim(filepath.Join(base, "node_guid")),
			NodeDesc: readTrim(filepath.Join(base, "node_desc")),
		})
	}
	return devs
}

func classifyLinuxNIC(sysBase, name string, hasDevice bool) string {
	switch {
	case dirExists(filepath.Join(sysBase, "wireless")):
		return "wifi"
	case dirExists(filepath.Join(sysBase, "bridge")):
		return "bridge"
	case dirExists(filepath.Join(sysBase, "bonding")):
		return "bond"
	case readTrim(filepath.Join(sysBase, "type")) == "32":
		return "infiniband"
	case strings.Contains(name, "."):
		return "vlan"
	case !hasDevice:
		return "virtual"
	default:
		return "ethernet"
	}
}

func collectLinuxNetworkContext(nics []NICInfo) *NetworkContext {
	nc := &NetworkContext{
		DNSServers: parseResolvConf("/etc/resolv.conf"),
	}

	// Detect PXE BOOTIF=<hwtype-mac> from /proc/cmdline.
	if data, err := os.ReadFile("/proc/cmdline"); err == nil {
		for _, field := range strings.Fields(string(data)) {
			if v, ok := strings.CutPrefix(field, "BOOTIF="); ok {
				parts := strings.Split(strings.ToLower(strings.TrimSpace(v)), "-")
				if len(parts) == 7 {
					mac := strings.Join(parts[1:], ":")
					for _, n := range nics {
						if strings.EqualFold(n.MAC, mac) {
							nc.BootInterface = n.Name
							break
						}
					}
				}
			}
		}
	}

	// Default gateway & default route interface from /proc/net/route.
	if f, err := os.Open("/proc/net/route"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 3 && fields[1] == "00000000" {
				if gwHex, err := strconv.ParseUint(fields[2], 16, 32); err == nil && gwHex != 0 {
					var b [4]byte
					binary.LittleEndian.PutUint32(b[:], uint32(gwHex))
					nc.DefaultGateway = net.IPv4(b[0], b[1], b[2], b[3]).String()
				}
				if nc.BootInterface == "" {
					nc.BootInterface = fields[0]
				}
				break
			}
		}
	}

	// Bonds from /proc/net/bonding/*.
	if entries, err := os.ReadDir("/proc/net/bonding"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			bInfo := BondInfo{Name: e.Name()}
			if f, err := os.Open(filepath.Join("/proc/net/bonding", e.Name())); err == nil {
				sc := bufio.NewScanner(f)
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if v, ok := strings.CutPrefix(line, "Bonding Mode:"); ok {
						bInfo.Mode = strings.TrimSpace(v)
					} else if v, ok := strings.CutPrefix(line, "Slave Interface:"); ok {
						bInfo.Slaves = append(bInfo.Slaves, strings.TrimSpace(v))
					}
				}
				f.Close()
			}
			nc.Bonds = append(nc.Bonds, bInfo)
		}
	}

	// VLANs from /proc/net/vlan/config.
	if f, err := os.Open("/proc/net/vlan/config"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			parts := strings.Split(sc.Text(), "|")
			if len(parts) == 3 {
				id, err := strconv.Atoi(strings.TrimSpace(parts[1]))
				if err == nil {
					nc.VLANs = append(nc.VLANs, VLANInfo{
						Name:   strings.TrimSpace(parts[0]),
						ID:     id,
						Parent: strings.TrimSpace(parts[2]),
					})
				}
			}
		}
	}

	if nc.BootInterface == "" && nc.DefaultGateway == "" && len(nc.DNSServers) == 0 && len(nc.Bonds) == 0 && len(nc.VLANs) == 0 {
		return nil
	}
	return nc
}

func parseResolvConf(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var dns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			dns = append(dns, fields[1])
		}
	}
	return dns
}

func collectIPMIDevices(smbios *SMBIOSSummary) []IPMIDevice {
	redfish := false
	if smbios != nil {
		for _, mc := range smbios.ManagementControllers {
			if mc.Redfish {
				redfish = true
				break
			}
		}
	}

	entries, err := os.ReadDir("/sys/class/ipmi")
	if err != nil {
		return nil
	}
	devs := make([]IPMIDevice, 0, len(entries))
	for _, e := range entries {
		base := filepath.Join("/sys/class/ipmi", e.Name(), "device")
		dev := IPMIDevice{
			Name:             e.Name(),
			ManufacturerID:   readTrim(filepath.Join(base, "manufacturer_id")),
			ProductID:        readTrim(filepath.Join(base, "product_id")),
			FirmwareRev:      readTrim(filepath.Join(base, "firmware_revision")),
			IPMIVersion:      readTrim(filepath.Join(base, "ipmi_version")),
			GUID:             readTrim(filepath.Join(base, "guid")),
			RedfishAvailable: redfish,
		}
		if ch, ip, mask, gw, mac, ok := probeIPMILANConfig(filepath.Join("/dev", e.Name())); ok {
			dev.LANChannel = ch
			dev.LANAddress = ip
			dev.LANNetmask = mask
			dev.LANGateway = gw
			dev.LANMAC = mac
		}
		devs = append(devs, dev)
	}
	return devs
}

func collectLinuxPowerSupplies() []PowerSupplyInfo {
	entries, err := os.ReadDir("/sys/class/power_supply")
	if err != nil {
		return nil
	}
	var out []PowerSupplyInfo
	for _, e := range entries {
		base := filepath.Join("/sys/class/power_supply", e.Name())
		attrs := make(map[string]string)
		for _, k := range []string{"online", "capacity", "voltage_now", "current_now", "power_now", "manufacturer", "model_name", "serial_number"} {
			if v := readTrim(filepath.Join(base, k)); v != "" {
				attrs[k] = v
			}
		}
		out = append(out, PowerSupplyInfo{
			Name:       e.Name(),
			Type:       readTrim(filepath.Join(base, "type")),
			Status:     readTrim(filepath.Join(base, "status")),
			Attributes: attrs,
		})
	}
	return out
}

func collectLinuxThermalZones() []ThermalZoneInfo {
	matches, _ := filepath.Glob("/sys/class/thermal/thermal_zone[0-9]*")
	sort.Strings(matches)
	var out []ThermalZoneInfo
	for _, dir := range matches {
		out = append(out, ThermalZoneInfo{
			Name:  filepath.Base(dir),
			Type:  readTrim(filepath.Join(dir, "type")),
			TempM: readTrim(filepath.Join(dir, "temp")),
		})
	}
	return out
}

func collectHWMonSensors() []HWMonSensor {
	entries, err := os.ReadDir("/sys/class/hwmon")
	if err != nil {
		return nil
	}
	var sensors []HWMonSensor
	for _, e := range entries {
		base := filepath.Join("/sys/class/hwmon", e.Name())
		chip := readTrim(filepath.Join(base, "name"))
		if chip == "" {
			chip = e.Name()
		}
		files, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		readings := make(map[string]string)
		for _, f := range files {
			n := f.Name()
			if strings.HasSuffix(n, "_input") || strings.HasSuffix(n, "_label") || strings.HasSuffix(n, "_average") {
				if v := readTrim(filepath.Join(base, n)); v != "" {
					readings[n] = v
				}
			}
		}
		if len(readings) > 0 {
			sensors = append(sensors, HWMonSensor{Chip: chip, Readings: readings})
		}
	}
	return sensors
}

func readKmsg(maxBytes int) ([]byte, error) {
	fd, err := syscall.Open("/dev/kmsg", syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)

	var out bytes.Buffer
	buf := make([]byte, 8192)
	for out.Len() < maxBytes {
		n, err := syscall.Read(fd, buf)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				break
			}
			if errors.Is(err, syscall.EPIPE) {
				continue
			}
			return out.Bytes(), err
		}
		if n == 0 {
			break
		}
		out.Write(buf[:n])
	}
	return out.Bytes(), nil
}

func collectIOMMUGroups() []byte {
	var buf bytes.Buffer
	groups, _ := filepath.Glob("/sys/kernel/iommu_groups/*/devices/*")
	sort.Strings(groups)
	for _, g := range groups {
		parts := strings.Split(g, "/")
		if len(parts) >= 7 {
			fmt.Fprintf(&buf, "group=%s device=%s\n", parts[4], parts[6])
		}
	}
	return buf.Bytes()
}

func collectEDACSummary() []byte {
	var buf bytes.Buffer
	mcs, _ := filepath.Glob("/sys/devices/system/edac/mc/mc[0-9]*")
	sort.Strings(mcs)
	for _, mc := range mcs {
		name := filepath.Base(mc)
		ce := readTrim(filepath.Join(mc, "ce_count"))
		ue := readTrim(filepath.Join(mc, "ue_count"))
		size := readTrim(filepath.Join(mc, "size_mb"))
		mcName := readTrim(filepath.Join(mc, "mc_name"))
		fmt.Fprintf(&buf, "%s name=%q size_mb=%s ce=%s ue=%s\n", name, mcName, size, ce, ue)
	}
	return buf.Bytes()
}

func archiveDir(tw *tar.Writer, srcDir, dstPrefix string, maxFileSize int64, manifest *Manifest) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		dst := filepath.Join(dstPrefix, e.Name())
		if err := archiveSingleFile(tw, filepath.Join(srcDir, e.Name()), dst, maxFileSize); err != nil {
			manifest.Warnings = append(manifest.Warnings, "archive "+dst+": "+err.Error())
		}
	}
}

func archiveGlob(tw *tar.Writer, pattern, dstPrefix string, maxFileSize int64, manifest *Manifest) {
	matches, _ := filepath.Glob(pattern)
	for _, p := range matches {
		dst := filepath.Join(dstPrefix, filepath.Base(p))
		if err := archiveSingleFile(tw, p, dst, maxFileSize); err != nil {
			manifest.Warnings = append(manifest.Warnings, "archive "+dst+": "+err.Error())
		}
	}
}

func archiveSingleFile(tw *tar.Writer, srcPath, dstName string, maxSize int64) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSize))
	if err != nil || len(data) == 0 {
		return nil
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:    dstName,
		Mode:    0o644,
		Size:    int64(len(data)),
		ModTime: time.Now().UTC(),
	}); err != nil {
		return err
	}
	_, err = tw.Write(data)
	return err
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readTrimDefault(path, def string) string {
	if v := readTrim(path); v != "" {
		return v
	}
	return def
}

func dirExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}
