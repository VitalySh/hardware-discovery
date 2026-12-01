package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

//go:embed data/pci.ids.gz
var embeddedPCIIDsGZ []byte

//go:embed data/usb.ids.gz
var embeddedUSBIDsGZ []byte

// --- Internal ID Databases ---

type pciDB struct {
	vendors    map[string]string
	devices    map[string]string
	subsystems map[string]string
	classes    map[string]string
	subclasses map[string]string
	progifs    map[string]string
}

type usbDB struct {
	vendors  map[string]string
	products map[string]string
}

// enrichAndPlan resolves PCI/USB vendor & device names, synthesizes Windows PnP HWIDs
// and Linux modalias strings, and populates Manifest.OSTargets for Linux, Darwin, and Windows.
func enrichAndPlan(m *Manifest) {
	pdb := loadPCIDB(embeddedPCIIDsGZ)
	udb := loadUSBDB(embeddedUSBIDsGZ)

	for i := range m.PCIDevices {
		d := &m.PCIDevices[i]
		ven := normHex(d.VendorID, 4)
		dev := normHex(d.DeviceID, 4)
		sven := normHex(d.SubsysVendorID, 4)
		sdev := normHex(d.SubsysDeviceID, 4)
		rev := normHex(d.Revision, 2)
		cls6 := normHex(d.Class, 6)

		d.VendorID, d.DeviceID = ven, dev
		if sven != "" && sven != "0000" {
			d.SubsysVendorID = sven
		}
		if sdev != "" && sdev != "0000" {
			d.SubsysDeviceID = sdev
		}
		if rev != "" {
			d.Revision = rev
		}
		if cls6 != "" {
			d.Class = cls6
		}

		d.VendorName = pdb.vendors[ven]
		d.DeviceName = pdb.devices[ven+":"+dev]
		if sven != "" && sven != "0000" {
			d.SubsysVendorName = pdb.vendors[sven]
			d.SubsysName = pdb.subsystems[ven+":"+dev+":"+sven+":"+sdev]
		}
		if len(cls6) == 6 {
			d.ClassName = pdb.classes[cls6[:2]]
			d.SubclassName = pdb.subclasses[cls6[:4]]
			d.ProgIFName = pdb.progifs[cls6]
		}

		d.WindowsHWIDs = buildPCIWindowsHWIDs(ven, dev, sven, sdev, rev, cls6)
		d.LinuxModalias = buildPCIModalias(ven, dev, sven, sdev, cls6)
	}

	for i := range m.USBDevices {
		u := &m.USBDevices[i]
		vid := normHex(u.VendorID, 4)
		pid := normHex(u.ProductID, 4)
		u.VendorID, u.ProductID = vid, pid
		u.VendorName = udb.vendors[vid]
		u.ProductName = udb.products[vid+":"+pid]
		if vid != "" && pid != "" {
			u.WindowsHWIDs = []string{
				fmt.Sprintf(`USB\VID_%s&PID_%s`, strings.ToUpper(vid), strings.ToUpper(pid)),
			}
		}
	}

	m.OSTargets = &OSTargets{
		Linux:   buildLinuxTarget(m),
		Darwin:  buildDarwinTarget(m),
		Windows: buildWindowsTarget(m),
	}
}

func buildLinuxTarget(m *Manifest) LinuxTargetPlan {
	uefi := m.System.UEFI || m.System.BootMode == "uefi"
	bootMode, partTable := "bios", "mbr"
	if uefi {
		bootMode, partTable = "uefi", "gpt"
	}

	arch := m.Arch
	switch arch {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	}

	plan := LinuxTargetPlan{
		Arch:               arch,
		BootMode:           bootMode,
		PartitionTable:     partTable,
		BootDiskCandidates: buildBootDiskCandidates(m.BlockDevices),
	}

	nicByPCI := indexNICsByPCI(m.NICs)
	modSet := make(map[string]struct{})

	for _, d := range m.PCIDevices {
		if d.Driver != "" {
			modSet[d.Driver] = struct{}{}
		}
		if len(d.Class) < 2 {
			continue
		}
		ctrl := LinuxPCIController{
			Slot:         d.Slot,
			VendorID:     d.VendorID,
			VendorName:   d.VendorName,
			DeviceID:     d.DeviceID,
			DeviceName:   d.DeviceName,
			ClassName:    d.ClassName,
			SubclassName: d.SubclassName,
			Driver:       d.Driver,
			Modalias:     d.LinuxModalias,
		}
		switch d.Class[:2] {
		case "01":
			plan.StorageControllers = append(plan.StorageControllers, ctrl)
		case "02":
			nt := LinuxNICTarget{PCI: ctrl}
			if nic, ok := nicByPCI[d.Slot]; ok {
				nt.Interface = nic.Name
				nt.MAC = nic.MAC
				nt.OperState = nic.OperState
				nt.SpeedMbps = nic.SpeedMbps
			}
			plan.NetworkControllers = append(plan.NetworkControllers, nt)
		case "03":
			plan.GPUControllers = append(plan.GPUControllers, ctrl)
		case "06", "07", "08", "0c", "0d":
			plan.OtherControllers = append(plan.OtherControllers, ctrl)
		}
	}

	for mod := range modSet {
		plan.ActiveModules = append(plan.ActiveModules, mod)
	}
	sort.Strings(plan.ActiveModules)
	return plan
}

func buildWindowsTarget(m *Manifest) WindowsTargetPlan {
	uefi := m.System.UEFI || m.System.BootMode == "uefi"
	bootMode, partStyle := "bios", "MBR"
	if uefi {
		bootMode, partStyle = "uefi", "GPT"
	}

	plan := WindowsTargetPlan{
		Arch:               m.Arch,
		BootMode:           bootMode,
		PartitionStyle:     partStyle,
		BootDiskCandidates: buildBootDiskCandidates(m.BlockDevices),
	}

	nicByPCI := indexNICsByPCI(m.NICs)
	for _, d := range m.PCIDevices {
		if len(d.Class) < 2 || len(d.WindowsHWIDs) == 0 {
			continue
		}
		drv := WindowsDriverTarget{
			Slot:         d.Slot,
			VendorID:     d.VendorID,
			VendorName:   d.VendorName,
			DeviceID:     d.DeviceID,
			DeviceName:   d.DeviceName,
			ClassName:    d.ClassName,
			SubclassName: d.SubclassName,
			HardwareIDs:  d.WindowsHWIDs,
		}
		switch d.Class[:2] {
		case "01":
			plan.StorageDrivers = append(plan.StorageDrivers, drv)
		case "02":
			nt := WindowsNICTarget{Driver: drv}
			if nic, ok := nicByPCI[d.Slot]; ok {
				nt.MAC = nic.MAC
				nt.OperState = nic.OperState
				nt.SpeedMbps = nic.SpeedMbps
			}
			plan.NetworkDrivers = append(plan.NetworkDrivers, nt)
		case "03":
			plan.GPUDrivers = append(plan.GPUDrivers, drv)
		case "06", "07", "08", "0c", "0d":
			plan.OtherDrivers = append(plan.OtherDrivers, drv)
		}
	}

	for _, u := range m.USBDevices {
		if len(u.WindowsHWIDs) == 0 {
			continue
		}
		plan.USBDrivers = append(plan.USBDrivers, WindowsDriverTarget{
			VendorID:    u.VendorID,
			VendorName:  u.VendorName,
			DeviceID:    u.ProductID,
			DeviceName:  u.ProductName,
			HardwareIDs: u.WindowsHWIDs,
		})
	}

	return plan
}

func buildDarwinTarget(m *Manifest) DarwinTargetPlan {
	isApple := m.OS == "darwin" || strings.Contains(strings.ToLower(m.System.Vendor), "apple")
	arch := m.Arch
	if arch == "amd64" {
		arch = "x86_64"
	}

	plan := DarwinTargetPlan{
		AppleHardware:      isApple,
		AppleSilicon:       m.System.AppleSilicon,
		Arch:               arch,
		ModelIdentifier:    m.System.Product,
		BoardID:            m.System.BoardName,
		CurrentOSVersion:   m.System.OSVersion,
		BootDiskCandidates: buildBootDiskCandidates(m.BlockDevices),
	}

	if !isApple {
		plan.CompatibilityNotes = append(plan.CompatibilityNotes,
			"non-Apple hardware detected; native macOS installation is unsupported",
		)
	}
	return plan
}

func detectVirtCaps(m *Manifest) []string {
	var caps []string
	for _, flag := range []string{"vmx", "svm"} {
		if slices.Contains(m.CPU.Flags, flag) {
			caps = append(caps, flag)
		}
	}
	for _, d := range m.PCIDevices {
		if d.IOMMUGroup != "" {
			caps = append(caps, "iommu")
			break
		}
	}
	return caps
}

func indexNICsByPCI(nics []NICInfo) map[string]NICInfo {
	out := make(map[string]NICInfo, len(nics))
	for _, n := range nics {
		if n.PCIAddr != "" && !n.IsVirtual {
			out[n.PCIAddr] = n
		}
	}
	return out
}

// buildBootDiskCandidates selects non-virtual, writable, non-removable physical disks,
// deduplicating multipath LUNs sharing a WWID and excluding removable live boot media.
func buildBootDiskCandidates(blocks []BlockDevice) []BootDiskCandidate {
	seenWWID := make(map[string]struct{})
	var out []BootDiskCandidate
	for _, blk := range blocks {
		if blk.Removable || blk.ReadOnly || blk.IsVirtual || blk.SizeBytes == 0 {
			continue
		}
		if blk.MediaType == "virtual" || blk.Transport == "virtual" {
			continue
		}
		if blk.WWID != "" {
			if _, dup := seenWWID[blk.WWID]; dup {
				continue
			}
			seenWWID[blk.WWID] = struct{}{}
		}
		out = append(out, BootDiskCandidate{
			Name:           blk.Name,
			Path:           blk.Path,
			Transport:      blk.Transport,
			MediaType:      blk.MediaType,
			Model:          blk.Model,
			Serial:         blk.Serial,
			WWID:           blk.WWID,
			NGUID:          blk.NGUID,
			EUI64:          blk.EUI64,
			PCIAddr:        blk.PCIAddr,
			NVMeNSID:       blk.NVMeNSID,
			HCTL:           blk.HCTL,
			SizeBytes:      blk.SizeBytes,
			Rotational:     blk.Rotational,
			PartitionTable: blk.PartitionTable,
			IsEmpty:        blk.IsEmpty,
			PartitionCount: len(blk.Partitions),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// buildPCIWindowsHWIDs generates standard Windows PnP Hardware IDs ordered from most to least specific.
func buildPCIWindowsHWIDs(ven, dev, sven, sdev, rev, cls6 string) []string {
	if ven == "" || dev == "" {
		return nil
	}
	V, D := strings.ToUpper(ven), strings.ToUpper(dev)
	SV, SD := strings.ToUpper(sven), strings.ToUpper(sdev)
	R := strings.ToUpper(rev)

	var ids []string
	hasSubsys := SV != "" && SV != "0000" && SD != "" && SD != "0000"
	if hasSubsys && R != "" {
		ids = append(ids, fmt.Sprintf(`PCI\VEN_%s&DEV_%s&SUBSYS_%s%s&REV_%s`, V, D, SD, SV, R))
	}
	if hasSubsys {
		ids = append(ids, fmt.Sprintf(`PCI\VEN_%s&DEV_%s&SUBSYS_%s%s`, V, D, SD, SV))
	}
	if R != "" {
		ids = append(ids, fmt.Sprintf(`PCI\VEN_%s&DEV_%s&REV_%s`, V, D, R))
	}
	ids = append(ids, fmt.Sprintf(`PCI\VEN_%s&DEV_%s`, V, D))
	if len(cls6) == 6 {
		C := strings.ToUpper(cls6)
		ids = append(ids, fmt.Sprintf(`PCI\VEN_%s&DEV_%s&CC_%s`, V, D, C))
		ids = append(ids, fmt.Sprintf(`PCI\CC_%s`, C[:4]))
	}
	return ids
}

func buildPCIModalias(ven, dev, sven, sdev, cls6 string) string {
	if ven == "" || dev == "" {
		return ""
	}
	if sven == "" {
		sven = "0000"
	}
	if sdev == "" {
		sdev = "0000"
	}
	bc, sc, pi := "00", "00", "00"
	if len(cls6) == 6 {
		bc, sc, pi = cls6[0:2], cls6[2:4], cls6[4:6]
	}
	return fmt.Sprintf("pci:v0000%sd0000%ssv0000%ssd0000%sbc%ssc%si%s",
		strings.ToUpper(ven), strings.ToUpper(dev),
		strings.ToUpper(sven), strings.ToUpper(sdev),
		strings.ToUpper(bc), strings.ToUpper(sc), strings.ToUpper(pi),
	)
}

func normHex(raw string, width int) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return ""
	}
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return strings.ToLower(s)
	}
	return fmt.Sprintf("%0*x", width, v)
}

func loadPCIDB(gzData []byte) *pciDB {
	db := &pciDB{
		vendors:    make(map[string]string, 2500),
		devices:    make(map[string]string, 25000),
		subsystems: make(map[string]string, 15000),
		classes:    make(map[string]string, 32),
		subclasses: make(map[string]string, 256),
		progifs:    make(map[string]string, 256),
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return db
	}
	defer zr.Close()

	var curVen, curDev, curCls, curSub string
	inClass := false

	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.HasPrefix(line, "C ") {
			inClass = true
			if id, name, ok := cutSpace(strings.TrimSpace(line[2:])); ok && len(id) == 2 {
				curCls = strings.ToLower(id)
				db.classes[curCls] = name
			}
			continue
		}
		if inClass {
			switch {
			case strings.HasPrefix(line, "\t\t"):
				if id, name, ok := cutSpace(strings.TrimSpace(line[2:])); ok && len(id) == 2 && curCls != "" && curSub != "" {
					db.progifs[curCls+curSub+strings.ToLower(id)] = name
				}
			case strings.HasPrefix(line, "\t"):
				if id, name, ok := cutSpace(strings.TrimSpace(line[1:])); ok && len(id) == 2 && curCls != "" {
					curSub = strings.ToLower(id)
					db.subclasses[curCls+curSub] = name
				}
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "\t\t"):
			if sv, afterSV, ok := cutSpace(strings.TrimSpace(line[2:])); ok && len(sv) == 4 {
				if sd, name, ok := cutSpace(strings.TrimSpace(afterSV)); ok && len(sd) == 4 && curVen != "" && curDev != "" {
					db.subsystems[curVen+":"+curDev+":"+strings.ToLower(sv)+":"+strings.ToLower(sd)] = name
				}
			}
		case strings.HasPrefix(line, "\t"):
			if id, name, ok := cutSpace(strings.TrimSpace(line[1:])); ok && len(id) == 4 && curVen != "" {
				curDev = strings.ToLower(id)
				db.devices[curVen+":"+curDev] = name
			}
		default:
			if id, name, ok := cutSpace(line); ok && len(id) == 4 {
				curVen = strings.ToLower(id)
				curDev = ""
				db.vendors[curVen] = name
			}
		}
	}
	return db
}

func loadUSBDB(gzData []byte) *usbDB {
	db := &usbDB{
		vendors:  make(map[string]string, 4000),
		products: make(map[string]string, 25000),
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return db
	}
	defer zr.Close()

	var curVen string
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] != '\t' && len(line) >= 2 && (line[1] == ' ' || (len(line) >= 3 && line[2] == ' ')) {
			break
		}
		if strings.HasPrefix(line, "\t\t") {
			continue
		}
		if strings.HasPrefix(line, "\t") {
			if id, name, ok := cutSpace(strings.TrimSpace(line[1:])); ok && len(id) == 4 && curVen != "" {
				db.products[curVen+":"+strings.ToLower(id)] = name
			}
			continue
		}
		if id, name, ok := cutSpace(line); ok && len(id) == 4 {
			curVen = strings.ToLower(id)
			db.vendors[curVen] = name
		}
	}
	return db
}

func cutSpace(s string) (string, string, bool) {
	i := strings.IndexAny(s, " \t")
	if i <= 0 {
		return "", "", false
	}
	return s[:i], strings.TrimSpace(s[i+1:]), true
}
