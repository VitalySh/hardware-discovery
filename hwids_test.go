package main

import "testing"

func TestEnrichAndPlanOfflineDBAndBootDiskFiltering(t *testing.T) {
	m := &Manifest{
		SchemaVersion: "3.0",
		OS:            "linux",
		Arch:          "amd64",
		System:        SystemInfo{UEFI: true, BootMode: "uefi", TPMVersion: "2"},
		PCIDevices: []PCIDevice{
			{Slot: "0000:01:00.0", VendorID: "8086", DeviceID: "1521", Class: "020000", Revision: "01", Driver: "igb"},
			{Slot: "0000:00:1f.0", VendorID: "8086", DeviceID: "a145", Class: "060100"}, // Bridge (Other)
		},
		NICs: []NICInfo{
			{Name: "eth0", MAC: "aa:bb:cc:dd:ee:ff", PCIAddr: "0000:01:00.0", OperState: "up", SpeedMbps: 1000},
			{Name: "docker0", MAC: "02:42:ac:11:00:01", IsVirtual: true, LinkType: "virtual"},
		},
		BlockDevices: []BlockDevice{
			{Name: "nvme0n1", SizeBytes: 500 << 30, Transport: "nvme", MediaType: "nvme", WWID: "eui.001"},
			{Name: "sda", SizeBytes: 500 << 30, Transport: "fc", MediaType: "ssd", WWID: "eui.001"}, // Multipath dup
			{Name: "dm-0", SizeBytes: 500 << 30, IsVirtual: true, MediaType: "virtual"},
			{Name: "sdb", SizeBytes: 32 << 30, Removable: true},
		},
	}

	normalizeManifest(m)
	enrichAndPlan(m)

	if m.PCIDevices[0].VendorName == "" || m.PCIDevices[0].ClassName == "" {
		t.Fatalf("expected embedded PCI DB enrichment, got %+v", m.PCIDevices[0])
	}
	if len(m.PCIDevices[0].WindowsHWIDs) == 0 || m.PCIDevices[0].LinuxModalias == "" {
		t.Fatalf("expected HWIDs & modalias, got %+v", m.PCIDevices[0])
	}
	if m.OSTargets == nil {
		t.Fatal("expected OSTargets")
	}
	// Only nvme0n1 should survive boot disk filtering (multipath dup, virtual dm-0, removable sdb excluded)
	if len(m.OSTargets.Linux.BootDiskCandidates) != 1 || m.OSTargets.Linux.BootDiskCandidates[0].Name != "nvme0n1" {
		t.Fatalf("unexpected Linux BootDiskCandidates: %+v", m.OSTargets.Linux.BootDiskCandidates)
	}
	if len(m.OSTargets.Windows.OtherDrivers) != 1 {
		t.Fatalf("expected class 06 bridge in Windows.OtherDrivers, got %+v", m.OSTargets.Windows.OtherDrivers)
	}
	if len(m.OSTargets.Linux.NetworkControllers) != 1 || m.OSTargets.Linux.NetworkControllers[0].MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected NIC correlated to PCI slot, got %+v", m.OSTargets.Linux.NetworkControllers)
	}
}
