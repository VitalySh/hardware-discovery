package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLiveManifestSchemaConformance(t *testing.T) {
	m := collectManifest()

	if m.SchemaVersion != "3.0" {
		t.Fatalf("SchemaVersion = %q, want 3.0", m.SchemaVersion)
	}
	if m.PrivilegeLevel != "elevated" && m.PrivilegeLevel != "unprivileged" {
		t.Fatalf("invalid PrivilegeLevel %q", m.PrivilegeLevel)
	}
	if id := sanitizeHostID(&m); id == "" || id == "unknown-host" {
		t.Fatalf("invalid host id %q", id)
	}
	if m.Capabilities == nil {
		t.Fatal("Capabilities is nil")
	}
	if m.Capabilities.BootMode != "uefi" && m.Capabilities.BootMode != "bios" {
		t.Fatalf("invalid Capabilities.BootMode %q", m.Capabilities.BootMode)
	}
	if m.CPU.ISALevel == "" {
		t.Fatal("expected non-empty CPU.ISALevel")
	}
	for _, flag := range m.CPU.Flags {
		if flag != strings.ToLower(flag) {
			t.Fatalf("non-lowercase CPU flag %q", flag)
		}
	}

	validTransports := []string{"nvme", "sata", "sas", "usb", "virtio", "xen", "fc", "iscsi", "mmc", "virtual", "unknown"}
	validMedia := []string{"nvme", "ssd", "hdd", "virtual", "unknown"}
	validPartTables := []string{"gpt", "mbr", "none", "unknown"}
	validLinkTypes := []string{"ethernet", "wifi", "infiniband", "bridge", "bond", "vlan", "virtual", "unknown"}

	virtualDisks := make(map[string]bool)
	for _, b := range m.BlockDevices {
		if !slices.Contains(validTransports, b.Transport) {
			t.Errorf("disk %s: invalid Transport %q", b.Name, b.Transport)
		}
		if !slices.Contains(validMedia, b.MediaType) {
			t.Errorf("disk %s: invalid MediaType %q", b.Name, b.MediaType)
		}
		if !slices.Contains(validPartTables, b.PartitionTable) {
			t.Errorf("disk %s: invalid PartitionTable %q", b.Name, b.PartitionTable)
		}
		if b.IsVirtual {
			virtualDisks[b.Name] = true
		}
	}

	if m.OSTargets != nil {
		for _, cand := range m.OSTargets.Linux.BootDiskCandidates {
			if virtualDisks[cand.Name] {
				t.Errorf("virtual disk %q leaked into BootDiskCandidates", cand.Name)
			}
		}
	}

	for _, n := range m.NICs {
		if !slices.Contains(validLinkTypes, n.LinkType) {
			t.Errorf("nic %s: invalid LinkType %q", n.Name, n.LinkType)
		}
	}
}

func TestManifestMatchesJSONSchemaNoDrift(t *testing.T) {
	schemaBytes, err := os.ReadFile("schema/manifest.schema.json")
	if err != nil {
		t.Fatalf("read schema/manifest.schema.json: %v", err)
	}
	var schemaDoc map[string]any
	if err := json.Unmarshal(schemaBytes, &schemaDoc); err != nil {
		t.Fatalf("parse schema/manifest.schema.json: %v", err)
	}

	// 1. Validate live host manifest.
	live := collectManifest()
	validateManifestAgainstSchema(t, "live", &live, schemaDoc)

	// 2. Validate synthetic fully-populated manifest covering Linux, Windows, and macOS fields.
	full := Manifest{
		SchemaVersion:  "3.0",
		CollectedAt:    time.Now().UTC(),
		PrivilegeLevel: "elevated",
		OS:             "linux",
		Arch:           "amd64",
		Hostname:       "node-01",
		Kernel:         "Linux 6.18",
		System: SystemInfo{
			UUID: "550e8400-e29b-41d4-a716-446655440000", Serial: "SN1", Vendor: "Supermicro",
			Product: "SYS-111C", BoardVendor: "Supermicro", BoardName: "H13", BoardSerial: "BS1",
			ChassisType: "17", BIOSVersion: "2.1", BIOSDate: "01/01/2026", OSVersion: "Alpine",
			BootMode: "uefi", UEFI: true, UEFIBits: "64", SecureBoot: true, SetupMode: false,
			TPMVersion: "2.0", IsVM: false, Hypervisor: "", SerialConsole: "ttyS0,115200n8",
		},
		CPU: CPUInfo{
			Arch: "amd64", ISALevel: "x86-64-v4", LogicalCores: 32, PhysicalCores: 16, PhysicalSockets: 1,
			Model: "EPYC", VendorID: "AuthenticAMD", Microcode: "0x1", Flags: []string{"sse4_2", "popcnt"},
			SMTActive: "1", L1ICacheBytes: 32768, L1DCacheBytes: 32768, L2CacheBytes: 1048576, L3CacheBytes: 33554432,
			PageSizeBytes: 4096, Caches: []CacheInfo{{Level: "L1", Type: "Data", Size: "32K", Ways: "8"}},
		},
		MemoryBytes: 64 << 30,
		DIMMs:       []DIMMInfo{{Locator: "DIMMA1", BankLocator: "BANK0", SizeMiB: 65536, SpeedMTs: 4800, ConfigMTs: 4800, Manufacturer: "Samsung", Serial: "S1", PartNumber: "P1"}},
		NUMANodes:   []NUMANode{{ID: 0, CPUList: "0-31", Distance: "10"}},
		PCIDevices:  []PCIDevice{{Slot: "0000:01:00.0", Name: "NIC", Class: "020000", VendorID: "8086", DeviceID: "1521", SubsysVendorID: "8086", SubsysDeviceID: "0001", Revision: "01", NUMANode: 0, IOMMUGroup: "1", LinkSpeed: "5 GT/s", LinkWidth: "4", MaxLinkSpeed: "5 GT/s", MaxLinkWidth: "4", SRIOVTotalVFs: 8, SRIOVNumVFs: 0, Driver: "igb"}},
		GPUs:        []GPUInfo{{Name: "card0", Vendor: "AMD", Model: "MI300", PCIAddr: "0000:02:00.0", CoreCount: 16, Connectors: []string{"HDMI-A-1:disconnected"}}},
		USBDevices:  []USBDevice{{BusPath: "1-1", VendorID: "046d", ProductID: "c52b", DeviceClass: "00", SpeedMbps: "480", Manufacturer: "Logitech", Product: "Receiver", Serial: "U1"}},
		BlockDevices: []BlockDevice{{
			Name: "nvme0n1", Path: "/dev/nvme0n1", ByIDPaths: []string{"/dev/disk/by-id/nvme-1"}, ByPathPaths: []string{"/dev/disk/by-path/pci-1"},
			MediaType: "nvme", Transport: "nvme", PCIAddr: "0000:03:00.0", HCTL: "0:0:0:0", NVMeNSID: "1",
			SizeBytes: 500 << 30, Rotational: false, Removable: false, ReadOnly: false, IsBootDevice: true, IsVirtual: false, MultipathGroup: "",
			LogicalSecSize: 512, PhysicalSecSize: 4096, OptimalIOSize: 4096, DiscardMaxBytes: 1 << 30, QueueDepth: 128,
			WriteCache: "write back", Scheduler: "none", Zoned: "none", Vendor: "Samsung", Model: "PM9A3", Rev: "GDC", Serial: "S1",
			WWID: "eui.001", EUI64: "001", NGUID: "001", PartitionTable: "gpt", DiskGUID: "1111", Filesystem: "", IsEmpty: false,
			Slaves: []string{"s0"}, Holders: []string{"h0"},
			Partitions: []PartitionInfo{{Name: "nvme0n1p1", Path: "/dev/nvme0n1p1", Number: 1, StartBytes: 1048576, SizeBytes: 512 << 20, TypeGUID: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", TypeCode: "0xef", TypeName: "EFI System", PartUUID: "2222", PartLabel: "ESP", Bootable: true, Filesystem: "vfat", MountPoint: "/boot/efi", Holders: []string{"h1"}}},
		}},
		Mounts: []MountInfo{{Device: "/dev/nvme0n1p1", MountPoint: "/boot/efi", FSType: "vfat", TotalBytes: 512 << 20, FreeBytes: 400 << 20, AvailBytes: 400 << 20}},
		NVMeCtrls: []NVMeCtrl{{
			Name: "nvme0", Model: "PM9A3", Serial: "S1", FirmwareRev: "GDC", Transport: "pcie", Address: "0000:03:00.0", State: "live", SubsysNQN: "nqn.1",
			SMART: &NVMeSMART{CriticalWarning: 0, TempCelsius: 38, AvailSparePct: 100, PercentUsed: 2, PowerCycles: 10, PowerOnHours: 500, UnsafeShutdowns: 1, MediaErrors: 0},
		}},
		FCHosts: []FCHost{{Name: "host0", PortName: "0x1", NodeName: "0x2", Speed: "16 Gbit", PortState: "Online"}},
		NICs: []NICInfo{{
			Name: "eth0", MAC: "aa:bb:cc:dd:ee:ff", OperState: "up", Carrier: "1", MTU: 1500, Flags: "up",
			IsVirtual: false, LinkType: "ethernet", SpeedMbps: 10000, Duplex: "full", Driver: "igb",
			DriverVersion: "5.15", FirmwareVersion: "1.63", PCIAddr: "0000:01:00.0", Addrs: []string{"10.0.0.10/24"},
		}},
		Network: &NetworkContext{
			BootInterface: "eth0", DefaultGateway: "10.0.0.1", DNSServers: []string{"1.1.1.1"},
			Bonds: []BondInfo{{Name: "bond0", Mode: "802.3ad", Slaves: []string{"eth0"}}},
			VLANs: []VLANInfo{{Name: "eth0.100", Parent: "eth0", ID: 100}},
		},
		RDMADevices: []RDMADevice{{Name: "mlx5_0", HCAType: "MT4123", FWVer: "20.31", NodeGUID: "0001", NodeDesc: "host"}},
		IPMI: []IPMIDevice{{
			Name: "ipmi0", ManufacturerID: "10876", ProductID: "0x1234", FirmwareRev: "1.0", IPMIVersion: "2.0", GUID: "g1",
			LANChannel: 1, LANAddress: "10.0.1.50", LANNetmask: "255.255.255.0", LANGateway: "10.0.1.1", LANMAC: "0c:c4:7a:11:22:33", RedfishAvailable: true,
		}},
		PowerSupplies: []PowerSupplyInfo{{Name: "PSU1", Type: "Mains", Status: "Online", Attributes: map[string]string{"online": "1"}}},
		ThermalZones:  []ThermalZoneInfo{{Name: "thermal_zone0", Type: "x86_pkg_temp", TempM: "42000"}},
		Sensors:       []HWMonSensor{{Chip: "k10temp", Readings: map[string]string{"temp1_input": "42000"}}},
		SMBIOS: &SMBIOSSummary{
			Processors:            []SMBIOSProcessor{{Socket: "CPU0", Manufacturer: "AMD", Version: "EPYC", MaxMHz: 3800, CurrentMHz: 2400, CoreCount: 16, ThreadCount: 32, Serial: "S", PartNumber: "P"}},
			Slots:                 []SMBIOSSlot{{Designation: "PCIe1", Type: 0xa5, DataWidth: 0x0d, Usage: 0x04}},
			PSUs:                  []SMBIOSPSU{{Location: "Bay1", DeviceName: "PSU1", Manufacturer: "Delta", Serial: "S", ModelPart: "M", MaxWatts: 800}},
			ManagementControllers: []SMBIOSManagementController{{InterfaceType: 0x40, InterfaceName: "Network Host Interface (Redfish)", Redfish: true}},
		},
		Warnings: []string{"sample"},
	}
	normalizeManifest(&full)
	enrichAndPlan(&full)
	validateManifestAgainstSchema(t, "synthetic", &full, schemaDoc)
}

func validateManifestAgainstSchema(t *testing.T, label string, m *Manifest, schemaDoc map[string]any) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("%s: marshal manifest: %v", label, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: unmarshal manifest: %v", label, err)
	}
	validateObjectRecursive(t, label, doc, schemaDoc)
}

func validateObjectRecursive(t *testing.T, path string, obj map[string]any, schema map[string]any) {
	t.Helper()
	props, hasProps := schema["properties"].(map[string]any)
	if !hasProps {
		return
	}
	for k, val := range obj {
		subSchemaRaw, exists := props[k]
		if !exists {
			t.Errorf("%s.%s: emitted JSON key is not documented in schema/manifest.schema.json", path, k)
			continue
		}
		subSchema, ok := subSchemaRaw.(map[string]any)
		if !ok {
			continue
		}
		switch v := val.(type) {
		case map[string]any:
			validateObjectRecursive(t, path+"."+k, v, subSchema)
		case []any:
			if itemSchema, ok := subSchema["items"].(map[string]any); ok {
				for idx, elem := range v {
					if elemMap, ok := elem.(map[string]any); ok {
						validateObjectRecursive(t, path+"."+k+"[]", elemMap, itemSchema)
						if idx > 2 {
							break
						}
					}
				}
			}
		}
	}
	if reqs, ok := schema["required"].([]any); ok {
		for _, r := range reqs {
			rk := r.(string)
			if _, exists := obj[rk]; !exists {
				t.Errorf("%s.%s: required schema key missing from emitted JSON", path, rk)
			}
		}
	}
}
