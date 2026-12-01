package main

import "time"

type Config struct {
	Mode       string // "auto", "registry", "direct", "local", "serve"
	Endpoint   string
	Method     string // "PUT" (default) or "POST" for direct mode
	Token      string
	CACert     string
	OutputDir  string
	ListenAddr string
	Insecure   bool
	MaxRetries int
}

// platformArtifacts holds per-run raw platform data collected during manifest population
// so archivePlatformBundle can write it without package-level global state.
type platformArtifacts struct {
	darwinServiceGZ     []byte
	darwinServiceSize   int64
	darwinDevTreeGZ     []byte
	darwinDevTreeSize   int64
	windowsSMBIOSRaw    []byte
	windowsRawSnapshots map[string][]byte
}

type Manifest struct {
	SchemaVersion  string            `json:"schema_version"`
	CollectedAt    time.Time         `json:"collected_at"`
	PrivilegeLevel string            `json:"privilege_level,omitempty"` // "elevated", "unprivileged"
	OS             string            `json:"os"`
	Arch           string            `json:"arch"`
	Hostname       string            `json:"hostname"`
	Kernel         string            `json:"kernel"`
	System         SystemInfo        `json:"system"`
	Capabilities   *Capabilities     `json:"capabilities,omitempty"`
	CPU            CPUInfo           `json:"cpu"`
	MemoryBytes    uint64            `json:"memory_bytes"`
	DIMMs          []DIMMInfo        `json:"dimms,omitempty"`
	NUMANodes      []NUMANode        `json:"numa_nodes,omitempty"`
	PCIDevices     []PCIDevice       `json:"pci_devices,omitempty"`
	GPUs           []GPUInfo         `json:"gpus,omitempty"`
	USBDevices     []USBDevice       `json:"usb_devices,omitempty"`
	BlockDevices   []BlockDevice     `json:"block_devices,omitempty"`
	Mounts         []MountInfo       `json:"mounts,omitempty"`
	NVMeCtrls      []NVMeCtrl        `json:"nvme_controllers,omitempty"`
	FCHosts        []FCHost          `json:"fc_hosts,omitempty"`
	NICs           []NICInfo         `json:"nics,omitempty"`
	Network        *NetworkContext   `json:"network,omitempty"`
	RDMADevices    []RDMADevice      `json:"rdma_devices,omitempty"`
	IPMI           []IPMIDevice      `json:"ipmi_devices,omitempty"`
	PowerSupplies  []PowerSupplyInfo `json:"power_supplies,omitempty"`
	ThermalZones   []ThermalZoneInfo `json:"thermal_zones,omitempty"`
	Sensors        []HWMonSensor     `json:"sensors,omitempty"`
	SMBIOS         *SMBIOSSummary    `json:"smbios,omitempty"`
	OSTargets      *OSTargets        `json:"os_targets,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
}

// Capabilities is a release-agnostic hardware & firmware capability summary
// consumed by external unattended provisioners to evaluate target-OS rules.
type Capabilities struct {
	Arch         string   `json:"arch"`
	ISALevel     string   `json:"isa_level,omitempty"` // "x86-64-v1".."x86-64-v4", "armv8", "armv9"
	BootMode     string   `json:"boot_mode"`           // "uefi", "bios"
	UEFI         bool     `json:"uefi"`
	SecureBoot   bool     `json:"secure_boot"`
	SetupMode    bool     `json:"setup_mode,omitempty"`
	TPMVersion   string   `json:"tpm_version,omitempty"`
	VirtHost     []string `json:"virt_host,omitempty"` // "vmx", "svm", "iommu"
	IsVM         bool     `json:"is_vm"`
	Hypervisor   string   `json:"hypervisor,omitempty"`
	AppleSilicon bool     `json:"apple_silicon,omitempty"`
}

type SystemInfo struct {
	UUID          string `json:"uuid,omitempty"`
	Serial        string `json:"serial,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Product       string `json:"product,omitempty"`
	BoardVendor   string `json:"board_vendor,omitempty"`
	BoardName     string `json:"board_name,omitempty"`
	BoardSerial   string `json:"board_serial,omitempty"`
	ChassisType   string `json:"chassis_type,omitempty"`
	BIOSVersion   string `json:"bios_version,omitempty"`
	BIOSDate      string `json:"bios_date,omitempty"`
	OSVersion     string `json:"os_version,omitempty"`
	BootMode      string `json:"boot_mode,omitempty"` // "uefi", "bios"
	UEFI          bool   `json:"uefi,omitempty"`
	UEFIBits      string `json:"uefi_bits,omitempty"`
	SecureBoot    bool   `json:"secure_boot,omitempty"`
	SetupMode     bool   `json:"setup_mode,omitempty"`
	TPMVersion    string `json:"tpm_version,omitempty"`
	IsVM          bool   `json:"is_vm,omitempty"`
	Hypervisor    string `json:"hypervisor,omitempty"`
	SerialConsole string `json:"serial_console,omitempty"`
	AppleSilicon  bool   `json:"apple_silicon,omitempty"`
}

type CPUInfo struct {
	Arch            string      `json:"arch"`
	ISALevel        string      `json:"isa_level,omitempty"`
	LogicalCores    int         `json:"logical_cores"`
	PhysicalCores   int         `json:"physical_cores,omitempty"`
	PhysicalSockets int         `json:"physical_sockets,omitempty"`
	Model           string      `json:"model,omitempty"`
	VendorID        string      `json:"vendor_id,omitempty"`
	Microcode       string      `json:"microcode,omitempty"`
	Flags           []string    `json:"flags,omitempty"`
	SMTActive       string      `json:"smt_active,omitempty"`
	L1ICacheBytes   uint64      `json:"l1i_cache_bytes,omitempty"`
	L1DCacheBytes   uint64      `json:"l1d_cache_bytes,omitempty"`
	L2CacheBytes    uint64      `json:"l2_cache_bytes,omitempty"`
	L3CacheBytes    uint64      `json:"l3_cache_bytes,omitempty"`
	PageSizeBytes   uint64      `json:"page_size_bytes,omitempty"`
	Caches          []CacheInfo `json:"caches,omitempty"`
}

type CacheInfo struct {
	Level string `json:"level"`
	Type  string `json:"type"`
	Size  string `json:"size"`
	Ways  string `json:"ways,omitempty"`
}

type DIMMInfo struct {
	Locator      string `json:"locator"`
	BankLocator  string `json:"bank_locator,omitempty"`
	SizeMiB      uint64 `json:"size_mib"`
	SpeedMTs     uint16 `json:"speed_mts,omitempty"`
	ConfigMTs    uint16 `json:"configured_mts,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Serial       string `json:"serial,omitempty"`
	PartNumber   string `json:"part_number,omitempty"`
}

type SMBIOSSummary struct {
	Processors            []SMBIOSProcessor            `json:"processors,omitempty"`
	Slots                 []SMBIOSSlot                 `json:"slots,omitempty"`
	PSUs                  []SMBIOSPSU                  `json:"power_supplies,omitempty"`
	ManagementControllers []SMBIOSManagementController `json:"management_controllers,omitempty"`
}

type SMBIOSProcessor struct {
	Socket       string `json:"socket,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Version      string `json:"version,omitempty"`
	MaxMHz       uint16 `json:"max_mhz,omitempty"`
	CurrentMHz   uint16 `json:"current_mhz,omitempty"`
	CoreCount    uint16 `json:"core_count,omitempty"`
	ThreadCount  uint16 `json:"thread_count,omitempty"`
	Serial       string `json:"serial,omitempty"`
	PartNumber   string `json:"part_number,omitempty"`
}

type SMBIOSSlot struct {
	Designation string `json:"designation,omitempty"`
	Type        uint8  `json:"type,omitempty"`
	DataWidth   uint8  `json:"data_width,omitempty"`
	Usage       uint8  `json:"usage,omitempty"`
}

type SMBIOSPSU struct {
	Location     string `json:"location,omitempty"`
	DeviceName   string `json:"device_name,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Serial       string `json:"serial,omitempty"`
	ModelPart    string `json:"model_part,omitempty"`
	MaxWatts     uint16 `json:"max_watts,omitempty"`
}

type SMBIOSManagementController struct {
	InterfaceType uint8  `json:"interface_type"`
	InterfaceName string `json:"interface_name,omitempty"`
	Redfish       bool   `json:"redfish,omitempty"`
}

type NUMANode struct {
	ID       int    `json:"id"`
	CPUList  string `json:"cpu_list"`
	Distance string `json:"distance,omitempty"`
}

type PCIDevice struct {
	Slot             string   `json:"slot"`
	Name             string   `json:"name,omitempty"`
	Class            string   `json:"class,omitempty"`
	ClassName        string   `json:"class_name,omitempty"`
	SubclassName     string   `json:"subclass_name,omitempty"`
	ProgIFName       string   `json:"progif_name,omitempty"`
	VendorID         string   `json:"vendor_id,omitempty"`
	VendorName       string   `json:"vendor_name,omitempty"`
	DeviceID         string   `json:"device_id,omitempty"`
	DeviceName       string   `json:"device_name,omitempty"`
	SubsysVendorID   string   `json:"subsys_vendor_id,omitempty"`
	SubsysVendorName string   `json:"subsys_vendor_name,omitempty"`
	SubsysDeviceID   string   `json:"subsys_device_id,omitempty"`
	SubsysName       string   `json:"subsys_name,omitempty"`
	Revision         string   `json:"revision,omitempty"`
	NUMANode         int      `json:"numa_node,omitempty"`
	IOMMUGroup       string   `json:"iommu_group,omitempty"`
	LinkSpeed        string   `json:"current_link_speed,omitempty"`
	LinkWidth        string   `json:"current_link_width,omitempty"`
	MaxLinkSpeed     string   `json:"max_link_speed,omitempty"`
	MaxLinkWidth     string   `json:"max_link_width,omitempty"`
	SRIOVTotalVFs    int      `json:"sriov_totalvfs,omitempty"`
	SRIOVNumVFs      int      `json:"sriov_numvfs,omitempty"`
	Driver           string   `json:"driver,omitempty"`
	LinuxModalias    string   `json:"linux_modalias,omitempty"`
	WindowsHWIDs     []string `json:"windows_hwids,omitempty"`
}

type USBDevice struct {
	BusPath      string   `json:"bus_path,omitempty"`
	VendorID     string   `json:"vendor_id,omitempty"`
	VendorName   string   `json:"vendor_name,omitempty"`
	ProductID    string   `json:"product_id,omitempty"`
	ProductName  string   `json:"product_name,omitempty"`
	DeviceClass  string   `json:"device_class,omitempty"`
	SpeedMbps    string   `json:"speed_mbps,omitempty"`
	Manufacturer string   `json:"manufacturer,omitempty"`
	Product      string   `json:"product,omitempty"`
	Serial       string   `json:"serial,omitempty"`
	WindowsHWIDs []string `json:"windows_hwids,omitempty"`
}

type GPUInfo struct {
	Name       string   `json:"name"`
	Vendor     string   `json:"vendor,omitempty"`
	Model      string   `json:"model,omitempty"`
	PCIAddr    string   `json:"pci_addr,omitempty"`
	CoreCount  int      `json:"core_count,omitempty"`
	Connectors []string `json:"connectors,omitempty"`
}

type BlockDevice struct {
	Name            string          `json:"name"`
	Path            string          `json:"path,omitempty"`
	ByIDPaths       []string        `json:"by_id_paths,omitempty"`
	ByPathPaths     []string        `json:"by_path_paths,omitempty"`
	MediaType       string          `json:"media_type,omitempty"` // "nvme", "ssd", "hdd", "virtual", "unknown"
	Transport       string          `json:"transport,omitempty"`  // "nvme", "sata", "sas", "usb", "virtio", "xen", "fc", "iscsi", "mmc", "virtual", "unknown"
	PCIAddr         string          `json:"pci_addr,omitempty"`
	HCTL            string          `json:"hctl,omitempty"`
	NVMeNSID        string          `json:"nvme_nsid,omitempty"`
	SizeBytes       uint64          `json:"size_bytes"`
	Rotational      bool            `json:"rotational"`
	Removable       bool            `json:"removable"`
	ReadOnly        bool            `json:"read_only"`
	IsBootDevice    bool            `json:"is_boot_device,omitempty"`
	IsVirtual       bool            `json:"is_virtual,omitempty"`
	MultipathGroup  string          `json:"multipath_group,omitempty"`
	LogicalSecSize  uint64          `json:"logical_sector_size,omitempty"`
	PhysicalSecSize uint64          `json:"physical_sector_size,omitempty"`
	OptimalIOSize   uint64          `json:"optimal_io_size,omitempty"`
	DiscardMaxBytes uint64          `json:"discard_max_bytes,omitempty"`
	QueueDepth      uint64          `json:"queue_depth,omitempty"`
	WriteCache      string          `json:"write_cache,omitempty"`
	Scheduler       string          `json:"scheduler,omitempty"`
	Zoned           string          `json:"zoned,omitempty"`
	Vendor          string          `json:"vendor,omitempty"`
	Model           string          `json:"model,omitempty"`
	Rev             string          `json:"rev,omitempty"`
	Serial          string          `json:"serial,omitempty"`
	WWID            string          `json:"wwid,omitempty"`
	EUI64           string          `json:"eui64,omitempty"`
	NGUID           string          `json:"nguid,omitempty"`
	PartitionTable  string          `json:"partition_table,omitempty"` // "gpt", "mbr", "none", "unknown"
	DiskGUID        string          `json:"disk_guid,omitempty"`
	Filesystem      string          `json:"filesystem,omitempty"` // if whole-disk formatted
	IsEmpty         bool            `json:"is_empty"`
	Slaves          []string        `json:"slaves,omitempty"`
	Holders         []string        `json:"holders,omitempty"`
	Partitions      []PartitionInfo `json:"partitions,omitempty"`
}

type PartitionInfo struct {
	Name       string   `json:"name"`
	Path       string   `json:"path,omitempty"`
	Number     int      `json:"number,omitempty"`
	StartBytes uint64   `json:"start_bytes,omitempty"`
	SizeBytes  uint64   `json:"size_bytes"`
	TypeGUID   string   `json:"type_guid,omitempty"`
	TypeCode   string   `json:"type_code,omitempty"`
	TypeName   string   `json:"type_name,omitempty"`
	PartUUID   string   `json:"part_uuid,omitempty"`
	PartLabel  string   `json:"part_label,omitempty"`
	Bootable   bool     `json:"bootable,omitempty"`
	Filesystem string   `json:"filesystem,omitempty"`
	MountPoint string   `json:"mount_point,omitempty"`
	Holders    []string `json:"holders,omitempty"`
}

type MountInfo struct {
	Device     string `json:"device"`
	MountPoint string `json:"mount_point"`
	FSType     string `json:"fs_type"`
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	AvailBytes uint64 `json:"avail_bytes"`
}

type NVMeCtrl struct {
	Name        string     `json:"name"`
	Model       string     `json:"model,omitempty"`
	Serial      string     `json:"serial,omitempty"`
	FirmwareRev string     `json:"firmware_rev,omitempty"`
	Transport   string     `json:"transport,omitempty"`
	Address     string     `json:"address,omitempty"`
	State       string     `json:"state,omitempty"`
	SubsysNQN   string     `json:"subsys_nqn,omitempty"`
	SMART       *NVMeSMART `json:"smart,omitempty"`
}

type NVMeSMART struct {
	CriticalWarning uint8  `json:"critical_warning"`
	TempCelsius     int    `json:"temp_celsius"`
	AvailSparePct   uint8  `json:"avail_spare_pct"`
	PercentUsed     uint8  `json:"percent_used"`
	PowerCycles     uint64 `json:"power_cycles"`
	PowerOnHours    uint64 `json:"power_on_hours"`
	UnsafeShutdowns uint64 `json:"unsafe_shutdowns"`
	MediaErrors     uint64 `json:"media_errors"`
}

type FCHost struct {
	Name      string `json:"name"`
	PortName  string `json:"port_name,omitempty"`
	NodeName  string `json:"node_name,omitempty"`
	Speed     string `json:"speed,omitempty"`
	PortState string `json:"port_state,omitempty"`
}

type NICInfo struct {
	Name            string   `json:"name"`
	MAC             string   `json:"mac,omitempty"`
	OperState       string   `json:"oper_state,omitempty"`
	Carrier         string   `json:"carrier,omitempty"`
	MTU             int      `json:"mtu"`
	Flags           string   `json:"flags,omitempty"`
	IsVirtual       bool     `json:"is_virtual,omitempty"`
	LinkType        string   `json:"link_type,omitempty"` // "ethernet", "wifi", "infiniband", "bridge", "bond", "vlan", "virtual", "unknown"
	SpeedMbps       int      `json:"speed_mbps,omitempty"`
	Duplex          string   `json:"duplex,omitempty"`
	Driver          string   `json:"driver,omitempty"`
	DriverVersion   string   `json:"driver_version,omitempty"`
	FirmwareVersion string   `json:"firmware_version,omitempty"`
	PCIAddr         string   `json:"pci_addr,omitempty"`
	Addrs           []string `json:"addrs,omitempty"`
}

type NetworkContext struct {
	BootInterface  string     `json:"boot_interface,omitempty"`
	DefaultGateway string     `json:"default_gateway,omitempty"`
	DNSServers     []string   `json:"dns_servers,omitempty"`
	Bonds          []BondInfo `json:"bonds,omitempty"`
	VLANs          []VLANInfo `json:"vlans,omitempty"`
}

type BondInfo struct {
	Name   string   `json:"name"`
	Mode   string   `json:"mode,omitempty"`
	Slaves []string `json:"slaves,omitempty"`
}

type VLANInfo struct {
	Name   string `json:"name"`
	Parent string `json:"parent,omitempty"`
	ID     int    `json:"id"`
}

type RDMADevice struct {
	Name     string `json:"name"`
	HCAType  string `json:"hca_type,omitempty"`
	FWVer    string `json:"fw_ver,omitempty"`
	NodeGUID string `json:"node_guid,omitempty"`
	NodeDesc string `json:"node_desc,omitempty"`
}

type IPMIDevice struct {
	Name             string `json:"name"`
	ManufacturerID   string `json:"manufacturer_id,omitempty"`
	ProductID        string `json:"product_id,omitempty"`
	FirmwareRev      string `json:"firmware_rev,omitempty"`
	IPMIVersion      string `json:"ipmi_version,omitempty"`
	GUID             string `json:"guid,omitempty"`
	LANChannel       uint8  `json:"lan_channel,omitempty"`
	LANAddress       string `json:"lan_address,omitempty"`
	LANNetmask       string `json:"lan_netmask,omitempty"`
	LANGateway       string `json:"lan_gateway,omitempty"`
	LANMAC           string `json:"lan_mac,omitempty"`
	RedfishAvailable bool   `json:"redfish_available,omitempty"`
}

type PowerSupplyInfo struct {
	Name       string            `json:"name"`
	Type       string            `json:"type,omitempty"`
	Status     string            `json:"status,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

type ThermalZoneInfo struct {
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"`
	TempM string `json:"temp_millicelsius,omitempty"`
}

type HWMonSensor struct {
	Chip     string            `json:"chip"`
	Readings map[string]string `json:"readings"`
}

type DiscoverResponse struct {
	HostID    string `json:"host_id"`
	UploadURL string `json:"upload_url,omitempty"`
}

// OSTargets groups OS-specific provisioning identifiers (drivers, modalias, HWIDs, boot disks)
// without duplicating raw Manifest slices or hardcoding OS-release policies.
type OSTargets struct {
	Linux   LinuxTargetPlan   `json:"linux"`
	Darwin  DarwinTargetPlan  `json:"darwin"`
	Windows WindowsTargetPlan `json:"windows"`
}

type BootDiskCandidate struct {
	Name           string `json:"name"`
	Path           string `json:"path,omitempty"`
	Transport      string `json:"transport,omitempty"`
	MediaType      string `json:"media_type,omitempty"`
	Model          string `json:"model,omitempty"`
	Serial         string `json:"serial,omitempty"`
	WWID           string `json:"wwid,omitempty"`
	NGUID          string `json:"nguid,omitempty"`
	EUI64          string `json:"eui64,omitempty"`
	PCIAddr        string `json:"pci_addr,omitempty"`
	NVMeNSID       string `json:"nvme_nsid,omitempty"`
	HCTL           string `json:"hctl,omitempty"`
	SizeBytes      uint64 `json:"size_bytes"`
	Rotational     bool   `json:"rotational"`
	PartitionTable string `json:"partition_table,omitempty"`
	IsEmpty        bool   `json:"is_empty"`
	PartitionCount int    `json:"partition_count"`
}

type LinuxTargetPlan struct {
	Arch               string               `json:"arch"`            // "x86_64", "aarch64"
	BootMode           string               `json:"boot_mode"`       // "uefi", "bios"
	PartitionTable     string               `json:"partition_table"` // "gpt", "mbr"
	ActiveModules      []string             `json:"active_modules,omitempty"`
	StorageControllers []LinuxPCIController `json:"storage_controllers,omitempty"`
	NetworkControllers []LinuxNICTarget     `json:"network_controllers,omitempty"`
	GPUControllers     []LinuxPCIController `json:"gpu_controllers,omitempty"`
	OtherControllers   []LinuxPCIController `json:"other_controllers,omitempty"`
	BootDiskCandidates []BootDiskCandidate  `json:"boot_disk_candidates,omitempty"`
}

type LinuxPCIController struct {
	Slot         string `json:"slot"`
	VendorID     string `json:"vendor_id"`
	VendorName   string `json:"vendor_name,omitempty"`
	DeviceID     string `json:"device_id"`
	DeviceName   string `json:"device_name,omitempty"`
	ClassName    string `json:"class_name,omitempty"`
	SubclassName string `json:"subclass_name,omitempty"`
	Driver       string `json:"driver,omitempty"`
	Modalias     string `json:"modalias,omitempty"`
}

type LinuxNICTarget struct {
	Interface string             `json:"interface,omitempty"`
	MAC       string             `json:"mac,omitempty"`
	OperState string             `json:"oper_state,omitempty"`
	SpeedMbps int                `json:"speed_mbps,omitempty"`
	PCI       LinuxPCIController `json:"pci"`
}

type WindowsTargetPlan struct {
	Arch               string                `json:"arch"`            // "amd64", "arm64"
	BootMode           string                `json:"boot_mode"`       // "uefi", "bios"
	PartitionStyle     string                `json:"partition_style"` // "GPT", "MBR"
	StorageDrivers     []WindowsDriverTarget `json:"storage_drivers,omitempty"`
	NetworkDrivers     []WindowsNICTarget    `json:"network_drivers,omitempty"`
	GPUDrivers         []WindowsDriverTarget `json:"gpu_drivers,omitempty"`
	OtherDrivers       []WindowsDriverTarget `json:"other_drivers,omitempty"`
	USBDrivers         []WindowsDriverTarget `json:"usb_drivers,omitempty"`
	BootDiskCandidates []BootDiskCandidate   `json:"boot_disk_candidates,omitempty"`
}

type WindowsDriverTarget struct {
	Slot         string   `json:"slot,omitempty"`
	VendorID     string   `json:"vendor_id"`
	VendorName   string   `json:"vendor_name,omitempty"`
	DeviceID     string   `json:"device_id"`
	DeviceName   string   `json:"device_name,omitempty"`
	ClassName    string   `json:"class_name,omitempty"`
	SubclassName string   `json:"subclass_name,omitempty"`
	HardwareIDs  []string `json:"hardware_ids"`
}

type WindowsNICTarget struct {
	MAC       string              `json:"mac,omitempty"`
	OperState string              `json:"oper_state,omitempty"`
	SpeedMbps int                 `json:"speed_mbps,omitempty"`
	Driver    WindowsDriverTarget `json:"driver"`
}

type DarwinTargetPlan struct {
	AppleHardware      bool                `json:"apple_hardware"`
	AppleSilicon       bool                `json:"apple_silicon,omitempty"`
	Arch               string              `json:"arch"` // "arm64", "x86_64"
	ModelIdentifier    string              `json:"model_identifier,omitempty"`
	BoardID            string              `json:"board_id,omitempty"`
	CurrentOSVersion   string              `json:"current_os_version,omitempty"`
	BootDiskCandidates []BootDiskCandidate `json:"boot_disk_candidates,omitempty"`
	CompatibilityNotes []string            `json:"compatibility_notes,omitempty"`
}
