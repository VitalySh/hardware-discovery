package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// SMBIOSParsed holds all structured records extracted from a raw SMBIOS table.
type SMBIOSParsed struct {
	BIOSVendor   string
	BIOSVersion  string
	BIOSDate     string
	SysVendor    string
	SysProduct   string
	SysSerial    string
	SysUUID      string
	BoardVendor  string
	BoardName    string
	BoardSerial  string
	ChassisType  string
	DIMMs        []DIMMInfo
	Summary      *SMBIOSSummary
}

// parseSMBIOSTable parses raw SMBIOS structures (from Linux /sys/firmware/dmi/tables/DMI
// or Windows GetSystemFirmwareTable('RSMB')).
func parseSMBIOSTable(raw []byte) SMBIOSParsed {
	var out SMBIOSParsed
	if len(raw) < 4 {
		return out
	}

	var summary SMBIOSSummary

	for i := 0; i+4 <= len(raw); {
		recType := raw[i]
		recLen := int(raw[i+1])
		if recLen < 4 || i+recLen > len(raw) {
			break
		}
		body := raw[i : i+recLen]

		strStart := i + recLen
		var strs []string
		pos := strStart
		for pos < len(raw) {
			if raw[pos] == 0 {
				if pos == strStart {
					pos++
				}
				if pos < len(raw) && raw[pos] == 0 {
					pos++
				}
				break
			}
			end := bytes.IndexByte(raw[pos:], 0)
			if end < 0 {
				pos = len(raw)
				break
			}
			strs = append(strs, strings.TrimSpace(string(raw[pos:pos+end])))
			pos += end + 1
			if pos < len(raw) && raw[pos] == 0 {
				pos++
				break
			}
		}

		getStr := func(offset int) string {
			if offset >= len(body) {
				return ""
			}
			idx := int(body[offset])
			if idx == 0 || idx > len(strs) {
				return ""
			}
			return strs[idx-1]
		}

		switch recType {
		case 0: // BIOS Information
			if recLen >= 0x09 {
				out.BIOSVendor = getStr(0x04)
				out.BIOSVersion = getStr(0x05)
				out.BIOSDate = getStr(0x08)
			}

		case 1: // System Information
			if recLen >= 0x08 {
				out.SysVendor = getStr(0x04)
				out.SysProduct = getStr(0x05)
				out.SysSerial = getStr(0x07)
			}
			if recLen >= 0x18 {
				out.SysUUID = formatMixedEndianGUID(body[0x08:0x18])
			}

		case 2: // Baseboard Information
			if recLen >= 0x08 {
				out.BoardVendor = getStr(0x04)
				out.BoardName = getStr(0x05)
				out.BoardSerial = getStr(0x07)
			}

		case 3: // System Enclosure / Chassis
			if recLen >= 0x06 {
				out.ChassisType = fmt.Sprintf("%d", body[0x05]&0x7f)
			}

		case 4: // Processor Information
			if recLen >= 0x1A {
				proc := SMBIOSProcessor{
					Socket:       getStr(0x04),
					Manufacturer: getStr(0x07),
					Version:      getStr(0x10),
					MaxMHz:       binary.LittleEndian.Uint16(body[0x14:0x16]),
					CurrentMHz:   binary.LittleEndian.Uint16(body[0x16:0x18]),
				}
				if recLen >= 0x26 {
					proc.Serial = getStr(0x20)
					proc.PartNumber = getStr(0x22)
					proc.CoreCount = uint16(body[0x23])
					proc.ThreadCount = uint16(body[0x25])
				}
				if recLen >= 0x30 {
					if extCores := binary.LittleEndian.Uint16(body[0x2A:0x2C]); extCores > 0 {
						proc.CoreCount = extCores
					}
					if extThreads := binary.LittleEndian.Uint16(body[0x2E:0x30]); extThreads > 0 {
						proc.ThreadCount = extThreads
					}
				}
				summary.Processors = append(summary.Processors, proc)
			}

		case 9: // System Slots
			if recLen >= 0x08 {
				summary.Slots = append(summary.Slots, SMBIOSSlot{
					Designation: getStr(0x04),
					Type:        body[0x05],
					DataWidth:   body[0x06],
					Usage:       body[0x07],
				})
			}

		case 17: // Memory Device (DIMM)
			if recLen >= 0x15 {
				rawSize := binary.LittleEndian.Uint16(body[0x0C:0x0E])
				var sizeMiB uint64
				switch {
				case rawSize == 0 || rawSize == 0xFFFF:
					sizeMiB = 0
				case rawSize == 0x7FFF && recLen >= 0x20:
					sizeMiB = uint64(binary.LittleEndian.Uint32(body[0x1C:0x20]) & 0x7FFFFFFF)
				case rawSize&0x8000 != 0:
					sizeMiB = uint64(rawSize&0x7FFF) / 1024
				default:
					sizeMiB = uint64(rawSize)
				}

				d := DIMMInfo{
					Locator:      getStr(0x10),
					BankLocator:  getStr(0x11),
					SizeMiB:      sizeMiB,
					Manufacturer: getStr(0x17),
					Serial:       getStr(0x18),
					PartNumber:   getStr(0x1A),
				}
				if recLen >= 0x17 {
					d.SpeedMTs = binary.LittleEndian.Uint16(body[0x15:0x17])
				}
				if recLen >= 0x22 {
					d.ConfigMTs = binary.LittleEndian.Uint16(body[0x20:0x22])
				}
				out.DIMMs = append(out.DIMMs, d)
			}

		case 39: // System Power Supply
			if recLen >= 0x10 {
				summary.PSUs = append(summary.PSUs, SMBIOSPSU{
					Location:     getStr(0x05),
					DeviceName:   getStr(0x06),
					Manufacturer: getStr(0x07),
					Serial:       getStr(0x08),
					ModelPart:    getStr(0x0A),
					MaxWatts:     binary.LittleEndian.Uint16(body[0x0C:0x0E]),
				})
			}

		case 42: // Management Controller Host Interface (Redfish / MCTP / KCS)
			if recLen >= 0x06 {
				ifType := body[0x04]
				mc := SMBIOSManagementController{
					InterfaceType: ifType,
					InterfaceName: smbiosMCHITypeName(ifType),
					Redfish:       ifType == 0x40 || bytes.Contains(body, []byte{0x04}), // Redfish over IP protocol record
				}
				summary.ManagementControllers = append(summary.ManagementControllers, mc)
			}
		}

		if recType == 127 || pos <= i {
			break
		}
		i = pos
	}

	if len(summary.Processors) > 0 || len(summary.Slots) > 0 || len(summary.PSUs) > 0 || len(summary.ManagementControllers) > 0 {
		out.Summary = &summary
	}
	return out
}

func smbiosMCHITypeName(t uint8) string {
	switch t {
	case 0x02:
		return "KCS"
	case 0x03:
		return "8250 UART"
	case 0x04:
		return "16450 UART"
	case 0x05:
		return "16550 UART"
	case 0x06:
		return "16650 UART"
	case 0x07:
		return "16750 UART"
	case 0x08:
		return "16850 UART"
	case 0x40:
		return "Network Host Interface (Redfish)"
	case 0xF0:
		return "OEM"
	default:
		return fmt.Sprintf("0x%02x", t)
	}
}
