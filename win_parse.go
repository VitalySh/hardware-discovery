package main

import (
	"fmt"
	"strings"
)

// formatWindowsPCISlot converts locale-independent Windows SPDRP_BUSNUMBER and SPDRP_ADDRESS
// into canonical lowercase DDDD:BB:DD.F (defaulting PCI segment to 0000).
func formatWindowsPCISlot(busNum, addr uint32) string {
	bus := busNum & 0xff
	dev := (addr >> 16) & 0x1f
	fn := addr & 0x07
	return fmt.Sprintf("0000:%02x:%02x.%x", bus, dev, fn)
}

// parseWindowsPCIHardwareIDs extracts vendor, device, subsystem, revision, and 6-digit PCI class code
// from Windows SPDRP_HARDWAREID and SPDRP_COMPATIBLEIDS multi-string lists.
func parseWindowsPCIHardwareIDs(hwids, compatIDs []string) (ven, dev, sven, sdev, rev, cls6 string) {
	scan := func(ids []string) {
		for _, id := range ids {
			up := strings.ToUpper(strings.TrimSpace(id))
			if !strings.HasPrefix(up, `PCI\`) {
				continue
			}
			for _, tok := range strings.Split(strings.TrimPrefix(up, `PCI\`), "&") {
				switch {
				case strings.HasPrefix(tok, "VEN_") && ven == "":
					ven = strings.ToLower(tok[4:])
				case strings.HasPrefix(tok, "DEV_") && dev == "":
					dev = strings.ToLower(tok[4:])
				case strings.HasPrefix(tok, "SUBSYS_") && len(tok) == 15 && sven == "":
					// Windows SUBSYS is <4-char SubsysDeviceID><4-char SubsysVendorID>
					sdev = strings.ToLower(tok[7:11])
					sven = strings.ToLower(tok[11:15])
				case strings.HasPrefix(tok, "REV_") && rev == "":
					rev = strings.ToLower(tok[4:])
				case strings.HasPrefix(tok, "CC_"):
					cc := strings.ToLower(tok[3:])
					if len(cc) == 6 {
						cls6 = cc
					} else if len(cc) == 4 && cls6 == "" {
						cls6 = cc + "00"
					}
				}
			}
		}
	}
	scan(hwids)
	scan(compatIDs)
	return ven, dev, sven, sdev, rev, cls6
}

// parseWindowsUSBHardwareIDs extracts 4-char hex VID and PID from Windows USB SPDRP_HARDWAREID entries.
func parseWindowsUSBHardwareIDs(hwids []string) (vid, pid string) {
	for _, id := range hwids {
		up := strings.ToUpper(strings.TrimSpace(id))
		if !strings.HasPrefix(up, `USB\`) {
			continue
		}
		for _, tok := range strings.Split(strings.TrimPrefix(up, `USB\`), "&") {
			switch {
			case strings.HasPrefix(tok, "VID_") && vid == "":
				vid = strings.ToLower(tok[4:])
			case strings.HasPrefix(tok, "PID_") && pid == "":
				pid = strings.ToLower(tok[4:])
			}
		}
	}
	return vid, pid
}

// windowsBusTypeToTransport maps Windows STORAGE_BUS_TYPE enum values to canonical transport strings.
func windowsBusTypeToTransport(busType uint32) string {
	switch busType {
	case 1: // BusTypeScsi
		return "sas"
	case 3, 11: // BusTypeAta, BusTypeSata
		return "sata"
	case 6: // BusTypeFibre
		return "fc"
	case 7: // BusTypeUsb
		return "usb"
	case 8: // BusTypeRAID
		return "sas"
	case 9: // BusTypeiScsi
		return "iscsi"
	case 10: // BusTypeSas
		return "sas"
	case 12, 13: // BusTypeSd, BusTypeMmc
		return "mmc"
	case 14, 15, 16: // BusTypeVirtual, BusTypeFileBackedVirtual, BusTypeSpaces
		return "virtual"
	case 17: // BusTypeNvme
		return "nvme"
	default:
		return "unknown"
	}
}
