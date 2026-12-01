package main

import "testing"

func TestParseWindowsPCIHardwareIDsAndCompatibleClass(t *testing.T) {
	hwids := []string{
		`PCI\VEN_8086&DEV_1521&SUBSYS_00018086&REV_01`,
		`PCI\VEN_8086&DEV_1521`,
	}
	compatIDs := []string{
		`PCI\VEN_8086&DEV_1521&CC_020000`,
		`PCI\CC_0200`,
	}

	ven, dev, sven, sdev, rev, cls6 := parseWindowsPCIHardwareIDs(hwids, compatIDs)
	if ven != "8086" || dev != "1521" || sven != "8086" || sdev != "0001" || rev != "01" || cls6 != "020000" {
		t.Fatalf("got ven=%q dev=%q sven=%q sdev=%q rev=%q cls6=%q", ven, dev, sven, sdev, rev, cls6)
	}

	if slot := formatWindowsPCISlot(0x03, (0x1f<<16)|0x02); slot != "0000:03:1f.2" {
		t.Fatalf("formatWindowsPCISlot = %q, want 0000:03:1f.2", slot)
	}
}

func TestParseWindowsUSBHardwareIDsAndBusType(t *testing.T) {
	vid, pid := parseWindowsUSBHardwareIDs([]string{`USB\VID_046D&PID_C52B&REV_1211`})
	if vid != "046d" || pid != "c52b" {
		t.Fatalf("got vid=%q pid=%q, want 046d/c52b", vid, pid)
	}
	if got := windowsBusTypeToTransport(17); got != "nvme" {
		t.Fatalf("busType 17 = %q, want nvme", got)
	}
	if got := windowsBusTypeToTransport(11); got != "sata" {
		t.Fatalf("busType 11 = %q, want sata", got)
	}
	if got := windowsBusTypeToTransport(14); got != "virtual" {
		t.Fatalf("busType 14 = %q, want virtual", got)
	}
}
