package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildSMBIOSRecord(recType byte, body []byte, strs []string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(recType)
	buf.WriteByte(byte(len(body) + 2))
	buf.Write(body)
	if len(strs) == 0 {
		buf.Write([]byte{0, 0})
	} else {
		for _, s := range strs {
			buf.WriteString(s)
			buf.WriteByte(0)
		}
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func TestParseSMBIOSTableAllTypes(t *testing.T) {
	var table bytes.Buffer

	// Type 0: BIOS
	t0 := make([]byte, 0x09-2)
	t0[0x04-2] = 1 // vendor
	t0[0x05-2] = 2 // version
	t0[0x08-2] = 3 // date
	table.Write(buildSMBIOSRecord(0, t0, []string{"AMI", "2.10", "01/15/2026"}))

	// Type 1: System
	t1 := make([]byte, 0x18-2)
	t1[0x04-2] = 1
	t1[0x05-2] = 2
	t1[0x07-2] = 3
	binary.LittleEndian.PutUint32(t1[0x08-2:0x0C-2], 0x12345678)
	binary.LittleEndian.PutUint16(t1[0x0C-2:0x0E-2], 0x9abc)
	binary.LittleEndian.PutUint16(t1[0x0E-2:0x10-2], 0xdef0)
	copy(t1[0x10-2:0x18-2], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	table.Write(buildSMBIOSRecord(1, t1, []string{"Supermicro", "SYS-111C", "S12345"}))

	// Type 4: Processor
	t4 := make([]byte, 0x26-2)
	t4[0x04-2] = 1 // socket
	t4[0x07-2] = 2 // mfg
	t4[0x10-2] = 3 // version
	binary.LittleEndian.PutUint16(t4[0x14-2:0x16-2], 3800)
	binary.LittleEndian.PutUint16(t4[0x16-2:0x18-2], 2400)
	t4[0x23-2] = 16
	t4[0x25-2] = 32
	table.Write(buildSMBIOSRecord(4, t4, []string{"CPU0", "AMD", "EPYC 9124"}))

	// Type 17: 64 GiB extended DIMM (rawSize == 0x7FFF)
	t17 := make([]byte, 0x22-2)
	binary.LittleEndian.PutUint16(t17[0x0C-2:0x0E-2], 0x7FFF)
	t17[0x10-2] = 1 // locator
	t17[0x11-2] = 2 // bank
	binary.LittleEndian.PutUint16(t17[0x15-2:0x17-2], 4800)
	t17[0x17-2] = 3 // mfg
	t17[0x18-2] = 4 // serial
	t17[0x1A-2] = 5 // part
	binary.LittleEndian.PutUint32(t17[0x1C-2:0x20-2], 65536) // 64 GiB in MiB
	binary.LittleEndian.PutUint16(t17[0x20-2:0x22-2], 4800)
	table.Write(buildSMBIOSRecord(17, t17, []string{"DIMMA1", "BANK0", "Samsung", "SN99", "M321R8GA0"}))

	// Type 42: Management Controller Host Interface (Redfish = 0x40)
	t42 := make([]byte, 0x06-2)
	t42[0x04-2] = 0x40
	table.Write(buildSMBIOSRecord(42, t42, nil))

	// Type 127: End of table
	table.Write(buildSMBIOSRecord(127, make([]byte, 2), nil))

	parsed := parseSMBIOSTable(table.Bytes())
	if parsed.BIOSVersion != "2.10" || parsed.BIOSDate != "01/15/2026" {
		t.Fatalf("unexpected BIOS: %+v", parsed)
	}
	if parsed.SysVendor != "Supermicro" || parsed.SysProduct != "SYS-111C" || parsed.SysUUID != "12345678-9abc-def0-0102-030405060708" {
		t.Fatalf("unexpected System: %+v", parsed)
	}
	if len(parsed.DIMMs) != 1 || parsed.DIMMs[0].SizeMiB != 65536 || parsed.DIMMs[0].SpeedMTs != 4800 {
		t.Fatalf("unexpected DIMMs: %+v", parsed.DIMMs)
	}
	if parsed.Summary == nil || len(parsed.Summary.Processors) != 1 || parsed.Summary.Processors[0].CoreCount != 16 {
		t.Fatalf("unexpected Processors: %+v", parsed.Summary)
	}
	if len(parsed.Summary.ManagementControllers) != 1 || !parsed.Summary.ManagementControllers[0].Redfish {
		t.Fatalf("unexpected ManagementControllers: %+v", parsed.Summary.ManagementControllers)
	}
}
