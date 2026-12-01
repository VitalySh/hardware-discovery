package main

import (
	"encoding/binary"
	"testing"
)

func TestParseNVMeSMARTLog(t *testing.T) {
	if _, ok := parseNVMeSMARTLog(make([]byte, 100)); ok {
		t.Fatal("expected short buffer to return ok=false")
	}

	buf := make([]byte, 512)
	buf[0] = 0x02                                         // CriticalWarning
	binary.LittleEndian.PutUint16(buf[1:3], 315)          // 315 K -> 42 C
	buf[3] = 100                                          // AvailSparePct
	buf[5] = 7                                            // PercentUsed
	binary.LittleEndian.PutUint64(buf[112:120], 42)       // PowerCycles
	binary.LittleEndian.PutUint64(buf[128:136], 12345)    // PowerOnHours
	binary.LittleEndian.PutUint64(buf[144:152], 3)        // UnsafeShutdowns
	binary.LittleEndian.PutUint64(buf[160:168], 1)        // MediaErrors

	smart, ok := parseNVMeSMARTLog(buf)
	if !ok || smart == nil {
		t.Fatal("expected ok=true")
	}
	if smart.CriticalWarning != 0x02 || smart.TempCelsius != 42 || smart.AvailSparePct != 100 ||
		smart.PercentUsed != 7 || smart.PowerCycles != 42 || smart.PowerOnHours != 12345 ||
		smart.UnsafeShutdowns != 3 || smart.MediaErrors != 1 {
		t.Fatalf("unexpected SMART: %+v", smart)
	}
}
