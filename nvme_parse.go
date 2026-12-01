package main

import "encoding/binary"

// parseNVMeSMARTLog decodes the standard 512-byte NVMe SMART / Health Information Log (Log Page 0x02).
func parseNVMeSMARTLog(buf []byte) (*NVMeSMART, bool) {
	if len(buf) < 512 {
		return nil, false
	}
	tempKelvin := int(binary.LittleEndian.Uint16(buf[1:3]))
	tempC := 0
	if tempKelvin > 0 {
		tempC = tempKelvin - 273
	}
	return &NVMeSMART{
		CriticalWarning: buf[0],
		TempCelsius:     tempC,
		AvailSparePct:   buf[3],
		PercentUsed:     buf[5],
		PowerCycles:     binary.LittleEndian.Uint64(buf[112:120]),
		PowerOnHours:    binary.LittleEndian.Uint64(buf[128:136]),
		UnsafeShutdowns: binary.LittleEndian.Uint64(buf[144:152]),
		MediaErrors:     binary.LittleEndian.Uint64(buf[160:168]),
	}, true
}
