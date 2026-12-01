package main

import (
	"slices"
	"testing"
)

func TestNormalizeCPUFlagsAndISALevel(t *testing.T) {
	// macOS uppercase flags -> canonical lowercase + x86-64-v3
	raw := []string{"SSE4.1", "SSE4.2", "POPCNT", "CX16", "LAHFSAHF", "SSSE3", "AVX", "AVX2", "BMI1", "BMI2", "F16C", "FMA3", "MOVBE", "VMX"}
	norm := normalizeCPUFlags(raw)
	for _, want := range []string{"sse4_1", "sse4_2", "popcnt", "cx16", "lahf_lm", "ssse3", "avx2", "fma", "vmx"} {
		if !slices.Contains(norm, want) {
			t.Fatalf("expected flag %q in %v", want, norm)
		}
	}
	if lvl := computeISALevel("amd64", norm); lvl != "x86-64-v3" {
		t.Fatalf("computeISALevel = %q, want x86-64-v3", lvl)
	}
}

func TestNormalizePCISlot(t *testing.T) {
	tests := map[string]string{
		"0000:01:00.0":      "0000:01:00.0",
		"01:00.0":           "0000:01:00.0",
		"0000:a:1f.3":       "0000:0a:1f.3",
		"0:1:0(14e4:16bc)":  "0000:00:01.0",
		"AppleARMIODevice0": "AppleARMIODevice0",
	}
	for in, want := range tests {
		if got := normalizePCISlot(in); got != want {
			t.Errorf("normalizePCISlot(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeUSBSpeedAndDiskSerial(t *testing.T) {
	if got := normalizeUSBSpeedMbps("3"); got != "5000" {
		t.Fatalf("USB speed 3 = %q, want 5000", got)
	}
	if got := normalizeUSBSpeedMbps("480"); got != "480" {
		t.Fatalf("USB speed 480 = %q, want 480", got)
	}
	// Windows hex-encoded ASCII "WD-123456" -> "57442d313233343536"
	if got := normalizeDiskSerial("57442d313233343536"); got != "WD-123456" {
		t.Fatalf("normalizeDiskSerial hex = %q, want WD-123456", got)
	}
	if got := normalizeDiskSerial("  S5GXNX0N123456  "); got != "S5GXNX0N123456" {
		t.Fatalf("normalizeDiskSerial trimmed = %q", got)
	}
}
