//go:build darwin

package main

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sort"
	"testing"
)

func TestPCIHexFieldHandlesPrintableASCIIBytes(t *testing.T) {
	// 0x4142 in 4-byte little-endian is bytes [0x42, 0x41, 0x00, 0x00] -> "BA" (printable ASCII!)
	// Previously formatPlistData returned "BA" instead of "0x4142".
	var venBytes [4]byte
	binary.LittleEndian.PutUint32(venBytes[:], 0x4142)

	var clsBytes [4]byte
	binary.LittleEndian.PutUint32(clsBytes[:], 0x00202020) // "   " (spaces, printable ASCII!)

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>vendor-id</key>
	<data>%s</data>
	<key>class-code</key>
	<data>%s</data>
	<key>model</key>
	<data>%s</data>
</dict>
</plist>`,
		base64.StdEncoding.EncodeToString(venBytes[:]),
		base64.StdEncoding.EncodeToString(clsBytes[:]),
		base64.StdEncoding.EncodeToString([]byte("Mac15,6\x00")),
	)

	kv, rawData := parseTopLevelPlistAll([]byte(plist))
	if got := pciHexField(kv, rawData, "vendor-id", 4); got != "0x4142" {
		t.Fatalf("vendor-id = %q, want 0x4142", got)
	}
	if got := pciHexField(kv, rawData, "class-code", 6); got != "0x202020" {
		t.Fatalf("class-code = %q, want 0x202020", got)
	}
	if got := kv["model"]; got != "Mac15,6" {
		t.Fatalf("model = %q, want Mac15,6", got)
	}
}

func TestCompareDarwinDiskNameNumeric(t *testing.T) {
	disks := []string{"disk10", "disk2", "disk0", "disk1", "disk11"}
	sort.Slice(disks, func(i, j int) bool { return compareDarwinDiskName(disks[i], disks[j]) })
	want := []string{"disk0", "disk1", "disk2", "disk10", "disk11"}
	for i := range want {
		if disks[i] != want[i] {
			t.Fatalf("got %v, want %v", disks, want)
		}
	}
}
