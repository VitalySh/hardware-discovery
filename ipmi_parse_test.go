package main

import "testing"

func TestIPMILANPacketFramingAndParsing(t *testing.T) {
	req := buildGetLANConfigPayload(1, ipmiLANParamIPv4)
	if req != [4]byte{1, 3, 0, 0} {
		t.Fatalf("unexpected request payload: %v", req)
	}

	ip, ok := parseIPMILANIPv4([]byte{0x00, 0x11, 10, 0, 1, 50})
	if !ok || ip != "10.0.1.50" {
		t.Fatalf("parseIPMILANIPv4 = %q, %v", ip, ok)
	}
	if _, ok := parseIPMILANIPv4([]byte{0x00, 0x11, 0, 0, 0, 0}); ok {
		t.Fatal("expected unspecified 0.0.0.0 to be rejected")
	}
	if _, ok := parseIPMILANIPv4([]byte{0xc1, 0x11, 10, 0, 1, 50}); ok {
		t.Fatal("expected non-zero completion code to be rejected")
	}

	mac, ok := parseIPMILANMAC([]byte{0x00, 0x11, 0x0c, 0xc4, 0x7a, 0x12, 0x34, 0x56})
	if !ok || mac != "0c:c4:7a:12:34:56" {
		t.Fatalf("parseIPMILANMAC = %q, %v", mac, ok)
	}
	if _, ok := parseIPMILANMAC([]byte{0x00, 0x11, 0, 0, 0, 0, 0, 0}); ok {
		t.Fatal("expected all-zero MAC to be rejected")
	}
}
