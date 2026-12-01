package main

import (
	"fmt"
	"net"
)

const (
	ipmiNetFnTransport      = 0x0c
	ipmiCmdGetLANConfig     = 0x02
	ipmiLANParamIPv4        = 3
	ipmiLANParamMAC         = 5
	ipmiLANParamSubnetMask  = 6
	ipmiLANParamDefaultGW   = 12
)

// buildGetLANConfigPayload builds the 4-byte IPMI Get LAN Configuration Parameters request payload.
func buildGetLANConfigPayload(channel, param uint8) [4]byte {
	return [4]byte{channel & 0x0f, param, 0x00, 0x00}
}

// parseIPMILANIPv4 parses an IPMI Get LAN Config response for a 4-byte IPv4 parameter.
// Response layout: [completion_code, param_rev, ip0, ip1, ip2, ip3].
func parseIPMILANIPv4(resp []byte) (string, bool) {
	if len(resp) < 6 || resp[0] != 0x00 {
		return "", false
	}
	ip := net.IPv4(resp[2], resp[3], resp[4], resp[5])
	if ip.IsUnspecified() {
		return "", false
	}
	return ip.String(), true
}

// parseIPMILANMAC parses an IPMI Get LAN Config response for a 6-byte MAC address parameter.
// Response layout: [completion_code, param_rev, m0, m1, m2, m3, m4, m5].
func parseIPMILANMAC(resp []byte) (string, bool) {
	if len(resp) < 8 || resp[0] != 0x00 {
		return "", false
	}
	mac := resp[2:8]
	allZero := true
	for _, b := range mac {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", false
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]), true
}
