package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestLiveManifestSchemaConformance(t *testing.T) {
	m := collectManifest()

	if m.SchemaVersion != "3.0" {
		t.Fatalf("SchemaVersion = %q, want 3.0", m.SchemaVersion)
	}
	if m.PrivilegeLevel != "elevated" && m.PrivilegeLevel != "unprivileged" {
		t.Fatalf("invalid PrivilegeLevel %q", m.PrivilegeLevel)
	}
	if id := sanitizeHostID(&m); id == "" || id == "unknown-host" {
		t.Fatalf("invalid host id %q", id)
	}
	if m.Capabilities == nil {
		t.Fatal("Capabilities is nil")
	}
	if m.Capabilities.BootMode != "uefi" && m.Capabilities.BootMode != "bios" {
		t.Fatalf("invalid Capabilities.BootMode %q", m.Capabilities.BootMode)
	}
	if m.CPU.ISALevel == "" {
		t.Fatal("expected non-empty CPU.ISALevel")
	}
	for _, flag := range m.CPU.Flags {
		if flag != strings.ToLower(flag) {
			t.Fatalf("non-lowercase CPU flag %q", flag)
		}
	}

	validTransports := []string{"nvme", "sata", "sas", "usb", "virtio", "xen", "fc", "iscsi", "mmc", "virtual", "unknown"}
	validMedia := []string{"nvme", "ssd", "hdd", "virtual", "unknown"}
	validPartTables := []string{"gpt", "mbr", "none", "unknown"}
	validLinkTypes := []string{"ethernet", "wifi", "infiniband", "bridge", "bond", "vlan", "virtual", "unknown"}

	virtualDisks := make(map[string]bool)
	for _, b := range m.BlockDevices {
		if !slices.Contains(validTransports, b.Transport) {
			t.Errorf("disk %s: invalid Transport %q", b.Name, b.Transport)
		}
		if !slices.Contains(validMedia, b.MediaType) {
			t.Errorf("disk %s: invalid MediaType %q", b.Name, b.MediaType)
		}
		if !slices.Contains(validPartTables, b.PartitionTable) {
			t.Errorf("disk %s: invalid PartitionTable %q", b.Name, b.PartitionTable)
		}
		if b.IsVirtual {
			virtualDisks[b.Name] = true
		}
	}

	if m.OSTargets != nil {
		for _, cand := range m.OSTargets.Linux.BootDiskCandidates {
			if virtualDisks[cand.Name] {
				t.Errorf("virtual disk %q leaked into BootDiskCandidates", cand.Name)
			}
		}
	}

	for _, n := range m.NICs {
		if !slices.Contains(validLinkTypes, n.LinkType) {
			t.Errorf("nic %s: invalid LinkType %q", n.Name, n.LinkType)
		}
	}
}

func TestManifestMatchesJSONSchemaNoDrift(t *testing.T) {
	schemaBytes, err := os.ReadFile("schema/manifest.schema.json")
	if err != nil {
		t.Fatalf("read schema/manifest.schema.json: %v", err)
	}
	var schemaDoc map[string]any
	if err := json.Unmarshal(schemaBytes, &schemaDoc); err != nil {
		t.Fatalf("parse schema/manifest.schema.json: %v", err)
	}

	// Verify a fully populated Manifest + live Manifest only emit keys declared in manifest.schema.json.
	m := collectManifest()
	if m.Network == nil {
		m.Network = &NetworkContext{BootInterface: "en0"}
	}
	if m.SMBIOS == nil {
		m.SMBIOS = &SMBIOSSummary{}
	}
	raw, err := json.Marshal(&m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}

	checkObjectKeys(t, "root", doc, schemaDoc)
	if sysMap, ok := doc["system"].(map[string]any); ok {
		props := schemaDoc["properties"].(map[string]any)
		checkObjectKeys(t, "system", sysMap, props["system"].(map[string]any))
	}
	if capMap, ok := doc["capabilities"].(map[string]any); ok {
		props := schemaDoc["properties"].(map[string]any)
		checkObjectKeys(t, "capabilities", capMap, props["capabilities"].(map[string]any))
	}
	if cpuMap, ok := doc["cpu"].(map[string]any); ok {
		props := schemaDoc["properties"].(map[string]any)
		checkObjectKeys(t, "cpu", cpuMap, props["cpu"].(map[string]any))
	}
	if netMap, ok := doc["network"].(map[string]any); ok {
		props := schemaDoc["properties"].(map[string]any)
		checkObjectKeys(t, "network", netMap, props["network"].(map[string]any))
	}
}

func checkObjectKeys(t *testing.T, label string, obj map[string]any, schema map[string]any) {
	t.Helper()
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("%s: schema missing properties map", label)
	}
	for k := range obj {
		if _, exists := props[k]; !exists {
			t.Errorf("%s: emitted JSON key %q is not documented in schema/manifest.schema.json", label, k)
		}
	}
	if reqs, ok := schema["required"].([]any); ok {
		for _, r := range reqs {
			rk := r.(string)
			if _, exists := obj[rk]; !exists {
				t.Errorf("%s: required schema key %q missing from emitted JSON", label, rk)
			}
		}
	}
}
