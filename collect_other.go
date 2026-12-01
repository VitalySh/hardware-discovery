//go:build !linux && !darwin && !windows

package main

import (
	"archive/tar"
	"runtime"
)

func populatePlatformManifest(m *Manifest) *platformArtifacts {
	m.PrivilegeLevel = "unprivileged"
	m.CPU = CPUInfo{
		Arch:         runtime.GOARCH,
		LogicalCores: runtime.NumCPU(),
	}
	m.Warnings = append(m.Warnings, "unsupported OS collector: "+runtime.GOOS)
	return nil
}

func archivePlatformBundle(_ *tar.Writer, _ func(string, []byte) error, _ *Manifest, _ *platformArtifacts) {
}
