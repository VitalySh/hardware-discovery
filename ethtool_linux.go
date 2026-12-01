//go:build linux

package main

import (
	"bytes"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	siocEthtool    = 0x8946
	ethtoolGDrvInf = 0x00000003
)

type ethtoolIfreq struct {
	Name [16]byte
	Data uintptr
	_    [16]byte
}

type ethtoolDrvInfo struct {
	Cmd         uint32
	Driver      [32]byte
	Version     [32]byte
	FWVersion   [32]byte
	BusInfo     [32]byte
	EROMVersion [32]byte
	Reserved2   [12]byte
	NPrivFlags  uint32
	NStats      uint32
	TestInfoLen uint32
	EEDumpLen   uint32
	RegDumpLen  uint32
}

// Compile-time ABI size assertions verified on linux/amd64 and linux/arm64.
var (
	_ [40]byte  = [unsafe.Sizeof(ethtoolIfreq{})]byte{}
	_ [196]byte = [unsafe.Sizeof(ethtoolDrvInfo{})]byte{}
)

func queryEthtoolDrvInfo(ifName string) (driver, driverVersion, fwVersion string) {
	if len(ifName) == 0 || len(ifName) >= 16 {
		return "", "", ""
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return "", "", ""
	}
	defer unix.Close(fd)

	info := ethtoolDrvInfo{Cmd: ethtoolGDrvInf}
	var ifr ethtoolIfreq
	copy(ifr.Name[:], ifName)
	ifr.Data = uintptr(unsafe.Pointer(&info))

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), siocEthtool, uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(&info)
	runtime.KeepAlive(&ifr)
	if errno != 0 {
		return "", "", ""
	}
	return cBytesString(info.Driver[:]), cBytesString(info.Version[:]), cBytesString(info.FWVersion[:])
}

func cBytesString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return strings.TrimSpace(string(b))
}
