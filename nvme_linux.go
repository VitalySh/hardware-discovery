//go:build linux

package main

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// _IOWR('N', 0x41, struct nvme_admin_cmd) -> 0xC0484E41 on Linux
	nvmeIoctlAdminCmd  = 0xC0484E41
	nvmeAdminGetLogPg  = 0x02
	nvmeNSIDBroadcast  = 0xFFFFFFFF
	nvmeSMARTLogCDW10  = 0x007F0002 // LID=0x02 (SMART/Health), NUMDL=127 (128 dwords = 512 bytes)
)

// nvmeAdminCmd mirrors Linux <linux/nvme_ioctl.h> struct nvme_admin_cmd (72 bytes).
type nvmeAdminCmd struct {
	Opcode      uint8
	Flags       uint8
	Rsvd1       uint16
	NSID        uint32
	CDW2        uint32
	CDW3        uint32
	Metadata    uint64
	Addr        uint64
	MetadataLen uint32
	DataLen     uint32
	CDW10       uint32
	CDW11       uint32
	CDW12       uint32
	CDW13       uint32
	CDW14       uint32
	CDW15       uint32
	TimeoutMs   uint32
	Result      uint32
}

// Compile-time ABI size assertion verified on linux/amd64 and linux/arm64.
var _ [72]byte = [unsafe.Sizeof(nvmeAdminCmd{})]byte{}

func probeLinuxNVMeSMART(devPath string) *NVMeSMART {
	fd, err := unix.Open(devPath, unix.O_RDONLY, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)

	var buf [512]byte
	cmd := nvmeAdminCmd{
		Opcode:    nvmeAdminGetLogPg,
		NSID:      nvmeNSIDBroadcast,
		Addr:      uint64(uintptr(unsafe.Pointer(&buf[0]))),
		DataLen:   uint32(len(buf)),
		CDW10:     nvmeSMARTLogCDW10,
		TimeoutMs: 2000,
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), nvmeIoctlAdminCmd, uintptr(unsafe.Pointer(&cmd)))
	runtime.KeepAlive(&buf)
	runtime.KeepAlive(&cmd)
	if errno != 0 {
		return nil
	}
	smart, ok := parseNVMeSMARTLog(buf[:])
	if !ok {
		return nil
	}
	return smart
}
