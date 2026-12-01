//go:build linux

package main

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux <linux/ipmi.h> ABI structures for 64-bit platforms (amd64 / arm64).
const (
	ipmiSystemInterfaceAddrType = 0x0c
	ipmiBMCChannel              = 0x0f

	// _IOR('i', 13, struct ipmi_req) -> 0x8028690d on 64-bit Linux
	ipmiCtlSendCommand = 0x8028690d
	// _IOWR('i', 11, struct ipmi_recv) -> 0xc030690b on 64-bit Linux
	ipmiCtlReceiveMsgTrunc = 0xc030690b
)

type ipmiSystemInterfaceAddr struct {
	AddrType int32
	Channel  int16
	LUN      uint8
	_        uint8
}

type ipmiMsg struct {
	NetFn   uint8
	Cmd     uint8
	DataLen uint16
	_       uint32
	Data    uintptr
}

type ipmiReq struct {
	Addr    uintptr
	AddrLen uint32
	_       uint32
	MsgID   int64
	Msg     ipmiMsg
}

type ipmiRecv struct {
	RecvType int32
	_        uint32
	Addr     uintptr
	AddrLen  uint32
	_        uint32
	MsgID    int64
	Msg      ipmiMsg
}

// Compile-time ABI size assertions verified across linux/amd64 and linux/arm64 builds.
var (
	_ [8]byte  = [unsafe.Sizeof(ipmiSystemInterfaceAddr{})]byte{}
	_ [16]byte = [unsafe.Sizeof(ipmiMsg{})]byte{}
	_ [40]byte = [unsafe.Sizeof(ipmiReq{})]byte{}
	_ [48]byte = [unsafe.Sizeof(ipmiRecv{})]byte{}
)

// probeIPMILANConfig queries /dev/ipmi0 across LAN channels 1..15 with a strict 2-second
// poll timeout per ioctl so a wedged or unconfigured BMC never hangs unattended discovery.
func probeIPMILANConfig(devPath string) (channel uint8, ipAddr, netmask, gateway, mac string, ok bool) {
	fd, err := unix.Open(devPath, unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, "", "", "", "", false
	}
	defer unix.Close(fd)

	var msgID int64 = 1
	sendAndRecv := func(ch, param uint8) ([]byte, error) {
		payload := buildGetLANConfigPayload(ch, param)
		addr := ipmiSystemInterfaceAddr{
			AddrType: ipmiSystemInterfaceAddrType,
			Channel:  ipmiBMCChannel,
			LUN:      0,
		}
		id := msgID
		msgID++
		req := ipmiReq{
			Addr:    uintptr(unsafe.Pointer(&addr)),
			AddrLen: uint32(unsafe.Sizeof(addr)),
			MsgID:   id,
			Msg: ipmiMsg{
				NetFn:   ipmiNetFnTransport,
				Cmd:     ipmiCmdGetLANConfig,
				DataLen: uint16(len(payload)),
				Data:    uintptr(unsafe.Pointer(&payload[0])),
			},
		}
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ipmiCtlSendCommand, uintptr(unsafe.Pointer(&req)))
		runtime.KeepAlive(&addr)
		runtime.KeepAlive(&payload)
		runtime.KeepAlive(&req)
		if errno != 0 {
			return nil, errno
		}

		// Wait up to 2000ms total for the matching MsgID response, retrying EINTR and draining stale replies.
		deadline := time.Now().Add(2 * time.Second)
		for tries := 0; tries < 8; tries++ {
			remMs := int(time.Until(deadline).Milliseconds())
			if remMs <= 0 {
				return nil, fmt.Errorf("ipmi timeout on channel %d param %d", ch, param)
			}
			pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			n, err := unix.Poll(pfds, remMs)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return nil, err
			}
			if n <= 0 || pfds[0].Revents&unix.POLLIN == 0 {
				return nil, fmt.Errorf("ipmi timeout on channel %d param %d", ch, param)
			}

			var recvAddr ipmiSystemInterfaceAddr
			var recvBuf [64]byte
			recv := ipmiRecv{
				Addr:    uintptr(unsafe.Pointer(&recvAddr)),
				AddrLen: uint32(unsafe.Sizeof(recvAddr)),
				Msg: ipmiMsg{
					DataLen: uint16(len(recvBuf)),
					Data:    uintptr(unsafe.Pointer(&recvBuf[0])),
				},
			}
			_, _, errno = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ipmiCtlReceiveMsgTrunc, uintptr(unsafe.Pointer(&recv)))
			runtime.KeepAlive(&recvAddr)
			runtime.KeepAlive(&recvBuf)
			runtime.KeepAlive(&recv)
			if errno != 0 {
				return nil, errno
			}
			if recv.MsgID != id {
				// Stale reply from an earlier timed-out request; keep waiting until deadline.
				continue
			}
			rlen := int(recv.Msg.DataLen)
			if rlen > len(recvBuf) {
				rlen = len(recvBuf)
			}
			out := make([]byte, rlen)
			copy(out, recvBuf[:rlen])
			return out, nil
		}
		return nil, fmt.Errorf("ipmi no matching reply on channel %d param %d", ch, param)
	}

	for ch := uint8(1); ch <= 15; ch++ {
		respIP, err := sendAndRecv(ch, ipmiLANParamIPv4)
		if err != nil {
			continue
		}
		ip, validIP := parseIPMILANIPv4(respIP)
		respMAC, errMAC := sendAndRecv(ch, ipmiLANParamMAC)
		var m string
		var validMAC bool
		if errMAC == nil {
			m, validMAC = parseIPMILANMAC(respMAC)
		}
		if !validIP && !validMAC {
			continue
		}
		var mask, gw string
		if respMask, err := sendAndRecv(ch, ipmiLANParamSubnetMask); err == nil {
			mask, _ = parseIPMILANIPv4(respMask)
		}
		if respGW, err := sendAndRecv(ch, ipmiLANParamDefaultGW); err == nil {
			gw, _ = parseIPMILANIPv4(respGW)
		}
		return ch, ip, mask, gw, m, true
	}
	return 0, "", "", "", "", false
}
