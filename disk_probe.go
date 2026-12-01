package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"
)

var gptTypeNames = map[string]string{
	"c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System",
	"e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft Reserved",
	"ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft Basic Data",
	"de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows Recovery",
	"0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux Filesystem",
	"0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux Swap",
	"e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
	"a19d880f-05fc-4d3b-a006-743f0f84911e": "Linux RAID",
	"21686148-6449-6e6f-744e-656564454649": "BIOS Boot",
	"7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
	"48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
	"6a898cc3-1dd2-11b2-99a6-080020736631": "ZFS / Apple ZFS",
}

// probeDiskLayout reads MBR/GPT headers and filesystem magic bytes directly from a block device.
func probeDiskLayout(devPath string, logicalSec uint64) (partTable, diskGUID, wholeFS string, parts []PartitionInfo, ok bool) {
	f, err := os.Open(devPath)
	if err != nil {
		return "unknown", "", "", nil, false
	}
	defer f.Close()

	if logicalSec == 0 {
		logicalSec = 512
	}

	// Read first 128 KiB (covers MBR, GPT header + entries, and whole-disk FS superblocks including btrfs at 65600).
	head := make([]byte, 131072)
	n, _ := io.ReadFull(f, head)
	if n < 512 {
		return "none", "", "", nil, true
	}
	head = head[:n]

	// 1. Check for GPT header at LBA 1 (offset = logicalSec, fallback 512).
	gptOff := int(logicalSec)
	if gptOff+92 > len(head) || string(head[gptOff:gptOff+8]) != "EFI PART" {
		if len(head) >= 512+92 && string(head[512:520]) == "EFI PART" {
			gptOff = 512
			logicalSec = 512
		} else {
			gptOff = -1
		}
	}

	if gptOff >= 0 {
		hdr := head[gptOff:]
		diskGUID = formatMixedEndianGUID(hdr[56:72])
		entriesLBA := binary.LittleEndian.Uint64(hdr[72:80])
		numEntries := binary.LittleEndian.Uint32(hdr[80:84])
		entrySize := binary.LittleEndian.Uint32(hdr[84:88])

		if entrySize >= 128 && entrySize <= 4096 && numEntries > 0 && numEntries <= 512 {
			tblSize := uint64(numEntries) * uint64(entrySize)
			if tblSize > 0 && tblSize <= 2<<20 {
				tblBuf := make([]byte, int(tblSize))
				if _, err := f.ReadAt(tblBuf, int64(entriesLBA*logicalSec)); err == nil {
					for idx := uint32(0); idx < numEntries; idx++ {
						e := tblBuf[idx*entrySize : (idx+1)*entrySize]
						if isAllZero(e[:16]) {
							continue
						}
						typeGUID := formatMixedEndianGUID(e[0:16])
						partUUID := formatMixedEndianGUID(e[16:32])
						firstLBA := binary.LittleEndian.Uint64(e[32:40])
						lastLBA := binary.LittleEndian.Uint64(e[40:48])
						if lastLBA < firstLBA {
							continue
						}
						startB := firstLBA * logicalSec
						sizeB := (lastLBA - firstLBA + 1) * logicalSec
						fs := probeFilesystemAt(f, int64(startB))

						parts = append(parts, PartitionInfo{
							Number:     int(idx) + 1,
							StartBytes: startB,
							SizeBytes:  sizeB,
							TypeGUID:   typeGUID,
							TypeName:   gptTypeNames[typeGUID],
							PartUUID:   partUUID,
							PartLabel:  decodeUTF16LE(e[56:128]),
							Filesystem: fs,
						})
					}
				}
			}
		}
		return "gpt", diskGUID, "", parts, true
	}

	// 2. Check MBR signature (0x55AA at 510..511) with at least one non-empty non-protective partition.
	if head[510] == 0x55 && head[511] == 0xAA {
		sig := binary.LittleEndian.Uint32(head[440:444])
		var mbrParts []PartitionInfo
		for i := 0; i < 4; i++ {
			e := head[446+i*16 : 446+(i+1)*16]
			pType := e[4]
			startLBA := uint64(binary.LittleEndian.Uint32(e[8:12]))
			numSec := uint64(binary.LittleEndian.Uint32(e[12:16]))
			if pType == 0 || pType == 0xee || numSec == 0 {
				continue
			}
			startB := startLBA * logicalSec
			sizeB := numSec * logicalSec
			mbrParts = append(mbrParts, PartitionInfo{
				Number:     i + 1,
				StartBytes: startB,
				SizeBytes:  sizeB,
				TypeCode:   fmt.Sprintf("0x%02x", pType),
				TypeName:   mbrTypeName(pType),
				Bootable:   e[0] == 0x80,
				Filesystem: probeFilesystemAt(f, int64(startB)),
			})
		}
		if len(mbrParts) > 0 {
			return "mbr", fmt.Sprintf("0x%08x", sig), "", mbrParts, true
		}
	}

	// 3. No partition table — check if the whole disk holds a raw filesystem, LVM PV, LUKS, or ZFS.
	wholeFS = detectFSFromBuffer(head)
	return "none", "", wholeFS, nil, true
}

func probeFilesystemAt(r io.ReaderAt, offset int64) string {
	buf := make([]byte, 131072)
	n, _ := r.ReadAt(buf, offset)
	if n < 512 {
		return ""
	}
	return detectFSFromBuffer(buf[:n])
}

func detectFSFromBuffer(b []byte) string {
	if len(b) >= 4 && string(b[0:4]) == "XFSB" {
		return "xfs"
	}
	if len(b) >= 6 && string(b[0:6]) == "LUKS\xba\xbe" {
		return "luks"
	}
	if len(b) >= 11 && string(b[3:11]) == "NTFS    " {
		return "ntfs"
	}
	if len(b) >= 36 && string(b[32:36]) == "NXSB" {
		return "apfs"
	}
	if len(b) >= 1024 && string(b[512:520]) == "LABELONE" && bytes.Contains(b[520:544], []byte("LVM2")) {
		return "lvm2_pv"
	}
	if len(b) >= 1082 && binary.LittleEndian.Uint16(b[1080:1082]) == 0xEF53 {
		// Distinguish ext2/ext3/ext4 via feature flags if present.
		if len(b) >= 1128 {
			compat := binary.LittleEndian.Uint32(b[1116:1120])
			incompat := binary.LittleEndian.Uint32(b[1120:1124])
			switch {
			case incompat&0x0040 != 0 || incompat&0x0080 != 0: // EXTENTS or 64BIT
				return "ext4"
			case compat&0x0004 != 0: // HAS_JOURNAL
				return "ext3"
			default:
				return "ext2"
			}
		}
		return "ext"
	}
	if len(b) >= 4096 && (string(b[4086:4096]) == "SWAPSPACE2" || string(b[4086:4096]) == "SWAP-SPACE") {
		return "swap"
	}
	if len(b) >= 32774 && string(b[32769:32774]) == "CD001" {
		return "iso9660"
	}
	if len(b) >= 65608 && string(b[65600:65608]) == "_BHRfS_M" {
		return "btrfs"
	}
	if len(b) >= 90 && (string(b[82:90]) == "FAT32   " || string(b[54:62]) == "FAT16   " || string(b[54:62]) == "FAT12   ") {
		return "vfat"
	}
	return ""
}

func formatMixedEndianGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		binary.LittleEndian.Uint32(b[0:4]),
		binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]),
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
	)
}

func decodeUTF16LE(b []byte) string {
	u16 := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func mbrTypeName(code byte) string {
	switch code {
	case 0x07:
		return "HPFS/NTFS/exFAT"
	case 0x0b, 0x0c:
		return "W95 FAT32"
	case 0x82:
		return "Linux Swap"
	case 0x83:
		return "Linux"
	case 0x8e:
		return "Linux LVM"
	case 0xef:
		return "EFI (FAT-12/16/32)"
	case 0xfd:
		return "Linux RAID"
	default:
		return ""
	}
}
