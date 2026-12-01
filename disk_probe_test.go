package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectFSFromBuffer(t *testing.T) {
	tests := []struct {
		name  string
		setup func() []byte
		want  string
	}{
		{
			name: "xfs",
			setup: func() []byte {
				b := make([]byte, 512)
				copy(b[0:4], "XFSB")
				return b
			},
			want: "xfs",
		},
		{
			name: "luks",
			setup: func() []byte {
				b := make([]byte, 512)
				copy(b[0:6], "LUKS\xba\xbe")
				return b
			},
			want: "luks",
		},
		{
			name: "ntfs",
			setup: func() []byte {
				b := make([]byte, 512)
				copy(b[3:11], "NTFS    ")
				return b
			},
			want: "ntfs",
		},
		{
			name: "apfs",
			setup: func() []byte {
				b := make([]byte, 512)
				copy(b[32:36], "NXSB")
				return b
			},
			want: "apfs",
		},
		{
			name: "lvm2",
			setup: func() []byte {
				b := make([]byte, 1024)
				copy(b[512:520], "LABELONE")
				copy(b[528:536], "LVM2 001")
				return b
			},
			want: "lvm2_pv",
		},
		{
			name: "ext4",
			setup: func() []byte {
				b := make([]byte, 2048)
				binary.LittleEndian.PutUint16(b[1080:1082], 0xEF53)
				binary.LittleEndian.PutUint32(b[1120:1124], 0x0040) // EXTENTS
				return b
			},
			want: "ext4",
		},
		{
			name: "ext3",
			setup: func() []byte {
				b := make([]byte, 2048)
				binary.LittleEndian.PutUint16(b[1080:1082], 0xEF53)
				binary.LittleEndian.PutUint32(b[1116:1120], 0x0004) // HAS_JOURNAL
				return b
			},
			want: "ext3",
		},
		{
			name: "ext2",
			setup: func() []byte {
				b := make([]byte, 2048)
				binary.LittleEndian.PutUint16(b[1080:1082], 0xEF53)
				return b
			},
			want: "ext2",
		},
		{
			name: "swap",
			setup: func() []byte {
				b := make([]byte, 4096)
				copy(b[4086:4096], "SWAPSPACE2")
				return b
			},
			want: "swap",
		},
		{
			name: "iso9660",
			setup: func() []byte {
				b := make([]byte, 36000)
				copy(b[32769:32774], "CD001")
				return b
			},
			want: "iso9660",
		},
		{
			name: "btrfs",
			setup: func() []byte {
				b := make([]byte, 131072)
				copy(b[65600:65608], "_BHRfS_M")
				return b
			},
			want: "btrfs",
		},
		{
			name: "vfat",
			setup: func() []byte {
				b := make([]byte, 512)
				copy(b[82:90], "FAT32   ")
				return b
			},
			want: "vfat",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := detectFSFromBuffer(tc.setup())
			if got != tc.want {
				t.Fatalf("detectFSFromBuffer() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestProbeDiskLayoutWholeDiskBtrfs(t *testing.T) {
	img := make([]byte, 131072)
	copy(img[65600:65608], "_BHRfS_M")

	p := filepath.Join(t.TempDir(), "btrfs.img")
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}

	pt, _, wholeFS, parts, ok := probeDiskLayout(p, 512)
	if !ok {
		t.Fatal("probeDiskLayout returned ok=false")
	}
	if pt != "none" || wholeFS != "btrfs" || len(parts) != 0 {
		t.Fatalf("got pt=%q wholeFS=%q parts=%d, want none/btrfs/0", pt, wholeFS, len(parts))
	}
}

func TestProbeDiskLayoutGPTAndBtrfsPartition(t *testing.T) {
	// 512-byte sectors: LBA 0 MBR, LBA 1 GPT hdr, LBA 2..33 entries, LBA 64 partition start (256 sectors = 128 KiB)
	img := make([]byte, (64+300)*512)

	// Protective MBR
	img[446+4] = 0xee
	binary.LittleEndian.PutUint32(img[446+8:446+12], 1)
	binary.LittleEndian.PutUint32(img[446+12:446+16], 363)
	img[510], img[511] = 0x55, 0xaa

	// GPT header at LBA 1 (offset 512)
	hdr := img[512 : 512+92]
	copy(hdr[0:8], "EFI PART")
	// Disk GUID
	binary.LittleEndian.PutUint32(hdr[56:60], 0x11223344)
	binary.LittleEndian.PutUint16(hdr[60:62], 0x5566)
	binary.LittleEndian.PutUint16(hdr[62:64], 0x7788)
	copy(hdr[64:72], []byte{0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01})
	binary.LittleEndian.PutUint64(hdr[72:80], 2)   // entriesLBA
	binary.LittleEndian.PutUint32(hdr[80:84], 128) // numEntries
	binary.LittleEndian.PutUint32(hdr[84:88], 128) // entrySize

	// Partition 1 at LBA 2 (offset 1024): Linux Filesystem GUID 0fc63daf-8483-4772-8e79-3d69d8477de4
	e := img[1024 : 1024+128]
	binary.LittleEndian.PutUint32(e[0:4], 0x0fc63daf)
	binary.LittleEndian.PutUint16(e[4:6], 0x8483)
	binary.LittleEndian.PutUint16(e[6:8], 0x4772)
	copy(e[8:16], []byte{0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4})
	e[16] = 1 // non-zero PartUUID
	binary.LittleEndian.PutUint64(e[32:40], 64)
	binary.LittleEndian.PutUint64(e[40:48], 64+299)
	// UTF-16LE label "root"
	for i, ch := range []uint16{'r', 'o', 'o', 't'} {
		binary.LittleEndian.PutUint16(e[56+i*2:56+i*2+2], ch)
	}

	// Place btrfs magic inside partition 1 at offset 64*512 + 65600
	copy(img[64*512+65600:64*512+65608], "_BHRfS_M")

	p := filepath.Join(t.TempDir(), "gpt.img")
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}

	pt, diskGUID, _, parts, ok := probeDiskLayout(p, 512)
	if !ok || pt != "gpt" {
		t.Fatalf("got ok=%v pt=%q, want true/gpt", ok, pt)
	}
	if diskGUID != "11223344-5566-7788-99aa-bbccddeeff01" {
		t.Fatalf("diskGUID = %q", diskGUID)
	}
	if len(parts) != 1 {
		t.Fatalf("len(parts) = %d, want 1", len(parts))
	}
	if parts[0].TypeName != "Linux Filesystem" || parts[0].PartLabel != "root" || parts[0].Filesystem != "btrfs" {
		t.Fatalf("unexpected partition: %+v", parts[0])
	}
}

func TestProbeDiskLayoutCorruptGPTEntrySizeAndProtectiveMBR(t *testing.T) {
	// Corrupt GPT entrySize should not panic or OOM.
	img := make([]byte, 4096)
	hdr := img[512 : 512+92]
	copy(hdr[0:8], "EFI PART")
	binary.LittleEndian.PutUint64(hdr[72:80], 2)
	binary.LittleEndian.PutUint32(hdr[80:84], 128)
	binary.LittleEndian.PutUint32(hdr[84:88], 0x10000000) // huge corrupt entrySize

	p := filepath.Join(t.TempDir(), "corrupt_gpt.img")
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}
	pt, _, _, parts, ok := probeDiskLayout(p, 512)
	if !ok || pt != "gpt" || len(parts) != 0 {
		t.Fatalf("got ok=%v pt=%q parts=%d, want true/gpt/0", ok, pt, len(parts))
	}

	// Protective MBR (0xEE) alone without GPT header should NOT report MBR partitions.
	pmbr := make([]byte, 4096)
	pmbr[446+4] = 0xee
	binary.LittleEndian.PutUint32(pmbr[446+8:446+12], 1)
	binary.LittleEndian.PutUint32(pmbr[446+12:446+16], 100)
	pmbr[510], pmbr[511] = 0x55, 0xaa

	p2 := filepath.Join(t.TempDir(), "pmbr.img")
	if err := os.WriteFile(p2, pmbr, 0o600); err != nil {
		t.Fatal(err)
	}
	pt2, _, _, parts2, ok2 := probeDiskLayout(p2, 512)
	if !ok2 || pt2 != "none" || len(parts2) != 0 {
		t.Fatalf("protective MBR alone got ok=%v pt=%q parts=%d, want true/none/0", ok2, pt2, len(parts2))
	}
}
