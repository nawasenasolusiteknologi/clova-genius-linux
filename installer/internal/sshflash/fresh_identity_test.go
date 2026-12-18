package sshflash

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The identity partition (mtd2 / nv_ro) is 1 MiB — 8 erase blocks of 128 KiB —
// but the window that is read is chosen by the partition table of the Linux in
// use, not by the data. The RAM-boot table used for backup/install starts the
// window one erase block before the vendor table, so on one and the same unit a
// read can begin with a UBI erase-counter block and another with the identity
// record itself. Both shapes were dumped from Clova #2:
//
//	2026-12-11 RAM boot  -> mtd2-ecc.bin starts with a `UBI#` header (counter 2)
//	2026-12-15 vendor fw -> nv partition starts with the identity record
//
// matchFresh must accept either, because both are this unit's own identity
// partition. What it must keep refusing is a dump that carries no identity at
// all, and a dump whose identity content is not the one the unit reads back.
const (
	nvEraseSize = 131072
	nvDumpSize  = 1048576
)

// nvIdentityRecord is the identity record as the vendor partition table dumps
// it: a 4-byte tag, 4 zero bytes, then the identity fields.
func nvIdentityRecord(serial string) []byte {
	rec := []byte{0x67, 0x82, 0xa2, 0x87, 0, 0, 0, 0}
	rec = append(rec, []byte("hobot_id="+strings.Repeat("Q", 96)+"\n")...)
	rec = append(rec, []byte("dev_serial_num="+serial+"\n")...)
	rec = append(rec, []byte("dev_ruid="+strings.Repeat("r", 52)+"\n")...)
	rec = append(rec, []byte("dev_model_name=NL-S300KRL\nfactory_all=1\n")...)
	return rec
}

// nvDumpVendorShape is the dump the vendor partition table produces: identity
// record first, no UBI header anywhere.
func nvDumpVendorShape(serial string) []byte {
	dump := bytes.Repeat([]byte{0xFF}, nvDumpSize)
	copy(dump, nvIdentityRecord(serial))
	return dump
}

// nvDumpRAMBootShape is the dump the RAM-boot partition table produces: one UBI
// erase-counter block, then the identity record.
func nvDumpRAMBootShape(serial string, counter uint64) []byte {
	dump := bytes.Repeat([]byte{0xFF}, nvDumpSize)
	header := make([]byte, ubiECHeaderSize)
	copy(header, ubiECHeaderMagic)
	header[4] = 1
	binary.BigEndian.PutUint64(header[8:16], counter)
	binary.BigEndian.PutUint32(header[16:20], 0x800)
	binary.BigEndian.PutUint32(header[20:24], 0x1000)
	binary.BigEndian.PutUint32(header[24:28], 0x4E562871)
	binary.BigEndian.PutUint32(header[60:64], ubiHeaderCRC(header[:60]))
	copy(dump, header)
	copy(dump[nvEraseSize:], nvIdentityRecord(serial))
	return dump
}

// identityMatchFixture writes dump as the backup's mtd2-ecc.bin and answers the
// live identity-partition read with live.
func identityMatchFixture(t *testing.T, dump, live []byte) (*Client, string) {
	t.Helper()
	dir := t.TempDir()
	if dump != nil {
		if err := os.WriteFile(filepath.Join(dir, "mtd2-ecc.bin"), dump, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if live == nil {
		live = dump
	}
	c := &Client{runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
		if !strings.Contains(cmd, "dump-ecc /dev/mtd2ro") {
			t.Fatalf("unexpected command %q", cmd)
		}
		return live, nil, 0, nil
	}}
	return c, dir
}

// The reported field failure: a verified backup of the unit's own identity
// partition is refused with "partisi identitas tidak sah" because the dump
// happens to start with the identity record instead of a UBI erase-counter
// block.
func TestMatchFreshAcceptsVendorShapeIdentityDump(t *testing.T) {
	c, dir := identityMatchFixture(t, nvDumpVendorShape("61533322"), nil)
	if err := c.matchFresh(dir); err != nil {
		t.Fatalf("verified identity dump refused: %v", err)
	}
}

func TestMatchFreshAcceptsRAMBootShapeIdentityDump(t *testing.T) {
	c, dir := identityMatchFixture(t, nvDumpRAMBootShape("61533322", 2), nil)
	if err := c.matchFresh(dir); err != nil {
		t.Fatalf("RAM-boot shape refused: %v", err)
	}
	// The erase counter legitimately moves between two reads of one unit.
	c, dir = identityMatchFixture(t, nvDumpRAMBootShape("61533322", 2), nvDumpRAMBootShape("61533322", 3))
	if err := c.matchFresh(dir); err != nil {
		t.Fatalf("moved erase counter refused: %v", err)
	}
}

func TestMatchFreshRejectsDumpWithoutIdentity(t *testing.T) {
	cases := map[string][]byte{
		"erased": bytes.Repeat([]byte{0xFF}, nvDumpSize),
		"zeros":  make([]byte, nvDumpSize),
		"magic only, header CRC wrong": func() []byte {
			dump := bytes.Repeat([]byte{0xFF}, nvDumpSize)
			copy(dump, append([]byte("UBI#"), 1, 0, 0, 0))
			return dump
		}(),
	}
	for name, dump := range cases {
		c, dir := identityMatchFixture(t, dump, nil)
		err := c.matchFresh(dir)
		if err == nil || !strings.Contains(err.Error(), "partisi identitas tidak sah") {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
}

func TestMatchFreshRejectsWrongSizeDump(t *testing.T) {
	dump := nvDumpVendorShape("61533322")
	c, dir := identityMatchFixture(t, dump[:nvDumpSize-1], nil)
	err := c.matchFresh(dir)
	if err == nil || !strings.Contains(err.Error(), "ukuran dump partisi identitas") {
		t.Fatalf("truncated dump: %v", err)
	}
}

func TestMatchFreshRejectsMissingDump(t *testing.T) {
	c, dir := identityMatchFixture(t, nil, nil)
	err := c.matchFresh(dir)
	if err == nil || !strings.Contains(err.Error(), "tidak terbaca") {
		t.Fatalf("missing dump: %v", err)
	}
}

// Offline reproduction against a dump taken from the real unit. Point CG_NV_DUMP
// at an original Clova identity-partition dump (the vendor-firmware `nv` read of
// Clova #2, or a RAM-boot `mtd2-ecc.bin`); both are this unit's identity
// partition and both must pass.
func TestMatchFreshRealIdentityDumpOffline(t *testing.T) {
	path := os.Getenv("CG_NV_DUMP")
	if path == "" {
		t.Skip("set CG_NV_DUMP to an original Clova identity-partition dump")
	}
	dump, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, dir := identityMatchFixture(t, dump, nil)
	if err := c.matchFresh(dir); err != nil {
		t.Fatalf("%s refused: %v", path, err)
	}
}

// Identity protection stays intact: a dump that is shaped like an identity
// partition but belongs to another unit is still refused.
func TestMatchFreshRejectsForeignIdentityDump(t *testing.T) {
	c, dir := identityMatchFixture(t, nvDumpVendorShape("10000001"), nvDumpVendorShape("20000002"))
	err := c.matchFresh(dir)
	if err == nil || !strings.Contains(err.Error(), "identitas mtd2 tidak cocok") {
		t.Fatalf("foreign unit accepted: %v", err)
	}
}
