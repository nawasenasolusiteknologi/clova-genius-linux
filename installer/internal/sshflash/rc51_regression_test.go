package sshflash

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const clova2AuditSample = `MTD0 dev=/dev/mtd0ro size=20971520 erasesize=131072 writesize=2048 oobsize=64 blocks=160 ecc_corrected=0 ecc_failed=0 badblocks=0 bbtblocks=0
MTD1 dev=/dev/mtd1ro size=117440512 erasesize=131072 writesize=2048 oobsize=64 blocks=896 ecc_corrected=0 ecc_failed=4 badblocks=0 bbtblocks=0
MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4
MTD1_UBI_SCAN good_ec=895 good_vid=418 empty_ec=0 ec_ecc_err=1 ecc_failed_before=4 ecc_failed_after=8 ecc_corrected_delta=0
NAND_AUDIT_RO_OK
`

func writeClova2BackupFixture(t *testing.T, dir string, mtd2 []byte, audit string, tarMembers []tarMember) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	tarData := tar121(t, tarMembers)
	if err := os.WriteFile(filepath.Join(dir, system121), tarData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mtd2-ecc.bin"), mtd2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, auditReportName), []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}
	sums := digest121(tarData) + "  " + system121 + "\n" + digest121(mtd2) + "  mtd2-ecc.bin\n"
	if err := os.WriteFile(filepath.Join(dir, backupManifestName), []byte(sums), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalECCBlock414ClearsAcrossParentAndDirectFolders(t *testing.T) {
	parent := t.TempDir()
	sub := filepath.Join(parent, "clova-full-backup-20261215-120052")
	mtd2 := make([]byte, 1048576)
	copy(mtd2, []byte("dev_serial_num=CLOVA2_UNIT\n"))
	writeClova2BackupFixture(t, sub, mtd2, clova2AuditSample, []tarMember{
		{"etc/clova-release", []byte("1.2.1\n"), ""},
	})

	c := &Client{
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			switch {
			case strings.Contains(cmd, "test -x /tmp/clova-nand-tool"):
				return []byte("OK"), nil, 0, nil
			case strings.Contains(cmd, "/tmp/clova-nand-tool audit"):
				return []byte(clova2AuditSample), nil, 0, nil
			case strings.Contains(cmd, "dump-ecc /dev/mtd2ro"):
				return mtd2, nil, 0, nil
			}
			return nil, nil, 0, nil
		},
	}

	if err := c.CheckNANDWriteHealth(nil, parent); err != nil {
		t.Fatalf("parent backup dir should clear historical block 414: %v", err)
	}
	if err := c.CheckNANDWriteHealth(nil, sub); err != nil {
		t.Fatalf("direct backup dir should clear historical block 414: %v", err)
	}
	if err := c.CheckNANDWriteHealth(nil, t.TempDir(), parent); err != nil {
		t.Fatalf("second folder in historicalBackup slice must be searched: %v", err)
	}
	foreign := make([]byte, 1048576)
	copy(foreign, []byte("dev_serial_num=OTHER_UNIT\n"))
	cForeign := &Client{
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			switch {
			case strings.Contains(cmd, "test -x /tmp/clova-nand-tool"):
				return []byte("OK"), nil, 0, nil
			case strings.Contains(cmd, "/tmp/clova-nand-tool audit"):
				return []byte(clova2AuditSample), nil, 0, nil
			case strings.Contains(cmd, "dump-ecc /dev/mtd2ro"):
				return foreign, nil, 0, nil
			}
			return nil, nil, 0, nil
		},
	}
	if err := cForeign.CheckNANDWriteHealth(nil, parent); err == nil {
		t.Fatal("foreign unit must remain blocked by ECC protection")
	}
}

func TestResolveRestoreBackupDirHandlesParentSubfolderAndAmbiguity(t *testing.T) {
	parent := t.TempDir()
	sub := filepath.Join(parent, "clova-full-backup-20261215-120052")
	mtd2 := make([]byte, 1048576)
	copy(mtd2, []byte("dev_serial_num=CLOVA2_UNIT\n"))
	writeClova2BackupFixture(t, sub, mtd2, clova2AuditSample, []tarMember{{"etc/os-release", []byte("x"), ""}})

	got, err := ResolveRestoreBackupDir(sub)
	if err != nil || got != sub {
		t.Fatalf("direct folder: got=%q err=%v", got, err)
	}
	got, err = ResolveRestoreBackupDir(parent)
	if err != nil || got != sub {
		t.Fatalf("parent folder with 1 backup: got=%q err=%v", got, err)
	}
	cp := filepath.Join(parent, "clova-checkpoint-20261215-133111")
	if err := os.MkdirAll(cp, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cp, backupManifestName), []byte(""), 0o600)
	_ = os.WriteFile(filepath.Join(cp, system121), []byte("x"), 0o600)
	got, err = ResolveRestoreBackupDir(parent)
	if err != nil || got != sub {
		t.Fatalf("parent with 1 full + 1 checkpoint should pick full backup: got=%q err=%v", got, err)
	}
	sub2 := filepath.Join(parent, "clova-full-backup-20261217-110106")
	writeClova2BackupFixture(t, sub2, mtd2, clova2AuditSample, []tarMember{{"etc/os-release", []byte("x"), ""}})
	if _, err := ResolveRestoreBackupDir(parent); err == nil {
		t.Fatal("parent with two full backups must refuse to guess")
	}
}

func TestNormalizeRealWiFiMACAndProbeRejectsVirtualRNDIS(t *testing.T) {
	for _, good := range []string{"d4:12:43:00:00:02", "C0-84-7D-00-00-33", "  d4:12:43:00:00:cc\n"} {
		if got := NormalizeRealWiFiMAC(good); got == "" {
			t.Fatalf("valid hardware MAC %q rejected", good)
		}
	}
	for _, bad := range []string{
		"02:00:00:11:22:33",
		"da:12:43:00:00:02",
		"01:00:5e:00:00:01",
		"00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff",
		"belum-teraktivasi",
		"61533322",
		"",
	} {
		if got := NormalizeRealWiFiMAC(bad); got != "" {
			t.Fatalf("invalid/virtual MAC %q must be rejected, got %q", bad, got)
		}
	}

	c := &Client{
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			return []byte("WLAN0=02:11:22:33:44:55\nDEVID=d4:12:43:00:00:02\n"), nil, 0, nil
		},
	}
	mac, src := c.ProbeDeviceWiFiMACReadOnly()
	if mac != "d4:12:43:00:00:02" || src != "mtd1:/etc/xiaozhi/device_id" {
		t.Fatalf("ProbeDeviceWiFiMACReadOnly got mac=%q src=%q", mac, src)
	}
}

func TestXiaozhiBackupNotReusedForFreshInstallStock(t *testing.T) {
	parent := t.TempDir()
	sub := filepath.Join(parent, "clova-full-backup-20261215-120052")
	mtd2 := make([]byte, 1048576)
	copy(mtd2, []byte("dev_serial_num=CLOVA2_UNIT\n"))
	writeClova2BackupFixture(t, sub, mtd2, clova2AuditSample, []tarMember{
		{"bin", nil, "usr/bin"},
		{"lib", nil, "usr/lib"},
		{"sbin", nil, "usr/sbin"},
		{"etc/clova-release", []byte("1.2.1\n"), ""},
	})
	if HasReusableStockBackupCandidate(parent) {
		t.Fatal("Xiaozhi backup must NOT be treated as reusable factory stock backup")
	}
}
