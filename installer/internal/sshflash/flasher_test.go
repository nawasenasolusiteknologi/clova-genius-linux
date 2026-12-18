package sshflash

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validClovaMTD = `dev:    size   erasesize  name
mtd0: 01400000 00020000 "bootloader_boot_ro"
mtd1: 07000000 00020000 "system"
mtd2: 00100000 00020000 "nv_ro"
mtd3: 07b00000 00020000 "bkupgrade_ro"
`

func TestParseAndValidateMTDPass(t *testing.T) {
	parts, err := ParseAndValidateMTD(validClovaMTD)
	if err != nil {
		t.Fatalf("expected valid Clova MTD to pass, got: %v", err)
	}
	if parts["mtd1"].Name != "system" || parts["mtd1"].SizeHex != "07000000" {
		t.Fatalf("unexpected mtd1 parse: %+v", parts["mtd1"])
	}
}

func TestParseAndValidateMTDRejectsMismatch(t *testing.T) {
	wrong := strings.Replace(validClovaMTD, `"system"`, `"rootfs"`, 1)
	if _, err := ParseAndValidateMTD(wrong); err == nil {
		t.Fatalf("expected mismatched mtd1 name to be rejected")
	}
	wrongSize := strings.Replace(validClovaMTD, "01400000", "01000000", 1)
	if _, err := ParseAndValidateMTD(wrongSize); err == nil {
		t.Fatalf("expected mismatched mtd0 bootloader size to be rejected")
	}
}

func TestBuildConfigJSONPublicDefaults(t *testing.T) {
	b, err := BuildConfigJSON(UserConfig{})
	if err != nil {
		t.Fatalf("BuildConfigJSON error: %v", err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("json invalid: %v", err)
	}
	if m["ota_url"] != DefaultOTAURL {
		t.Fatalf("ota_url=%q want %q", m["ota_url"], DefaultOTAURL)
	}
	if m["device_plane_ws_url"] != "" {
		t.Fatalf("default public config must not hardcode a Device Plane URL, got %q", m["device_plane_ws_url"])
	}
}

func TestBuildWPAConfEscaping(t *testing.T) {
	ssid := `My "Home" WiFi`
	pass := `p@ss"word\123`
	out := BuildWPAConf(ssid, pass)
	prof := EncodeWiFiProfile(ssid, pass)
	if !strings.Contains(out, "ssid="+prof.SSID+"\n") {
		t.Fatalf("SSID not hex-encoded like portal AP: %s", out)
	}
	if !strings.Contains(out, "scan_ssid=1\n") {
		t.Fatalf("missing scan_ssid=1 for hidden SSID compatibility: %s", out)
	}
	if !strings.Contains(out, "psk="+prof.PSK+"\n") {
		t.Fatalf("PSK not PBKDF2 hex-encoded like portal AP: %s", out)
	}
	if strings.Contains(out, pass) {
		t.Fatalf("plaintext password must not be written to wpa_clova.conf: %s", out)
	}
}

func TestVerifySHA256SumsFile(t *testing.T) {
	tmp := t.TempDir()
	f1 := filepath.Join(tmp, "sample.bin")
	if err := os.WriteFile(f1, []byte("clova-xiaozhi-v1.0"), 0644); err != nil {
		t.Fatal(err)
	}
	h, err := ComputeFileSHA256(f1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "SHA256SUMS.txt"), []byte(h+"  sample.bin\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySHA256SumsFile(tmp, "SHA256SUMS.txt"); err != nil {
		t.Fatalf("VerifySHA256SumsFile failed: %v", err)
	}
	// Corrupt file and verify failure
	_ = os.WriteFile(f1, []byte("corrupted"), 0644)
	if _, err := VerifySHA256SumsFile(tmp, "SHA256SUMS.txt"); err == nil {
		t.Fatalf("expected corrupted file to fail SHA256 verification")
	}
}

// A mode that never flashes the rootfs must not be blocked by its absence, so
// the subset verifier checks only the named files. A named file the manifest
// forgot to list is still an error, so a package cannot ship an artifact it
// never declares.
func TestVerifySHA256SumsSubset(t *testing.T) {
	tmp := t.TempDir()
	kernel := filepath.Join(tmp, "vmlinuz-6.12.32-current-meson64")
	if err := os.WriteFile(kernel, []byte("kernel"), 0644); err != nil {
		t.Fatal(err)
	}
	kernelSum, err := ComputeFileSHA256(kernel)
	if err != nil {
		t.Fatal(err)
	}
	// The rootfs is listed in the manifest but deliberately not present.
	manifest := kernelSum + "  vmlinuz-6.12.32-current-meson64\n" +
		strings.Repeat("0", 64) + "  clova-xiaozhi-v9.9.9-rootfs.tar.gz\n"
	if err := os.WriteFile(filepath.Join(tmp, "SHA256SUMS.txt"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}

	if _, err := VerifySHA256SumsSubset(tmp, "SHA256SUMS.txt", []string{"vmlinuz-6.12.32-current-meson64"}); err != nil {
		t.Fatalf("subset verification must ignore the absent rootfs: %v", err)
	}
	if _, err := VerifySHA256SumsSubset(tmp, "SHA256SUMS.txt", []string{"vmlinuz-6.12.32-current-meson64", "clova-xiaozhi-v9.9.9-rootfs.tar.gz"}); err == nil {
		t.Fatalf("a listed but absent file must still fail when it is named")
	}
	if _, err := VerifySHA256SumsSubset(tmp, "SHA256SUMS.txt", []string{"not-listed.bin"}); err == nil {
		t.Fatalf("naming a file the manifest omits must fail")
	}
	if _, err := VerifySHA256SumsFile(tmp, "SHA256SUMS.txt"); err == nil {
		t.Fatalf("verifying every listed file must fail on the absent rootfs")
	}
}

func makeMockVerifiedClient(t *testing.T, failStreamOnCmd string) (*Client, *[]string) {
	t.Helper()
	var cmds []string
	c := &Client{
		runHook: func(cmd string) (string, error) {
			cmds = append(cmds, cmd)
			if strings.Contains(cmd, "RAMBOOT_RO_TEST_OK") {
				return "TOP_ENTRIES=18\nCLOVA_STATUS=original_or_stock_rootfs\nRAMBOOT_RO_TEST_OK\n", nil
			}
			return "OK", nil
		},
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			cmds = append(cmds, cmd)
			switch {
			case strings.Contains(cmd, "/sys/firmware/devicetree/base/compatible"):
				// Exact raw NUL-delimited bytes from clova-128m-final.dtb
				return []byte("amlogic,s400\x00amlogic,a113d\x00amlogic,meson-axg\x00"), nil, 0, nil
			case strings.Contains(cmd, "/sys/firmware/devicetree/base/model"):
				return []byte("Amlogic Meson AXG S400 Development Board\x00"), nil, 0, nil
			case strings.Contains(cmd, "===UNAME==="):
				return []byte("===UNAME===\n6.12.32-current-meson64\n===MEM===\n115000\n===MTD===\n" + validClovaMTD), nil, 0, nil
			case cmd == "/tmp/clova-nand-tool audit":
				return []byte(
					"MTD0 dev=/dev/mtd0ro size=20971520 erasesize=131072 writesize=2048 oobsize=64 blocks=160 ecc_corrected=0 ecc_failed=0 badblocks=0 bbtblocks=0\n" +
						"MTD0_BADBLOCK_TOTAL=0\n" +
						"MTD1 dev=/dev/mtd1ro size=117440512 erasesize=131072 writesize=2048 oobsize=64 blocks=896 ecc_corrected=0 ecc_failed=0 badblocks=0 bbtblocks=0\n" +
						"MTD1_BADBLOCK_TOTAL=0\n" +
						"MTD1_UBI_SCAN good_ec=890 good_vid=650 empty_ec=6 ec_ecc_err=0 ecc_failed_before=0 ecc_failed_after=0 ecc_corrected_delta=0\n" +
						"MTD2 dev=/dev/mtd2ro size=1048576 erasesize=131072 writesize=2048 oobsize=64 blocks=8 ecc_corrected=0 ecc_failed=0 badblocks=0 bbtblocks=0\n" +
						"MTD2_BADBLOCK_TOTAL=0\n" +
						"MTD3 dev=/dev/mtd3ro size=128974848 erasesize=131072 writesize=2048 oobsize=64 blocks=984 ecc_corrected=0 ecc_failed=0 badblocks=0 bbtblocks=0\n" +
						"MTD3_BADBLOCK_TOTAL=0\n" +
						"NAND_AUDIT_RO_OK\n",
				), nil, 0, nil
			default:
				return []byte("OK\n"), nil, 0, nil
			}
		},
		streamHook: func(remoteCmd, localPath string, onBytes func(int64)) (string, int64, error) {
			cmds = append(cmds, "STREAM:"+remoteCmd)
			if failStreamOnCmd != "" && strings.Contains(remoteCmd, failStreamOnCmd) {
				return "", 0, errors.New("simulated USB/SSH disconnect mid-backup")
			}
			payload := bytes.Repeat([]byte("CLOVA-BACKUP-DATA-"), 128) // 2304 bytes (> 1024B test floor)
			if err := os.WriteFile(localPath, payload, 0644); err != nil {
				return "", 0, err
			}
			sum := sha256.Sum256(payload)
			return hex.EncodeToString(sum[:]), int64(len(payload)), nil
		},
	}
	return c, &cmds
}

func TestFreshInstallBlockedWithoutVerifiedBackup(t *testing.T) {
	c, cmds := makeMockVerifiedClient(t, "")
	rootfs := filepath.Join(t.TempDir(), "fake-rootfs.tar.gz")
	_ = os.WriteFile(rootfs, []byte("fake"), 0644)

	// 1. nil receipt MUST be blocked at backend before touching NAND
	if err := c.FreshInstall(rootfs, nil, UserConfig{}, nil, nil); err == nil {
		t.Fatalf("expected FreshInstall(nil receipt) to be hard-blocked")
	}
	// 2. unverified receipt MUST be blocked
	if err := c.FreshInstall(rootfs, &BackupReceipt{Dir: t.TempDir(), Verified: false}, UserConfig{}, nil, nil); err == nil {
		t.Fatalf("expected FreshInstall(Verified=false) to be hard-blocked")
	}
	// 3. tampered backup (SHA256 mismatch) MUST be blocked
	hw, err := c.VerifyHardware(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.BackupOriginalFirmware(t.TempDir(), hw, true, false, nil, nil)
	if err != nil {
		t.Fatalf("expected mock backup to succeed: %v", err)
	}
	_ = os.WriteFile(filepath.Join(receipt.Dir, "mtd1-system-backup.tar.gz"), []byte("TAMPERED_DATA"), 0644)
	cmdsBefore := len(*cmds)
	if err := c.FreshInstall(rootfs, receipt, UserConfig{}, nil, nil); err == nil {
		t.Fatalf("expected FreshInstall with corrupted backup SHA256 to be hard-blocked")
	}
	if len(*cmds) != cmdsBefore {
		t.Fatalf("FreshInstall must NOT run any SSH commands when backup SHA256 fails (ran %d cmds)", len(*cmds)-cmdsBefore)
	}
}

func TestUpdateFirmwareRequiresFirmwareAndConfigCheckpoint(t *testing.T) {
	c, cmds := makeMockVerifiedClient(t, "")
	hw, err := c.VerifyHardware(nil)
	if err != nil {
		t.Fatal(err)
	}
	rootfs := filepath.Join(t.TempDir(), "fake-rootfs.tar.gz")
	_ = os.WriteFile(rootfs, []byte("fake"), 0644)

	// Backup WITHOUT user-config-checkpoint.tar.gz MUST be rejected by UpdateFirmware
	noCfgReceipt, err := c.BackupOriginalFirmware(t.TempDir(), hw, false, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmdsBefore := len(*cmds)
	if err := c.UpdateFirmware(rootfs, noCfgReceipt, false, nil, nil); err == nil {
		t.Fatalf("expected UpdateFirmware to block when user-config checkpoint is missing")
	}
	if len(*cmds) != cmdsBefore {
		t.Fatalf("UpdateFirmware must NOT touch NAND without config checkpoint")
	}

	// Backup WITH both mtd1 + user-config-checkpoint MUST pass VerifyBackupReceipt(..., true)
	fullCheckpoint, err := c.BackupOriginalFirmware(t.TempDir(), hw, false, true, nil, nil)
	if err != nil {
		t.Fatalf("checkpoint creation failed: %v", err)
	}
	if err := VerifyBackupReceipt(fullCheckpoint, true); err != nil {
		t.Fatalf("valid firmware+config checkpoint rejected: %v", err)
	}
}

func TestBackupFailureAndUSBDisconnectBlocksFlash(t *testing.T) {
	c, _ := makeMockVerifiedClient(t, "tar -czf")
	hw, err := c.VerifyHardware(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.BackupOriginalFirmware(t.TempDir(), hw, true, false, nil, nil)
	if err == nil || receipt != nil {
		t.Fatalf("expected backup failure on simulated USB/SSH disconnect, got receipt=%v err=%v", receipt, err)
	}
	// Subsequent FreshInstall MUST be blocked
	if err := c.FreshInstall("unused.tar.gz", receipt, UserConfig{}, nil, nil); err == nil {
		t.Fatalf("expected FreshInstall to be blocked after backup failure")
	}
}

func TestLowDiskSpaceBlocksBackupAndFlash(t *testing.T) {
	orig := CheckDiskSpaceFunc
	defer func() { CheckDiskSpaceFunc = orig }()
	CheckDiskSpaceFunc = func(dir string, req uint64) error {
		return fmt.Errorf("ruang penyimpanan tidak cukup di %s: tersedia 42.0 MiB, dibutuhkan minimal %.1f MiB", dir, float64(req)/1048576.0)
	}

	c, cmds := makeMockVerifiedClient(t, "")
	hw := &HardwareInfo{Compatible: "amlogic,axg"}
	receipt, err := c.BackupOriginalFirmware(t.TempDir(), hw, true, false, nil, nil)
	if err == nil || receipt != nil {
		t.Fatalf("expected low disk space to abort backup immediately")
	}
	if !strings.Contains(err.Error(), "ruang penyimpanan tidak cukup") {
		t.Fatalf("unexpected error message: %v", err)
	}
	if len(*cmds) != 0 {
		t.Fatalf("expected ZERO SSH commands executed when disk space is insufficient, got %d", len(*cmds))
	}
}

func TestRAMBootReadOnlyNoNANDWrite(t *testing.T) {
	c, cmds := makeMockVerifiedClient(t, "")
	hw, err := c.TestRAMBootReadOnly(nil)
	if err != nil {
		t.Fatalf("TestRAMBootReadOnly failed: %v", err)
	}
	if hw.Partitions["mtd1"].Name != "system" {
		t.Fatalf("unexpected hardware info: %+v", hw)
	}
	if hw.Compatible != "amlogic,s400,amlogic,a113d,amlogic,meson-axg" {
		t.Fatalf("unexpected parsed compatible: %q", hw.Compatible)
	}
	for _, cmd := range *cmds {
		for _, forbidden := range []string{"ubiattach", "mount ", "rm -rf", "tar -xf", "ubiformat", "flash_erase", "dd of="} {
			if strings.Contains(cmd, forbidden) {
				t.Fatalf("TestRAMBootReadOnly MUST NOT execute %q (zero NAND write guarantee, cmd=%s)", forbidden, cmd)
			}
		}
	}
}

func TestParseDTStringListAndStrictValidation(t *testing.T) {
	raw := []byte("amlogic,s400\x00amlogic,a113d\x00amlogic,meson-axg\x00")
	got := ParseDTStringList(raw)
	if strings.Join(got, ",") != "amlogic,s400,amlogic,a113d,amlogic,meson-axg" {
		t.Fatalf("ParseDTStringList failed: %v", got)
	}
	if err := ValidateAmlogicAXGCompatible(got); err != nil {
		t.Fatalf("expected valid Clova AXG compatible to pass: %v", err)
	}
	// Empty / non-AXG boards MUST still be strictly rejected!
	if err := ValidateAmlogicAXGCompatible(ParseDTStringList(nil)); err == nil {
		t.Fatalf("expected empty compatible to be strictly rejected")
	}
	if err := ValidateAmlogicAXGCompatible([]string{"raspberrypi,4-model-b", "brcm,bcm2711"}); err == nil {
		t.Fatalf("expected non-AXG hardware to be strictly rejected")
	}
}

// A NAND ECC finding is a property of the flash content, not of the RAM boot.
// Reaching RAM Linux must be reported as success even when the audit has a
// finding, and the finding must still block NAND writes.
func TestRAMBootReadOnlySeparatesRAMSessionFromNANDFinding(t *testing.T) {
	c, _ := makeMockVerifiedClient(t, "")
	origHook := c.runDetailedHook
	c.runDetailedHook = func(cmd string) ([]byte, []byte, int, error) {
		if cmd == "/tmp/clova-nand-tool audit" {
			return []byte("MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n" +
				"MTD1_UBI_SCAN good_ec=888 good_vid=650 empty_ec=6 ec_ecc_err=2 ecc_failed_before=0 ecc_failed_after=2 ecc_corrected_delta=0\n" +
				"NAND_AUDIT_RO_OK\n"), nil, 0, nil
		}
		return origHook(cmd)
	}

	hw, err := c.TestRAMBootReadOnly(nil)
	// The RAM session is healthy: hardware was read, so the caller gets it back.
	if hw == nil {
		t.Fatalf("a NAND finding must not discard the verified hardware info")
	}
	var nandErr *NANDAuditError
	if !errors.As(err, &nandErr) {
		t.Fatalf("expected a NANDAuditError (NAND finding), got %v", err)
	}
	if nandErr.Error() == "" {
		t.Fatalf("NANDAuditError must describe the finding")
	}
	// The same finding must still block writes.
	if werr := c.CheckNANDWriteHealth(nil); !errors.As(werr, &nandErr) {
		t.Fatalf("expected the ECC finding to block NAND writes, got %v", werr)
	}
}

// A clean scan must pass and leave writes unblocked.
func TestRAMBootReadOnlyCleanScanClearsWrites(t *testing.T) {
	c, _ := makeMockVerifiedClient(t, "")
	if _, err := c.TestRAMBootReadOnly(nil); err != nil {
		t.Fatalf("clean scan must pass: %v", err)
	}
	if err := c.CheckNANDWriteHealth(nil); err != nil {
		t.Fatalf("clean scan must not block writes: %v", err)
	}
}

func TestBackupFullNANDCompleteCreatesAll10VerifiedFiles(t *testing.T) {
	c, cmds := makeMockVerifiedClient(t, "")
	hw, err := c.VerifyHardware(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.BackupFullNANDComplete(t.TempDir(), hw, nil, nil)
	if err != nil {
		t.Fatalf("BackupFullNANDComplete failed: %v", err)
	}
	if len(receipt.FilesSHA256) != 10 {
		t.Fatalf("expected 10 verified backup files (8 ECC+RAW+OOB + 2 tar.gz), got %d", len(receipt.FilesSHA256))
	}
	if _, err := os.Stat(filepath.Join(receipt.Dir, "nand-audit.txt")); err != nil {
		t.Fatalf("nand-audit.txt missing: %v", err)
	}
	// Verify all 8 O_RDONLY dumps completed BEFORE ubiattach was ever called!
	ubiIdx := -1
	lastDumpIdx := -1
	for i, cmd := range *cmds {
		if strings.Contains(cmd, "ubiattach") && ubiIdx < 0 {
			ubiIdx = i
		}
		if strings.Contains(cmd, "dump-ecc") || strings.Contains(cmd, "dump-raw-oob") {
			lastDumpIdx = i
		}
	}
	if ubiIdx >= 0 && lastDumpIdx > ubiIdx {
		t.Fatalf("all O_RDONLY mtd0..3 dumps must finish BEFORE ubiattach (lastDump=%d, ubiattach=%d)", lastDumpIdx, ubiIdx)
	}
}

func TestFindExistingVerifiedOriginalBackupAndUniqueDir(t *testing.T) {
	c, _ := makeMockVerifiedClient(t, "")
	hw, err := c.VerifyHardware(nil)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	// 1. Create a verified 10-file original backup
	rec1, err := c.BackupFullNANDComplete(root, hw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 2. FindExistingVerifiedOriginalBackup MUST locate and verify it without overwriting
	found, err := FindExistingVerifiedOriginalBackup(root, 1024)
	if err != nil || found == nil || found.Dir != rec1.Dir {
		t.Fatalf("expected to reuse verified original backup %q, got found=%v err=%v", rec1.Dir, found, err)
	}
	// 3. Running another backup in the same second MUST create a distinct directory (never overwrite!)
	rec2, err := c.BackupFullNANDComplete(root, hw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec2.Dir == rec1.Dir {
		t.Fatalf("backup overwrote existing directory %q!", rec1.Dir)
	}
}

func TestWakeWordOnlyAcceptsShippedModels(t *testing.T) {
	// The firmware ships alexa and jarvis. Anything else must be refused rather
	// than silently written, so the device never loses its wake word.
	for _, ok := range []string{"jarvis", "Jarvis", "  JARVIS  "} {
		got, err := NormalizeWakeWord(ok)
		if err != nil {
			t.Fatalf("NormalizeWakeWord(%q) rejected a shipped model: %v", ok, err)
		}
		if got != "jarvis" {
			t.Fatalf("NormalizeWakeWord(%q)=%q want jarvis", ok, got)
		}
	}
	// Empty and the default both mean "leave the firmware default alone".
	for _, empty := range []string{"", "   ", "alexa", "ALEXA"} {
		got, err := NormalizeWakeWord(empty)
		if err != nil {
			t.Fatalf("NormalizeWakeWord(%q) error: %v", empty, err)
		}
		if got != "" {
			t.Fatalf("NormalizeWakeWord(%q)=%q want empty (default)", empty, got)
		}
	}
	// A model that is not shipped must never reach the device.
	for _, bad := range []string{"jason", "clova", "nara", "alexa;jarvis", "jarvis.tflite"} {
		if _, err := NormalizeWakeWord(bad); err == nil {
			t.Fatalf("NormalizeWakeWord(%q) accepted an unavailable model", bad)
		}
	}
}

func TestBuildWakeWordJSON(t *testing.T) {
	// The default is represented by the absence of the file.
	for _, def := range []string{"", "alexa"} {
		payload, err := BuildWakeWordJSON(def)
		if err != nil {
			t.Fatalf("BuildWakeWordJSON(%q) error: %v", def, err)
		}
		if payload != nil {
			t.Fatalf("BuildWakeWordJSON(%q) should not produce a file, got %s", def, payload)
		}
	}
	payload, err := BuildWakeWordJSON("jarvis")
	if err != nil {
		t.Fatalf("BuildWakeWordJSON error: %v", err)
	}
	var parsed struct {
		WakeWord string `json:"wake_word"`
	}
	if err := json.Unmarshal(payload, &parsed); err != nil {
		t.Fatalf("wake word file is not valid json: %v", err)
	}
	if parsed.WakeWord != "jarvis" {
		t.Fatalf("wake_word=%q want jarvis", parsed.WakeWord)
	}
	if _, err := BuildWakeWordJSON("jason"); err == nil {
		t.Fatal("an unavailable model produced a wake word file")
	}
}

func TestConfigJSONIsUnaffectedByWakeWord(t *testing.T) {
	// config.json carries Genius MCP and the Device Plane, so the wake word must
	// never appear in it: it lives in its own file.
	for _, wake := range []string{"", "alexa", "jarvis"} {
		b, err := BuildConfigJSON(UserConfig{WakeWord: wake})
		if err != nil {
			t.Fatalf("BuildConfigJSON error: %v", err)
		}
		if bytes.Contains(bytes.ToLower(b), []byte("wake")) {
			t.Fatalf("wake word leaked into config.json for %q: %s", wake, b)
		}
	}
}
