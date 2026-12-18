package sshflash

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoricalECCOnlyClassifiesReadOnlyResult(t *testing.T) {
	const oldReport = "MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n" +
		"MTD1_UBI_SCAN good_ec=895 good_vid=406 empty_ec=0 ec_ecc_err=1 ecc_failed_before=96 ecc_failed_after=100 ecc_corrected_delta=0\nNAND_AUDIT_RO_OK\n"
	const current = "MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n" +
		"MTD1_UBI_SCAN good_ec=895 good_vid=686 empty_ec=0 ec_ecc_err=1 ecc_failed_before=4 ecc_failed_after=8 ecc_corrected_delta=0\nNAND_AUDIT_RO_OK\n"

	folder := t.TempDir()
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("identity fixture")))
	for name, value := range map[string]string{
		"nand-audit.txt": oldReport,
		"mtd2-ecc.bin":   "identity fixture",
		"mtd0-ecc.bin":   "identity fixture",
		"SHA256SUMS.txt": digest + "  mtd2-ecc.bin\n" + digest + "  mtd0-ecc.bin\n",
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name, report, liveDump string
		historical             bool
	}{
		{"same block with session counters reset", current, "identity fixture", true},
		{"different device", current, strings.Repeat("0", 64), false},
		{"different block", strings.ReplaceAll(current, "block=414", "block=415"), "identity fixture", false},
		{"additional failures", strings.ReplaceAll(current, "ecc_failed_after=8", "ecc_failed_after=9"), "identity fixture", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := makeMockVerifiedClient(t, "")
			original := c.runDetailedHook
			c.runDetailedHook = func(cmd string) ([]byte, []byte, int, error) {
				if cmd == "/tmp/clova-nand-tool audit" {
					return []byte(tc.report), nil, 0, nil
				}
				if strings.Contains(cmd, "dump-ecc /dev/mtd2ro") || strings.Contains(cmd, "dump-ecc /dev/mtd0ro") {
					return []byte(tc.liveDump), nil, 0, nil
				}
				return original(cmd)
			}
			hw, err := c.TestRAMBootReadOnly(nil, folder)
			var auditErr *NANDAuditError
			if hw == nil || !errors.As(err, &auditErr) {
				t.Fatalf("expected RAM available with NAND warning, got %v", err)
			}
			if strings.Contains(auditErr.Error(), "backup historis terverifikasi") != tc.historical {
				t.Fatalf("historical classification: %v", auditErr)
			}
			// With no baseline at all, a finding must always block writes.
			if err := c.CheckNANDWriteHealth(nil); !errors.As(err, &auditErr) {
				t.Fatalf("an unproven ECC finding must block writes: %v", err)
			}
			// With a baseline, only a finding that matches it is cleared.
			gated := c.CheckNANDWriteHealth(nil, folder)
			if tc.historical {
				if gated != nil {
					t.Fatalf("a proven-historical finding must not block writes: %v", gated)
				}
			} else if !errors.As(gated, &auditErr) {
				t.Fatalf("a finding that differs from the baseline must block writes: %v", gated)
			}
		})
	}
}

// The device under test: one damaged EC header, the same one on every boot.
//
// These numbers are the ones the installer recorded on Clova #2 in the backup
// `clova-full-backup-20261212-155231` (nand-audit.txt, CreatedUTC
// 2026-12-12T08:52:31Z), so the fixtures below match the real device rather
// than an invented shape.
const liveECCReport = "MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n" +
	"MTD1_UBI_SCAN good_ec=895 good_vid=697 empty_ec=0 ec_ecc_err=1 ecc_failed_before=8 ecc_failed_after=12 ecc_corrected_delta=0\nNAND_AUDIT_RO_OK\n"

// The same device after Configure Only saved Wi-Fi/Xiaozhi/SSH settings into
// /mnt/sys. Writing to UBIFS on mtd1 erases and rewrites erase blocks, so the
// allocation counters move — good_ec down, empty_ec up, good_vid rearranged —
// while the physically damaged block 414 is untouched and still fails exactly
// as before. Total blocks stay 896: 894 UBI + 1 erased + 1 damaged.
const afterConfigureOnlyReport = "MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n" +
	"MTD1_UBI_SCAN good_ec=894 good_vid=701 empty_ec=1 ec_ecc_err=1 ecc_failed_before=8 ecc_failed_after=12 ecc_corrected_delta=0\nNAND_AUDIT_RO_OK\n"

// mockNANDAuditAndBootloader makes the client report the given mtd1 scan and
// answer the live identity-partition reads used to tie a backup to this device.
//
// Both the identity partition (mtd2/nv_ro) and the legacy bootloader pin
// (mtd0/bootloader_boot_ro) are answered, so a test can choose which one a
// fixture pins without having to know which is consulted first. liveDump is the
// raw partition content the device returns, exactly as `dump-ecc` emits it.
func mockNANDAuditAndBootloader(c *Client, report, liveDump string) {
	original := c.runDetailedHook
	c.runDetailedHook = func(cmd string) ([]byte, []byte, int, error) {
		switch {
		case cmd == "/tmp/clova-nand-tool audit":
			return []byte(report), nil, 0, nil
		case strings.Contains(cmd, "dump-ecc /dev/mtd2ro"), strings.Contains(cmd, "dump-ecc /dev/mtd0ro"):
			return []byte(liveDump), nil, 0, nil
		}
		return original(cmd)
	}
}

// writeFullBackupFixture lays out the folder a full backup produces, as far as
// the ECC comparison is concerned: the audit report, the identity dumps the
// manifest pins, and the manifest itself.
//
// The identity partition (mtd2/nv_ro) and the legacy bootloader pin (mtd0) both
// carry the same content, which is what a full backup of one device looks like
// when neither partition is marginal. It returns the content, which is what a
// live read of that partition returns.
func writeFullBackupFixture(t *testing.T, dir, report, content string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	var sums strings.Builder
	for name, value := range map[string]string{
		"nand-audit.txt": report,
		"mtd2-ecc.bin":   content,
		"mtd0-ecc.bin":   content,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if name != "nand-audit.txt" {
			sums.WriteString(digest + "  " + name + "\n")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.txt"), []byte(sums.String()), 0600); err != nil {
		t.Fatal(err)
	}
	return content
}

// writeIdentityBackupFixture writes a backup whose identity dump is pinned to
// identity and whose legacy bootloader dump is pinned to bootloader. That is the
// shape of a real backup of a device whose bootloader partition reads
// marginally: the identity partition is stable, the bootloader digest is not.
func writeIdentityBackupFixture(t *testing.T, dir, report, identity, bootloader string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	identityDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(identity)))
	bootloaderDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(bootloader)))
	var sums strings.Builder
	for name, value := range map[string]string{
		"nand-audit.txt": report,
		"mtd2-ecc.bin":   identity,
		"mtd0-ecc.bin":   bootloader,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		switch name {
		case "mtd2-ecc.bin":
			sums.WriteString(identityDigest + "  " + name + "\n")
		case "mtd0-ecc.bin":
			sums.WriteString(bootloaderDigest + "  " + name + "\n")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.txt"), []byte(sums.String()), 0600); err != nil {
		t.Fatal(err)
	}
	return identityDigest
}

// mockLiveIdentityReads answers the identity-partition read with a scripted
// sequence of raw dumps, one per attempt, so a marginal read can be reproduced.
func mockLiveIdentityReads(c *Client, report string, dumps []string) {
	original := c.runDetailedHook
	attempt := 0
	c.runDetailedHook = func(cmd string) ([]byte, []byte, int, error) {
		switch {
		case cmd == "/tmp/clova-nand-tool audit":
			return []byte(report), nil, 0, nil
		case strings.Contains(cmd, "dump-ecc /dev/mtd2ro"), strings.Contains(cmd, "dump-ecc /dev/mtd0ro"):
			dump := dumps[len(dumps)-1]
			if attempt < len(dumps) {
				dump = dumps[attempt]
			}
			attempt++
			return []byte(dump), nil, 0, nil
		}
		return original(cmd)
	}
}

// The operator picks the backup ROOT in the GUI, and every backup the installer
// writes lands in a dated subfolder of it. Reading the audit report from the root
// alone is why a verified full backup never cleared the ECC gate on a real
// device: the gate blocked every write even though the proof was right there.
func TestECCBaselineIsFoundInsideTheBackupRoot(t *testing.T) {
	root := t.TempDir()
	digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-101010"), liveECCReport, "bootloader fixture")

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, digest)

	if err := c.CheckNANDWriteHealth(nil, root); err != nil {
		t.Fatalf("a verified full backup inside the backup root must clear the gate: %v", err)
	}
}

// Pointing straight at the backup folder must keep working.
func TestECCBaselineIsFoundWhenTheBackupFolderItselfIsSelected(t *testing.T) {
	folder := t.TempDir()
	digest := writeFullBackupFixture(t, folder, liveECCReport, "bootloader fixture")

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, digest)

	if err := c.CheckNANDWriteHealth(nil, folder); err != nil {
		t.Fatalf("selecting the backup folder itself must clear the gate: %v", err)
	}
}

// A backup that records a different fault proves nothing about this one.
func TestECCGateIgnoresABackupThatRecordsADifferentFault(t *testing.T) {
	root := t.TempDir()
	other := strings.ReplaceAll(liveECCReport, "block=414", "block=415")
	digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-101010"), other, "bootloader fixture")

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, digest)

	var auditErr *NANDAuditError
	err := c.CheckNANDWriteHealth(nil, root)
	if !errors.As(err, &auditErr) {
		t.Fatalf("a backup recording a different fault must not clear the gate: %v", err)
	}
}

// A backup belonging to another device proves nothing either: the manifest pins
// the bootloader of this device, and that anchor must be checked.
func TestECCGateIgnoresABackupFromAnotherDevice(t *testing.T) {
	root := t.TempDir()
	writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-101010"), liveECCReport, "bootloader fixture")

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, strings.Repeat("a", 64))

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("a backup whose bootloader digest differs must not clear the gate: %v", err)
	}
}

// A corrupt backup must block, and the operator must be told which folder was
// searched and why it did not help — otherwise the block is unexplainable.
func TestECCGateExplainsWhichFolderWasSearched(t *testing.T) {
	root := t.TempDir()
	writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-101010"), liveECCReport, "bootloader fixture")
	// Damage the manifest so the backup can no longer be verified.
	if err := os.WriteFile(filepath.Join(root, "clova-full-backup-20261212-101010", "SHA256SUMS.txt"),
		[]byte(strings.Repeat("0", 64)+"  mtd0-ecc.bin\n"), 0600); err != nil {
		t.Fatal(err)
	}

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, strings.Repeat("a", 64))

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("an unverifiable backup must not clear the gate: %v", err)
	}
	if auditErr.SearchedFolder != root {
		t.Fatalf("the operator must be told which folder was searched, got %q", auditErr.SearchedFolder)
	}
	if auditErr.ProofReason == "" {
		t.Fatalf("the operator must be told why the comparison did not clear the finding")
	}
}

// An empty folder is the common case on a first run: the block must say so and
// name the folder, so the GUI can point the operator at the right place.
func TestECCGateOnAnEmptyFolderNamesTheFolderAndSaysWhatIsMissing(t *testing.T) {
	root := t.TempDir()
	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, strings.Repeat("a", 64))

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("an unproven finding must block: %v", err)
	}
	if auditErr.SearchedFolder != root || !strings.Contains(auditErr.ProofReason, "nand-audit.txt") {
		t.Fatalf("expected the folder and the missing report to be named, got %q / %q",
			auditErr.SearchedFolder, auditErr.ProofReason)
	}
}

// A blocked write must never be a dead end: the operator is told which folder
// was searched and both ways to supply a verified baseline.
func TestBlockedWriteTellsTheOperatorWhichFolderToSelect(t *testing.T) {
	root := t.TempDir()
	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, strings.Repeat("a", 64))

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("an unproven finding must block: %v", err)
	}
	guidance := auditErr.Guidance()
	for _, want := range []string{root, "Folder Backup / Restore", auditReportName, backupManifestName, "Backup Only"} {
		if !strings.Contains(guidance, want) {
			t.Fatalf("guidance must mention %q, got:\n%s", want, guidance)
		}
	}
}

// The loop that was broken on the device: the installer writes the audit report
// into a dated subfolder of the backup root, so the gate must be able to consume
// a backup the installer itself produced. Otherwise the escape hatch the operator
// is told to use does not actually work.
func TestABackupTheInstallerProducedClearsTheECCGate(t *testing.T) {
	c, _ := makeMockVerifiedClient(t, "")
	original := c.runDetailedHook
	c.runDetailedHook = func(cmd string) ([]byte, []byte, int, error) {
		if cmd == "/tmp/clova-nand-tool audit" {
			return []byte(liveECCReport), nil, 0, nil
		}
		return original(cmd)
	}

	root := t.TempDir()
	hw, err := c.VerifyHardware(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.BackupFullNANDComplete(root, hw, nil, nil)
	if err != nil {
		t.Fatalf("full backup must succeed: %v", err)
	}
	if filepath.Dir(receipt.Dir) != root {
		t.Fatalf("expected the backup in a subfolder of %s, got %s", root, receipt.Dir)
	}

	// The live bootloader still reads back the dump that backup pinned.
	payload := bytes.Repeat([]byte("CLOVA-BACKUP-DATA-"), 128)
	mockNANDAuditAndBootloader(c, liveECCReport, string(payload))

	if err := c.CheckNANDWriteHealth(nil, root); err != nil {
		t.Fatalf("a backup produced by the installer must clear the gate: %v", err)
	}
}

// Configure Only does not create a backup, so an operator can reach the gate with
// the field still empty. The block must still say why, and still tell them which
// field to fill in.
func TestECCGateWithNoFolderSelectedStillTellsTheOperatorWhatToDo(t *testing.T) {
	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, strings.Repeat("a", 64))

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, ""); !errors.As(err, &auditErr) {
		t.Fatalf("an unproven finding must block even with no folder selected: %v", err)
	}
	if !strings.Contains(auditErr.ProofReason, "kosong") {
		t.Fatalf("expected the empty field to be named as the reason, got %q", auditErr.ProofReason)
	}
	if !strings.Contains(auditErr.Guidance(), "Folder Backup / Restore") {
		t.Fatalf("guidance must name the field to fill in, got:\n%s", auditErr.Guidance())
	}
}

// Guard the fixture pair itself: if someone "fixes" a failing test by making the
// two reports identical, the regression test stops testing anything. The pair
// must differ in the volatile allocation counters and agree on the damage.
func TestConfigurationWriteFixtureDiffersOnlyInAllocationCounters(t *testing.T) {
	before, err := readNANDAudit(liveECCReport)
	if err != nil {
		t.Fatal(err)
	}
	after, err := readNANDAudit(afterConfigureOnlyReport)
	if err != nil {
		t.Fatal(err)
	}
	if before.goodHeaders == after.goodHeaders && before.emptyHeaders == after.emptyHeaders {
		t.Fatalf("the fixture pair must differ in the UBIFS allocation counters, "+
			"otherwise it does not reproduce the Clova #2 sequence: good_ec=%d/%d empty_ec=%d/%d",
			before.goodHeaders, after.goodHeaders, before.emptyHeaders, after.emptyHeaders)
	}
	if difference := damageDifference(before, after); difference != "" {
		t.Fatalf("the fixture pair must record the same damage, got: %s", difference)
	}
}

// A baseline that records the same damage must clear the gate no matter where the
// file system happens to have moved its blocks to.
func TestECCBaselineSurvivesAnyAllocationShift(t *testing.T) {
	for _, shift := range []string{
		"good_ec=893 good_vid=697 empty_ec=2",
		"good_ec=894 good_vid=701 empty_ec=1",
		"good_ec=800 good_vid=640 empty_ec=95",
		"good_ec=895 good_vid=690 empty_ec=0",
	} {
		report := strings.Replace(afterConfigureOnlyReport,
			"good_ec=894 good_vid=701 empty_ec=1", shift, 1)
		root := t.TempDir()
		digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
			liveECCReport, "bootloader fixture")

		c, _ := makeMockVerifiedClient(t, "")
		mockNANDAuditAndBootloader(c, report, digest)

		if err := c.CheckNANDWriteHealth(nil, root); err != nil {
			t.Fatalf("allocation shift %q must not block a recorded fault: %v", shift, err)
		}
	}
}

// The exact sequence that failed on Clova #2: a full backup records the damaged
// block, Configure Only saves settings into /mnt/sys, the device reboots, and the
// next write is refused because "the ECC pattern differs". It did not differ —
// only the file system had moved. A baseline must survive that.
func TestECCBaselineSurvivesAConfigurationWrite(t *testing.T) {
	root := t.TempDir()
	digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
		liveECCReport, "bootloader fixture")

	c, _ := makeMockVerifiedClient(t, "")
	// The device now reports the post-Configure Only scan.
	mockNANDAuditAndBootloader(c, afterConfigureOnlyReport, digest)

	if err := c.CheckNANDWriteHealth(nil, root); err != nil {
		t.Fatalf("a verified baseline must still match after normal UBIFS churn: %v", err)
	}
}

// The same must hold for the RAM boot diagnostic, which shares the comparison.
func TestRAMBootDiagnosticAlsoAcceptsABaselineAfterAConfigurationWrite(t *testing.T) {
	root := t.TempDir()
	digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
		liveECCReport, "bootloader fixture")

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, afterConfigureOnlyReport, digest)

	hw, err := c.TestRAMBootReadOnly(nil, root)
	if hw == nil {
		t.Fatalf("a healthy RAM session must still be reported")
	}
	var auditErr *NANDAuditError
	if !errors.As(err, &auditErr) {
		t.Fatalf("the ECC finding must still be surfaced separately: %v", err)
	}
	if auditErr.ProofReason != "" {
		t.Fatalf("the fault is the recorded one and must not be called unproven: %s", auditErr.ProofReason)
	}
	if !strings.Contains(auditErr.Detail, "cocok dengan backup historis") {
		t.Fatalf("the diagnostic must say the fault matches the verified backup, got: %s", auditErr.Detail)
	}
}

// A genuinely new bad block is not churn: it must block, and the reason must name
// the block so the operator can tell new damage from old.
func TestECCGateBlocksANewlyDamagedBlock(t *testing.T) {
	root := t.TempDir()
	digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
		liveECCReport, "bootloader fixture")

	// A second block now fails its EC header read as well.
	newFault := strings.Replace(afterConfigureOnlyReport,
		"MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n",
		"MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n"+
			"MTD1_EC_ECC_ERR block=612 offset=0x04c80000 r=2048 errno=0 failed_delta=4\n", 1)
	newFault = strings.Replace(newFault, "ec_ecc_err=1", "ec_ecc_err=2", 1)
	newFault = strings.Replace(newFault, "good_ec=894", "good_ec=893", 1)

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, newFault, digest)

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("a newly damaged block must block the write: %v", err)
	}
	if !strings.Contains(auditErr.ProofReason, "block=612") {
		t.Fatalf("the reason must name the new block, got: %s", auditErr.ProofReason)
	}
}

// The same block failing harder is also not churn: the recorded failure count is
// part of the evidence, so a block that starts producing more ECC failures blocks.
func TestECCGateBlocksWhenARecordedBlockDegrades(t *testing.T) {
	root := t.TempDir()
	digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
		liveECCReport, "bootloader fixture")

	worse := strings.Replace(afterConfigureOnlyReport,
		"block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4",
		"block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=12", 1)
	worse = strings.Replace(worse, "ecc_failed_after=12", "ecc_failed_after=20", 1)

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, worse, digest)

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("a recorded block that now fails harder must block the write: %v", err)
	}
	if !strings.Contains(auditErr.ProofReason, "penghitung kegagalan ECC berubah dari 4 menjadi 12") {
		t.Fatalf("the reason must report the failure-count change, got: %s", auditErr.ProofReason)
	}
}

// The finding itself must carry the evidence, so the GUI log answers "which
// blocks?" without anyone having to reproduce the scan.
func TestNANDFindingNamesTheDamagedBlocks(t *testing.T) {
	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, strings.Repeat("a", 64))

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil); !errors.As(err, &auditErr) {
		t.Fatalf("an unproven finding must block: %v", err)
	}
	if !strings.Contains(auditErr.Detail, "block=414 offset=0x033c0000") {
		t.Fatalf("the finding must name the damaged block, got: %s", auditErr.Detail)
	}
}

// The RAM boot diagnostic and the write gate must classify a finding identically,
// in every operation mode: they run the same comparison. Whatever the gate
// accepts, the diagnostic must call historical, and whatever the gate refuses,
// the diagnostic must call unproven.
func TestRAMDiagnosticAndWriteGateAgreeOnEveryFixture(t *testing.T) {
	extraBlock := strings.Replace(afterConfigureOnlyReport,
		"MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n",
		"MTD1_EC_ECC_ERR block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4\n"+
			"MTD1_EC_ECC_ERR block=612 offset=0x04c80000 r=2048 errno=0 failed_delta=4\n", 1)
	extraBlock = strings.Replace(extraBlock, "ec_ecc_err=1", "ec_ecc_err=2", 1)
	extraBlock = strings.Replace(extraBlock, "good_ec=894", "good_ec=893", 1)

	harder := strings.Replace(afterConfigureOnlyReport,
		"block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=4",
		"block=414 offset=0x033c0000 r=2048 errno=0 failed_delta=12", 1)
	harder = strings.Replace(harder, "ecc_failed_after=12", "ecc_failed_after=20", 1)

	cases := []struct {
		name       string
		report     string
		historical bool
	}{
		{"recorded damage, allocation counters unmoved", liveECCReport, true},
		{"recorded damage after a configuration write", afterConfigureOnlyReport, true},
		{"an additional damaged block", extraBlock, false},
		{"a recorded block failing harder", harder, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
				liveECCReport, "bootloader fixture")

			gateClient, _ := makeMockVerifiedClient(t, "")
			mockNANDAuditAndBootloader(gateClient, tc.report, digest)
			gateBlocked := gateClient.CheckNANDWriteHealth(nil, root) != nil

			ramClient, _ := makeMockVerifiedClient(t, "")
			mockNANDAuditAndBootloader(ramClient, tc.report, digest)
			hw, ramErr := ramClient.TestRAMBootReadOnly(nil, root)
			var ramAudit *NANDAuditError
			if hw == nil || !errors.As(ramErr, &ramAudit) {
				t.Fatalf("the diagnostic must report the RAM session and the finding separately")
			}
			ramCalledUnproven := ramAudit.ProofReason != ""

			if gateBlocked == tc.historical {
				t.Fatalf("gate blocked=%v, want blocked=%v", gateBlocked, !tc.historical)
			}
			if ramCalledUnproven == tc.historical {
				t.Fatalf("diagnostic called it unproven=%v, want unproven=%v (reason: %s)",
					ramCalledUnproven, !tc.historical, ramAudit.ProofReason)
			}
		})
	}
}

// --- The device tie -----------------------------------------------------------
//
// A backup only proves something about the unit it came from, so the manifest
// pins a partition and the live device must still read back identically. Which
// partition that is matters: the bootloader dump is not reproducible, the
// identity partition is.

// The round-5 failure on real hardware. Two full backups of ONE device pin the
// same identity partition (mtd2/nv_ro, byte-identical across both: 5e6f7a8b…)
// but different bootloader dumps, because mtd0 carries the U-Boot environment
// area and those pages read marginally — one backup recorded the environment
// (`Board_id=3`, ecc_failed=0), the next read the same never-written pages back
// as all-0xFF (ecc_failed=64). Both backups record identical damage, so both must
// clear the gate. Pinning mtd0 is what made the second look like a foreign backup.
func TestECCGateAcceptsTwoBackupsOfOneDeviceWhoseBootloaderDumpsDiffer(t *testing.T) {
	root := t.TempDir()
	const identity = "nv_ro fixture: dev_serial_num=20000002"
	writeIdentityBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
		liveECCReport, identity, "bootloader environment read clean (ecc_failed=0)")
	writeIdentityBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-162605"),
		liveECCReport, identity, "bootloader environment read as 0xFF (ecc_failed=64)")

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, identity)

	if err := c.CheckNANDWriteHealth(nil, root); err != nil {
		t.Fatalf("both backups of this one device must clear the gate: %v", err)
	}
}

// The tie must still separate devices: a backup of another unit records the same
// damage but a different identity partition, so it proves nothing about this one.
func TestECCGateRefusesABackupFromAnotherDeviceByItsIdentityPartition(t *testing.T) {
	root := t.TempDir()
	writeIdentityBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-101010"),
		liveECCReport, "nv_ro fixture: dev_serial_num=10000001", "bootloader fixture")

	const liveIdentity = "nv_ro fixture: dev_serial_num=20000002"
	observed := fmt.Sprintf("%x", sha256.Sum256([]byte(liveIdentity)))
	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, liveIdentity)

	var auditErr *NANDAuditError
	err := c.CheckNANDWriteHealth(nil, root)
	if !errors.As(err, &auditErr) {
		t.Fatalf("a backup of another unit must not clear the gate: %v", err)
	}
	if !strings.Contains(auditErr.ProofReason, "perangkat lain") {
		t.Fatalf("the refusal must say the backup is another device's, got: %s", auditErr.ProofReason)
	}
	if !strings.Contains(auditErr.ProofReason, "mtd2-ecc.bin") {
		t.Fatalf("the refusal must name the partition that did not match, got: %s", auditErr.ProofReason)
	}
	if !strings.Contains(auditErr.ProofReason, observed[:16]) {
		t.Fatalf("the refusal must quote the digest it actually read, got: %s", auditErr.ProofReason)
	}
}

// A backup that pins only the legacy bootloader dump — one written before the
// identity pin existed — must keep working through the fallback.
func TestECCBaselineStillWorksForABackupThatOnlyPinsTheBootloader(t *testing.T) {
	folder := t.TempDir()
	const bootloader = "bootloader fixture"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(bootloader)))
	for name, value := range map[string]string{
		"nand-audit.txt": liveECCReport,
		"mtd0-ecc.bin":   bootloader,
		"SHA256SUMS.txt": digest + "  mtd0-ecc.bin\n",
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, bootloader)

	if err := c.CheckNANDWriteHealth(nil, folder); err != nil {
		t.Fatalf("a legacy backup pinned to the bootloader must still clear the gate: %v", err)
	}
}

// A marginal identity read must not be mistaken for a different device: the
// partition is read more than once and a match on any attempt is a match.
func TestECCGateRetriesAMarginalIdentityRead(t *testing.T) {
	root := t.TempDir()
	const identity = "nv_ro fixture: dev_serial_num=20000002"
	digest := writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
		liveECCReport, identity)

	c, _ := makeMockVerifiedClient(t, "")
	mockLiveIdentityReads(c, liveECCReport, []string{
		"marginal read: one page came back uncorrectable",
		digest,
	})

	if err := c.CheckNANDWriteHealth(nil, root); err != nil {
		t.Fatalf("a marginal identity read must be retried, not called another device: %v", err)
	}
}

// The retries are bounded: a device that never matches is read exactly
// deviceIdentityReadAttempts times and then refused.
func TestECCGateRetriesTheIdentityReadAFixedNumberOfTimes(t *testing.T) {
	root := t.TempDir()
	writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261212-155231"),
		liveECCReport, "identity fixture")

	c, _ := makeMockVerifiedClient(t, "")
	original := c.runDetailedHook
	reads := 0
	c.runDetailedHook = func(cmd string) ([]byte, []byte, int, error) {
		switch {
		case cmd == "/tmp/clova-nand-tool audit":
			return []byte(liveECCReport), nil, 0, nil
		case strings.Contains(cmd, "dump-ecc /dev/mtd2ro"):
			reads++
			return []byte(strings.Repeat("a", 64)), nil, 0, nil
		}
		return original(cmd)
	}

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("a device that never matches must block: %v", err)
	}
	if reads != deviceIdentityReadAttempts {
		t.Fatalf("expected %d identity reads before declaring another device, got %d",
			deviceIdentityReadAttempts, reads)
	}
}

// A backup with no identity dump at all cannot be tied to this device, so it must
// block rather than be trusted on its damage pattern alone.
func TestECCGateBlocksABackupWithNoDeviceIdentityDump(t *testing.T) {
	folder := t.TempDir()
	const tarContent = "system tar fixture"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(tarContent)))
	for name, value := range map[string]string{
		"nand-audit.txt":            liveECCReport,
		"mtd1-system-backup.tar.gz": tarContent,
		"SHA256SUMS.txt":            digest + "  mtd1-system-backup.tar.gz\n",
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, strings.Repeat("a", 64))

	var auditErr *NANDAuditError
	err := c.CheckNANDWriteHealth(nil, folder)
	if !errors.As(err, &auditErr) {
		t.Fatalf("a backup with no identity dump must not clear the gate: %v", err)
	}
	if !strings.Contains(auditErr.ProofReason, "identitas perangkat") {
		t.Fatalf("the refusal must say the backup carries no device identity, got: %s", auditErr.ProofReason)
	}
}

// ubiIdentityDump builds a structurally real UBI partition dump: one erase block
// whose EC header carries the given erase counter, followed by the identity
// payload, then erased flash. That is the shape of mtd2 (`nv_ro`) — the header UBI
// rewrites, and the identity content it does not.
func ubiIdentityDump(eraseCounter uint64, identity string) []byte {
	dump := bytes.Repeat([]byte{0xFF}, 4096)
	header := dump[:ubiECHeaderSize]
	copy(header, ubiECHeaderMagic)
	header[4] = 1
	binary.BigEndian.PutUint64(header[8:16], eraseCounter)
	binary.BigEndian.PutUint32(header[16:20], 2048) // vid_hdr_offset
	binary.BigEndian.PutUint32(header[20:24], 4096) // data_offset
	binary.BigEndian.PutUint32(header[24:28], 0x4e562871)
	binary.BigEndian.PutUint32(header[60:64], ubiHeaderCRC(header[:60]))
	copy(dump[ubiECHeaderSize:], identity)
	return dump
}

// The Clova #2 sequence: UBI bumped the erase counter in mtd2's EC header while
// the identity content stayed byte-identical. The identity digest must be blind to
// that counter — and to nothing else.
func TestUBIIdentityDigestIgnoresOnlyTheValidatedEraseCounter(t *testing.T) {
	const identity = "dev_serial_num=61533322 dev_ruid=35jhojpWwB7mBb623P7qkfrAk2QqrSKzgntagntagn"
	counter1, counter2 := ubiIdentityDump(1, identity), ubiIdentityDump(2, identity)
	if bytes.Equal(counter1, counter2) {
		t.Fatal("the fixture pair must differ in the raw erase counter, otherwise it does not reproduce Clova #2")
	}
	if ubiIdentityDigest(counter1) != ubiIdentityDigest(counter2) {
		t.Fatal("the erase counter is metadata UBI rewrites and must not change the identity digest")
	}

	// Different content is a different device, whatever the counter says.
	if ubiIdentityDigest(ubiIdentityDump(1, identity)) == ubiIdentityDigest(ubiIdentityDump(2, identity+"2")) {
		t.Fatal("different identity content must produce a different digest")
	}

	// A header that does not validate is content, not metadata: corruption must
	// never be waved through as "just the erase counter".
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"a stale CRC after the body changed", func(d []byte) { d[20] ^= 0xFF }},
		{"an unknown version", func(d []byte) {
			d[4] = 2
			binary.BigEndian.PutUint32(d[60:64], ubiHeaderCRC(d[:60]))
		}},
	} {
		dump := ubiIdentityDump(2, identity)
		tc.mutate(dump)
		if ubiIdentityDigest(dump) == ubiIdentityDigest(counter2) {
			t.Fatalf("%s must not be ignored as metadata", tc.name)
		}
	}
}

// The real Clova #2 sequence at the gate: the backup pinned mtd2 with the erase
// counter at 1, the device now reads it back with the counter at 2. Same device,
// same identity content — the gate must still clear.
func TestECCGateAcceptsOneDeviceWhoseUBIEraseCounterMoved(t *testing.T) {
	root := t.TempDir()
	const identity = "dev_serial_num=61533322"
	writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261215-120052"),
		liveECCReport, string(ubiIdentityDump(1, identity)))

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, string(ubiIdentityDump(2, identity)))

	if err := c.CheckNANDWriteHealth(nil, root); err != nil {
		t.Fatalf("a moved erase counter on this device's identity partition must not look like another device: %v", err)
	}
}

// The counter is ignored; the identity content is not. Another unit's partition
// carries different content, so it must still be refused even though its header is
// just as valid.
func TestECCGateRefusesAnotherDeviceWhoseUBIHeaderIsAlsoValid(t *testing.T) {
	root := t.TempDir()
	writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261215-120052"),
		liveECCReport, string(ubiIdentityDump(1, "dev_serial_num=61533322")))

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, string(ubiIdentityDump(7, "dev_serial_num=99999999")))

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("another unit must be refused even though its header is valid: %v", err)
	}
	if !strings.Contains(auditErr.ProofReason, "perangkat lain") {
		t.Fatalf("the refusal must say the backup is another device's, got: %s", auditErr.ProofReason)
	}
}

// A backup whose identity partition does not validate must not be trusted. Its
// manifest still pins those exact bytes, so the checksum layer passes; the
// identity comparison is what must refuse a header that fails its own CRC.
func TestECCGateRefusesABackupWhoseIdentityPartitionIsCorrupt(t *testing.T) {
	root := t.TempDir()
	const identity = "dev_serial_num=61533322"
	corrupt := ubiIdentityDump(1, identity)
	corrupt[20] ^= 0xFF // break data_offset, leaving the stored CRC stale
	writeFullBackupFixture(t, filepath.Join(root, "clova-full-backup-20261215-120052"),
		liveECCReport, string(corrupt))

	c, _ := makeMockVerifiedClient(t, "")
	mockNANDAuditAndBootloader(c, liveECCReport, string(ubiIdentityDump(1, identity)))

	var auditErr *NANDAuditError
	if err := c.CheckNANDWriteHealth(nil, root); !errors.As(err, &auditErr) {
		t.Fatalf("a backup whose identity partition is corrupt must not clear the gate: %v", err)
	}
}

func TestNANDAuditRejectsFailedCounterWithNoHeaderErrors(t *testing.T) {
	audit, err := readNANDAudit("MTD1_UBI_SCAN good_ec=896 good_vid=688 empty_ec=0 ec_ecc_err=0 ecc_failed_before=0 ecc_failed_after=2 ecc_corrected_delta=0\n")
	if err != nil || audit.eccError() == nil {
		t.Fatalf("expected failed ECC counter to block writes, got %+v, %v", audit, err)
	}
}
