package sshflash

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var (
	ubiScanPattern = regexp.MustCompile(`(?m)^MTD1_UBI_SCAN good_ec=(\d+) good_vid=\d+ empty_ec=(\d+) ec_ecc_err=(\d+) ecc_failed_before=(\d+) ecc_failed_after=(\d+) ecc_corrected_delta=\d+\r?$`)
	ecErrorPattern = regexp.MustCompile(`(?m)^MTD1_EC_ECC_ERR (block=\d+ offset=0x[0-9a-f]+ r=-?\d+ errno=\d+ failed_delta=\d+)\r?$`)
)

type nandAudit struct {
	// goodHeaders and emptyHeaders describe where UBIFS currently keeps its data
	// on mtd1 (blocks carrying a valid `UBI#` header, blocks that are erased).
	// They are volatile: any write to /mnt/sys moves them, so they are reported
	// but never used to identify damage. See damageDifference.
	goodHeaders  int
	emptyHeaders int
	// eccBlocks and errorLocations are the damage fingerprint: how many blocks
	// have an EC header that fails ECC, and exactly which ones, including how
	// many ECC failures each produced.
	eccBlocks      int
	failedDelta    int
	errorLocations []string
}

// NANDAuditError means that the installer reached RAM Linux, but its
// read-only NAND audit did not clear the device for write operations.
type NANDAuditError struct {
	Detail string
	// SearchedFolder is the folder the operator selected, which the installer
	// searched for a verified historical baseline.
	SearchedFolder string
	// ProofReason explains why no verified historical baseline cleared the
	// finding: no report was found, the backup records a different fault, or the
	// backup no longer verifies.
	ProofReason string
}

func (e *NANDAuditError) Error() string { return e.Detail }

// Guidance is the operator-facing instruction for a finding that blocked a
// write. It names the folder that was searched and the two ways to supply a
// verified baseline, so a block is never a dead end.
func (e *NANDAuditError) Guidance() string {
	var b strings.Builder
	b.WriteString("Audit NAND mtd1 tidak dapat membuka izin tulis untuk perangkat ini.\n\n")
	if e.SearchedFolder != "" {
		b.WriteString("Folder backup yang diperiksa:\n" + e.SearchedFolder + "\n\n")
	}
	if e.ProofReason != "" {
		b.WriteString("Hasil pemeriksaan: " + e.ProofReason + "\n\n")
	}
	b.WriteString("Yang bisa dilakukan:\n")
	b.WriteString("1. Bila Anda sudah punya backup lengkap terverifikasi, isi kolom \"Folder Backup / Restore\" dengan " +
		"folder yang memuatnya — folder itu berisi " + auditReportName + " dan " + backupManifestName +
		" (mis. clova-full-backup-*). Installer mencari di folder itu beserta subfolder backup di dalamnya. " +
		"Ulangi operasi setelah itu.\n")
	b.WriteString("2. Bila belum ada, jalankan mode \"Backup Only\" lebih dahulu ke folder yang sama. Backup lengkap " +
		"itu merekam pola ECC mtd1 saat ini, sehingga temuan yang sama dapat dibuktikan sebagai kerusakan lama " +
		"dan bukan kerusakan baru.\n\n")
	b.WriteString("Proteksi ECC ini tidak dapat dilewati: temuan yang baru atau yang belum terbukti tetap memblokir " +
		"penulisan ke NAND, dan bootloader serta mtd0/mtd2/mtd3 tetap tidak pernah disentuh.\n")
	b.WriteString("Yang dibandingkan hanya bukti kerusakan blok (blok mana yang gagal membaca header EC dan berapa " +
		"kegagalannya). Tata letak UBIFS boleh berubah karena penyimpanan konfigurasi — itu normal dan tidak " +
		"membatalkan backup.\n")
	b.WriteString("Backup itu juga harus milik perangkat ini: installer membandingkan isi partisi identitas " +
		"perangkat (mtd2/nv_ro, yang memuat nomor seri unit) dengan yang tersimpan di backup. Yang " +
		"diabaikan hanya metadata UBI yang memang berubah sendiri — penghitung erase di header EC, " +
		"setelah headernya divalidasi (magic, versi, dan CRC). Isi identitas dan header yang rusak tetap " +
		"dibandingkan, sehingga backup dari unit lain tetap ditolak.")
	return b.String()
}

func readNANDAudit(output string) (nandAudit, error) {
	var audit nandAudit
	lines := ubiScanPattern.FindAllStringSubmatch(output, -1)
	if len(lines) != 1 {
		return audit, fmt.Errorf("ringkasan scan UBI mtd1 hilang atau duplikat")
	}
	values := make([]int, 5)
	for i, field := range lines[0][1:] {
		value, err := strconv.Atoi(field)
		if err != nil {
			return audit, fmt.Errorf("angka audit NAND tidak valid: %w", err)
		}
		values[i] = value
	}
	if values[4] < values[3] {
		return audit, fmt.Errorf("penghitung kegagalan ECC tidak konsisten")
	}
	audit.goodHeaders, audit.emptyHeaders, audit.eccBlocks = values[0], values[1], values[2]
	audit.failedDelta = values[4] - values[3]
	for _, match := range ecErrorPattern.FindAllStringSubmatch(output, -1) {
		audit.errorLocations = append(audit.errorLocations, match[1])
	}
	return audit, nil
}

func (a nandAudit) eccError() *NANDAuditError {
	if a.eccBlocks == 0 && a.failedDelta == 0 {
		return nil
	}
	detail := fmt.Sprintf(
		"Audit NAND mtd1 menemukan %d blok dengan error ECC pada header EC; penghitung kegagalan bertambah %d.",
		a.eccBlocks, a.failedDelta)
	if len(a.errorLocations) != 0 {
		detail += " Blok yang terdampak: " + strings.Join(a.errorLocations, ", ") + "."
	}
	return &NANDAuditError{Detail: detail}
}

func (c *Client) scanNANDReadOnly(logFn LogFunc) (nandAudit, error) {
	if err := c.EnsureNANDTool(logFn); err != nil {
		return nandAudit{}, fmt.Errorf("gagal menyiapkan alat audit NAND di RAM: %w", err)
	}
	out, stderr, code, err := c.RunDetailed("/tmp/clova-nand-tool audit")
	report := string(out)
	if logFn != nil {
		for _, line := range strings.Split(strings.TrimSpace(report), "\n") {
			logFn("[NAND-AUDIT] " + line)
		}
		if len(stderr) != 0 {
			logFn("[NAND-AUDIT-STDERR] " + strings.TrimSpace(string(stderr)))
		}
	}
	if err != nil {
		return nandAudit{}, fmt.Errorf("audit NAND read-only gagal (exit=%d): %w", code, err)
	}
	if code != 0 || !strings.HasSuffix(strings.TrimSpace(report), "NAND_AUDIT_RO_OK") {
		return nandAudit{}, fmt.Errorf("audit NAND read-only tidak selesai (exit=%d)", code)
	}
	return readNANDAudit(report)
}

const (
	// auditReportName is the read-only NAND audit report a full backup writes.
	auditReportName = "nand-audit.txt"
	// backupManifestName is the checksum manifest that makes a backup verifiable.
	backupManifestName = "SHA256SUMS.txt"
)

// ubiECHeaderSize is the size of a UBI erase-counter header, which sits at the
// start of every erase block that belongs to a UBI volume.
const ubiECHeaderSize = 64

// ubiECHeaderMagic opens a UBI erase-counter header.
var ubiECHeaderMagic = []byte("UBI#")

// ubiHeaderCRC is UBI's CRC32: the standard CRC32 over the bytes with no final
// inversion, so it is the complement of hash/crc32's IEEE value.
func ubiHeaderCRC(data []byte) uint32 {
	return ^crc32.ChecksumIEEE(data)
}

// ubiIdentityDigest hashes a UBI partition dump after zeroing the only bytes that
// legitimately change between two reads of one device: the erase counter in each
// EC header and that header's CRC.
//
// A header is zeroed only once it proves it is a real UBI EC header — the magic
// `UBI#`, version 1, and a CRC over the first 60 bytes that matches the stored
// value. Anything else is hashed as content, so a corrupt or foreign header still
// shows up as a difference and is never waved through as metadata.
//
// This is what makes mtd2 (`nv_ro`) usable as a device identity. Its content is
// stable, but UBI rewrites the erase counter in the header whenever it touches the
// volume, so a raw SHA256 of the partition stopped matching after Clova #2's
// counter moved from 1 to 2 while the identity content stayed byte-identical.
func ubiIdentityDigest(dump []byte) [sha256.Size]byte {
	normalized := append([]byte(nil), dump...)
	for i := 0; i+ubiECHeaderSize <= len(normalized); i++ {
		if !bytes.Equal(normalized[i:i+4], ubiECHeaderMagic) {
			continue
		}
		header := normalized[i : i+ubiECHeaderSize]
		if header[4] != 1 {
			continue
		}
		if binary.BigEndian.Uint32(header[60:64]) != ubiHeaderCRC(header[:60]) {
			continue
		}
		clear(header[8:16])  // erase counter
		clear(header[60:64]) // header CRC, which covers the counter
	}
	return sha256.Sum256(normalized)
}

// deviceIdentityPins lists, most trustworthy first, the manifest entries a backup
// can use to prove it came from *this* unit, with the live read-only node each
// must still read back as.
//
// mtd2 (`nv_ro`) is the identity partition. It carries the unit's own
// `dev_serial_num`, `dev_ruid` and `hobot_id`. Its *content* is stable, but UBI
// rewrites the erase counter in its EC header whenever it touches the volume, so
// the raw digest is not: two full backups of one unit on Clova #2 recorded the
// same identity content with the counter at 1 and at 2. The tie therefore compares
// ubiIdentityDigest — which ignores that counter, after validating the header —
// while another unit's content still differs.
//
// mtd0 (`bootloader_boot_ro`) is only a fallback, for backups that predate the
// identity pin. It is the same bootloader code on every unit of this model, and
// it carries the U-Boot environment area (blocks 24-25, 0x300000-0x340000), which
// reads marginally: the same never-written partition came back as its real
// contents (`Board_id=3`, `bootargs=…`) in one backup and as all-0xFF with
// ecc_failed=64 in the next, on a partition the installer never touches. Its
// digest is therefore not reproducible, and pinning it is what made a verified
// backup of this very unit look like a backup of a different device.
var deviceIdentityPins = []struct {
	file string
	dev  string
}{
	{"mtd2-ecc.bin", "/dev/mtd2ro"},
	{"mtd0-ecc.bin", "/dev/mtd0ro"},
}

// deviceIdentityReadAttempts is how many times a live identity partition is read
// before a backup is declared foreign.
//
// One NAND read is not always reproducible — a page whose cells are marginal can
// come back corrected on one attempt and uncorrectable on the next — so a single
// mismatch is not yet evidence of a different device. The identity partition is
// read-only and never rewritten, so a mismatch that survives every attempt is a
// real difference between units.
const deviceIdentityReadAttempts = 3

// historicalBackupCandidates lists the folders that may hold a verified
// historical audit report, newest first.
//
// The folder the operator selects is the backup ROOT: every backup the installer
// writes lands in a dated subfolder of it, so the root itself holds no audit
// report. Reading the report from the root alone is why the historical
// comparison never matched a real backup — the gate blocked every write even
// though the proof sat one level down. Selecting a backup folder directly still
// works, because the root is considered first.
func historicalBackupCandidates(root string) []string {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil
	}
	var candidates []string
	if isRegularFile(filepath.Join(root, auditReportName)) {
		candidates = append(candidates, root)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return candidates
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	// Backup folders are named after a timestamp, so descending order is newest first.
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, name := range names {
		dir := filepath.Join(root, name)
		if isRegularFile(filepath.Join(dir, auditReportName)) {
			candidates = append(candidates, dir)
		}
	}
	return candidates
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// damageDifference compares a historical audit against the live one and returns
// a description of how the *damage* differs, or "" when both record the same
// fault.
//
// Only the evidence of physical damage is compared: which blocks have an EC
// header that fails ECC, and how many ECC failures they produce.
//
// The UBI/UBIFS allocation counters (`good_ec`, `empty_ec`, `good_vid`) are
// deliberately NOT compared. They describe where the file system currently keeps
// its data, not the health of the flash: writing anything to /mnt/sys — every
// Configure Only and every Update Firmware run — erases and rewrites UBIFS erase
// blocks on mtd1, so those counters legitimately move between the backup and the
// next operation. Treating them as damage is what made a verified backup stop
// matching the device the moment configuration was saved: the fault was
// byte-for-byte the same block, only the file system had moved.
//
// A fault that is genuinely new or worse still shows up in the compared
// evidence: a newly damaged block appears in the block set, and a block failing
// harder changes its failure count. Both still block.
func damageDifference(previous, current nandAudit) string {
	previousLocations := append([]string(nil), previous.errorLocations...)
	currentLocations := append([]string(nil), current.errorLocations...)
	sort.Strings(previousLocations)
	sort.Strings(currentLocations)

	if previous.eccBlocks == current.eccBlocks && previous.failedDelta == current.failedDelta &&
		slices.Equal(previousLocations, currentLocations) {
		return ""
	}

	var reasons []string
	if previous.eccBlocks != current.eccBlocks {
		reasons = append(reasons, fmt.Sprintf("jumlah blok dengan error ECC berubah dari %d menjadi %d",
			previous.eccBlocks, current.eccBlocks))
	}
	if added := onlyIn(currentLocations, previousLocations); len(added) != 0 {
		reasons = append(reasons, "blok rusak yang belum tercatat di backup: "+strings.Join(added, ", "))
	}
	if gone := onlyIn(previousLocations, currentLocations); len(gone) != 0 {
		reasons = append(reasons, "blok rusak yang tercatat di backup tetapi tidak lagi terdeteksi: "+
			strings.Join(gone, ", "))
	}
	if previous.failedDelta != current.failedDelta {
		reasons = append(reasons, fmt.Sprintf("penghitung kegagalan ECC berubah dari %d menjadi %d",
			previous.failedDelta, current.failedDelta))
	}
	return strings.Join(reasons, "; ")
}

func onlyIn(a, b []string) []string {
	var out []string
	for _, item := range a {
		if !slices.Contains(b, item) {
			out = append(out, item)
		}
	}
	return out
}

// proveHistoricalECC looks for a checksum-verified backup that already records
// the same damage as the live device. It returns the folder that matched, or the
// reason nothing matched so the operator can be told what to do next.
//
// This is the single comparison used by every operation mode — the RAM boot
// diagnostic and the write gate both call it — so the rule cannot drift apart
// between Configure Only, Update Firmware, Fresh Install and Restore.
func (c *Client) proveHistoricalECC(root string, current nandAudit) (string, string) {
	if current.eccBlocks == 0 || len(current.errorLocations) != current.eccBlocks {
		return "", "temuan ECC tidak menyertakan lokasi tiap blok, sehingga tidak dapat dibandingkan dengan backup"
	}
	candidates := historicalBackupCandidates(root)
	if len(candidates) == 0 {
		return "", fmt.Sprintf("tidak ada %s di %s maupun di subfolder backup mana pun di dalamnya",
			auditReportName, root)
	}
	var reasons []string
	for _, candidate := range candidates {
		same, difference, err := c.backupRecordsSameFault(candidate, current)
		switch {
		case err != nil:
			reasons = append(reasons, fmt.Sprintf("backup %s tidak dapat diverifikasi: %v", candidate, err))
		case same:
			return candidate, ""
		default:
			reasons = append(reasons, fmt.Sprintf("kerusakan di backup %s berbeda dari perangkat sekarang: %s",
				candidate, difference))
		}
	}
	return "", strings.Join(reasons, "; ")
}

// backupRecordsSameFault reports whether a verified backup is evidence about
// *this* device: it must record the same physical damage as the live scan, and
// its manifest must pin a partition whose identity content this unit still reads
// back.
//
// The device tie uses the identity partition (mtd2/nv_ro) rather than the
// bootloader, because the bootloader digest is not reproducible — see
// deviceIdentityPins. Both halves stay mandatory: matching damage from another
// unit is still refused, and this unit's damage is still compared block by block.
func (c *Client) backupRecordsSameFault(dir string, current nandAudit) (bool, string, error) {
	report, err := os.ReadFile(filepath.Join(dir, auditReportName))
	if err != nil {
		return false, "", err
	}
	previous, err := readNANDAudit(string(report))
	if err != nil {
		return false, "", err
	}
	if difference := damageDifference(previous, current); difference != "" {
		return false, difference, nil
	}
	verified, err := VerifySHA256SumsFile(dir, backupManifestName)
	if err != nil {
		return false, "", err
	}

	// Tie the backup to this device. A backup is only evidence about *this* unit,
	// so the partition the manifest pins must still read back with the same
	// identity content here. The comparison ignores only the UBI erase counter,
	// and only after validating the header; see partitionIdentityMatches.
	for _, pin := range deviceIdentityPins {
		if _, ok := verified[pin.file]; !ok {
			continue
		}
		same, observed, err := c.partitionIdentityMatches(pin.dev, filepath.Join(dir, pin.file))
		if err != nil {
			return false, "", err
		}
		if same {
			return true, "", nil
		}
		if len(observed) == 0 {
			return false, "", fmt.Errorf("tidak dapat membaca %s untuk memastikan backup ini milik perangkat ini", pin.dev)
		}
		return false, fmt.Sprintf(
			"backup itu milik perangkat lain (dump %s di %s tidak cocok dengan %s perangkat ini; terbaca %s)",
			pin.file, backupManifestName, pin.dev, strings.Join(shortDigests(observed), ", ")), nil
	}
	return false, "", fmt.Errorf("%s tidak memuat dump partisi identitas perangkat (%s)",
		backupManifestName, deviceIdentityPins[0].file)
}

// partitionIdentityMatches reads a live read-only partition up to
// deviceIdentityReadAttempts times and reports whether any read carries the same
// identity content as the dump a backup recorded, together with the distinct
// digests that were actually seen so a refusal can quote the evidence instead of
// asserting it.
//
// The comparison uses ubiIdentityDigest, so the UBI metadata that legitimately
// moves between two reads of one device is ignored — but only after each header
// proves it is a real UBI header. The backup file's own bytes stay pinned by
// SHA256SUMS before this runs; this decides whether the pinned dump is *this*
// device's, which an exact digest cannot answer once the erase counter moves.
//
// A failed read is an error, not a mismatch: a partial dump must never be hashed.
func (c *Client) partitionIdentityMatches(dev, backupFile string) (bool, []string, error) {
	recorded, err := os.ReadFile(backupFile)
	if err != nil {
		return false, nil, err
	}
	want := ubiIdentityDigest(recorded)
	cmd := fmt.Sprintf("/tmp/clova-nand-tool dump-ecc %s 2>/dev/null", dev)
	var seen []string
	for attempt := 0; attempt < deviceIdentityReadAttempts; attempt++ {
		dump, _, code, err := c.RunDetailed(cmd)
		if err != nil || code != 0 {
			return false, seen, fmt.Errorf("gagal membaca %s (exit=%d): %v", dev, code, err)
		}
		if len(dump) == 0 {
			continue
		}
		got := ubiIdentityDigest(dump)
		if got == want {
			return true, seen, nil
		}
		digest := fmt.Sprintf("%x", got)
		if !slices.Contains(seen, digest) {
			seen = append(seen, digest)
		}
	}
	return false, seen, nil
}

func shortDigests(digests []string) []string {
	short := make([]string, 0, len(digests))
	for _, digest := range digests {
		if len(digest) > 16 {
			digest = digest[:16] + "…"
		}
		short = append(short, digest)
	}
	return short
}

// CheckNANDWriteHealth gates NAND-backed operations on the ECC audit.
//
// A clean scan clears the device for writing. A finding blocks the write unless
// the selected folder holds a checksum-verified backup that already records the
// same damage — in that case the write proceeds with a warning, because the
// damage predates this session and refusing forever would make a device with one
// bad EC header permanently unserviceable. Anything that cannot be proven
// historical, or that differs from the baseline, still blocks.
//
// "Same damage" is judged only on the evidence of physical damage — which blocks
// fail their EC header read and how many ECC failures each produces — never on
// the UBIFS allocation counters, which move on every configuration write. See
// damageDifference.
func cleanHistoryDirs(roots ...string) []string {
	var out []string
	seen := make(map[string]bool, len(roots))
	for _, r := range roots {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		cleaned := filepath.Clean(r)
		if seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, r)
	}
	return out
}

func (c *Client) CheckNANDWriteHealth(logFn LogFunc, historicalBackup ...string) error {
	audit, err := c.scanNANDReadOnly(logFn)
	if err != nil {
		return err
	}
	finding := audit.eccError()
	if finding == nil {
		return nil
	}
	if len(historicalBackup) == 0 {
		finding.ProofReason = "tidak ada folder backup yang diberikan, sehingga tidak ada pembanding historis yang dapat diperiksa"
		return finding
	}
	folders := cleanHistoryDirs(historicalBackup...)
	if len(folders) == 0 {
		finding.ProofReason = "kolom Folder Backup / Restore masih kosong, sehingga tidak ada pembanding historis yang dapat diperiksa"
		return finding
	}
	finding.SearchedFolder = strings.Join(folders, "; ")
	var reasons []string
	for _, folder := range folders {
		matched, reason := c.proveHistoricalECC(folder, audit)
		if matched != "" {
			if logFn != nil {
				logFn("[NAND] PERINGATAN: " + finding.Detail)
				logFn("[NAND] Pola ECC identik dengan backup historis terverifikasi (" + matched +
					") ? temuan lama, bukan kerusakan baru. Operasi tulis dilanjutkan.")
			}
			return nil
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}
	finding.ProofReason = strings.Join(reasons, "; ")
	if logFn != nil {
		logFn("[NAND] Temuan ECC belum terbukti historis: " + finding.ProofReason)
		logFn("[NAND] Arahkan folder backup ke folder yang berisi backup lengkap terverifikasi " +
			"(" + auditReportName + " + " + backupManifestName + "), atau jalankan mode Backup Only lebih dahulu.")
	}
	return finding
}
