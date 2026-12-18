package sshflash

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	reMTD2Serial   = regexp.MustCompile(`dev_serial_num=([A-Za-z0-9_-]{4,64})`)
	reMTD3MacAddr  = regexp.MustCompile(`(?i)"?MacAddr"\s*:\s*"([0-9a-f]{2}(?::[0-9a-f]{2}){5})"`)
	reMTD3Wlan0MAC = regexp.MustCompile(`(?i)\[wlan0\]\s+MAC:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})`)
	reMTD3FwUpMAC  = regexp.MustCompile(`(?i)=0x[0-9a-f]+,\s*MAC=([0-9a-f]{2}(?::[0-9a-f]{2}){5})`)
)

// isPlaceholderWiFiMAC rejects known factory NVRAM defaults and dummy MACs
// that are not unique hardware Wi-Fi addresses of a physical unit.
func isPlaceholderWiFiMAC(mac string) bool {
	switch strings.ToLower(strings.TrimSpace(mac)) {
	case "", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff",
		"00:90:4c:c5:12:38", // Broadcom AP6355/BCM43455 nvram.txt placeholder
		"00:11:22:33:44:55",
		"11:22:33:44:55:66",
		"aa:bb:cc:dd:ee:ff":
		return true
	}
	return false
}

// UBIIdentityDigestHex computes the proven UBI-normalized identity digest
// (ignoring only validated UBI EC erase counters) for an mtd2 (nv_ro) dump.
// Returns "" if the dump lacks valid nv_ro identity evidence.
func UBIIdentityDigestHex(dump []byte) string {
	if len(dump) == 0 || !nvIdentityEvidence(dump) {
		return ""
	}
	d := ubiIdentityDigest(dump)
	return hex.EncodeToString(d[:])
}

// ExtractMTD2Serial extracts the factory dev_serial_num from an mtd2 dump.
func ExtractMTD2Serial(mtd2Dump []byte) string {
	m := reMTD2Serial.FindSubmatch(mtd2Dump)
	if len(m) != 2 {
		return ""
	}
	return strings.TrimSpace(string(m[1]))
}

// ReadLiveMTD2IdentityDigest reads /dev/mtd2ro read-only (0 bytes written to
// NAND) and returns the unit's UBI-normalized identity digest via
// ubiIdentityDigest.
func (c *Client) ReadLiveMTD2IdentityDigest() (string, error) {
	if c == nil {
		return "", fmt.Errorf("koneksi SSH belum terbuka")
	}
	if err := c.EnsureNANDTool(nil); err != nil {
		return "", err
	}
	const cmd = "/tmp/clova-nand-tool dump-ecc /dev/mtd2ro 2>/dev/null"
	var lastErr error
	for attempt := 0; attempt < deviceIdentityReadAttempts; attempt++ {
		dump, _, code, err := c.RunDetailed(cmd)
		if err != nil || code != 0 {
			lastErr = fmt.Errorf("gagal membaca /dev/mtd2ro (exit=%d): %v", code, err)
			continue
		}
		if digest := UBIIdentityDigestHex(dump); digest != "" {
			return digest, nil
		}
		lastErr = fmt.Errorf("dump /dev/mtd2ro tidak memuat bukti identitas nv_ro yang valid (%d B)", len(dump))
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("gagal membaca identitas /dev/mtd2ro")
	}
	return "", lastErr
}

// ExtractWiFiMACFromMTD3Data extracts a single, unambiguous, hardware Wi-Fi MAC
// from an mtd3-ecc.bin dump correlated with mtd2-ecc.bin.
//
// Security and accuracy rules:
//   - Rejects empty/invalid mtd2 dumps lacking nv_ro identity evidence.
//   - Accepts ONLY authoritative Wi-Fi MAC records:
//     (1) "MacAddr":"<MAC>" bound within 160 bytes of mtd2's dev_serial_num,
//     (2) Broadcom wlan0 registration ("[wlan0]  MAC: <MAC>"),
//     (3) Broadcom Wi-Fi firmware-up ("=0x..., MAC=<MAC>").
//   - NEVER uses Bluetooth addresses (Bdaddr / bd_addr / bt_config.xml) as sole
//     evidence, and ignores router BSSIDs, BT link keys, paired devices, and
//     USB RNDIS virtual MACs.
//   - Rejects placeholders (e.g. 00:90:4c:c5:12:38) and rejects conflicting MACs
//     if more than one distinct valid Wi-Fi MAC is found.
func ExtractWiFiMACFromMTD3Data(mtd2Dump, mtd3Dump []byte) (string, string, error) {
	if len(mtd2Dump) == 0 || !nvIdentityEvidence(mtd2Dump) {
		return "", "", fmt.Errorf("dump mtd2 tidak memuat identitas nv_ro yang valid")
	}
	if len(mtd3Dump) == 0 {
		return "", "", fmt.Errorf("dump mtd3 kosong")
	}

	candidates := make(map[string]map[string]bool)
	addCandidate := func(raw, source string) {
		mac := normalizeRealWiFiMAC(raw)
		if mac == "" || isPlaceholderWiFiMAC(mac) {
			return
		}
		if candidates[mac] == nil {
			candidates[mac] = make(map[string]bool)
		}
		candidates[mac][source] = true
	}

	// 1. Serial-bound factory MacAddr record (requires dev_serial_num proximity).
	if serial := ExtractMTD2Serial(mtd2Dump); serial != "" {
		serialBytes := []byte(serial)
		for _, loc := range reMTD3MacAddr.FindAllSubmatchIndex(mtd3Dump, -1) {
			if len(loc) < 4 {
				continue
			}
			winStart := loc[0] - 160
			if winStart < 0 {
				winStart = 0
			}
			if bytes.Contains(mtd3Dump[winStart:loc[0]], serialBytes) {
				addCandidate(string(mtd3Dump[loc[2]:loc[3]]), "mtd3:MacAddr+serial")
			}
		}
	}

	// 2. Broadcom dhd.ko wlan0 interface registration log.
	for _, m := range reMTD3Wlan0MAC.FindAllSubmatch(mtd3Dump, -1) {
		if len(m) == 2 {
			addCandidate(string(m[1]), "mtd3:wlan0")
		}
	}

	// 3. Broadcom dhd.ko Wi-Fi firmware-up MAC log.
	for _, m := range reMTD3FwUpMAC.FindAllSubmatch(mtd3Dump, -1) {
		if len(m) == 2 {
			addCandidate(string(m[1]), "mtd3:wifi-fw")
		}
	}

	if len(candidates) == 0 {
		return "", "", fmt.Errorf("tidak ditemukan MAC Wi-Fi otoritatif di mtd3 (BT MAC tidak dipakai sebagai bukti tunggal)")
	}
	if len(candidates) > 1 {
		var macs []string
		for mac := range candidates {
			macs = append(macs, mac)
		}
		sort.Strings(macs)
		return "", "", fmt.Errorf("konflik MAC Wi-Fi terdeteksi di mtd3 (%s); menolak menebak identitas", strings.Join(macs, ", "))
	}

	for mac, srcMap := range candidates {
		var srcs []string
		for s := range srcMap {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		return mac, strings.Join(srcs, "+"), nil
	}
	return "", "", fmt.Errorf("identitas MAC mtd3 tidak tersedia")
}

// DeviceMACFromVerifiedBackupMTD3 verifies SHA256SUMS.txt for the entire backup
// folder before reading mtd2-ecc.bin and mtd3-ecc.bin and extracting the
// unambiguous Wi-Fi MAC.
func DeviceMACFromVerifiedBackupMTD3(receipt *BackupReceipt) (string, string, error) {
	if receipt == nil || !receipt.Verified || strings.TrimSpace(receipt.Dir) == "" {
		return "", "", fmt.Errorf("backup belum terverifikasi")
	}
	verified, err := VerifySHA256SumsFile(receipt.Dir, backupManifestName)
	if err != nil {
		return "", "", fmt.Errorf("verifikasi SHA256SUMS backup gagal: %w", err)
	}
	if _, ok := verified["mtd2-ecc.bin"]; !ok {
		return "", "", fmt.Errorf("mtd2-ecc.bin tidak tercantum di SHA256SUMS.txt")
	}
	if _, ok := verified["mtd3-ecc.bin"]; !ok {
		return "", "", fmt.Errorf("mtd3-ecc.bin tidak tercantum di SHA256SUMS.txt")
	}
	mtd2Dump, err := os.ReadFile(filepath.Join(receipt.Dir, "mtd2-ecc.bin"))
	if err != nil {
		return "", "", err
	}
	mtd3Dump, err := os.ReadFile(filepath.Join(receipt.Dir, "mtd3-ecc.bin"))
	if err != nil {
		return "", "", err
	}
	return ExtractWiFiMACFromMTD3Data(mtd2Dump, mtd3Dump)
}

// DeviceMACFromVerifiedBackupForUnit resolves the connected USB unit's Wi-Fi
// MAC from a verified backup ONLY after proving via ubiIdentityDigest that the
// backup's mtd2-ecc.bin belongs to this exact connected USB unit and verifying
// full backup SHA256SUMS.txt integrity.
func (c *Client) DeviceMACFromVerifiedBackupForUnit(receipt *BackupReceipt) (string, string, error) {
	if receipt == nil || !receipt.Verified || strings.TrimSpace(receipt.Dir) == "" {
		return "", "", fmt.Errorf("backup belum terverifikasi")
	}
	if mac := DeviceMACFromCheckpoint(receipt); mac != "" {
		return mac, "backup:device_id", nil
	}
	if c == nil {
		return "", "", fmt.Errorf("koneksi SSH belum terbuka untuk verifikasi unit mtd2")
	}
	verified, err := VerifySHA256SumsFile(receipt.Dir, backupManifestName)
	if err != nil {
		return "", "", fmt.Errorf("verifikasi SHA256SUMS backup gagal: %w", err)
	}
	if _, ok := verified["mtd2-ecc.bin"]; !ok {
		return "", "", fmt.Errorf("mtd2-ecc.bin tidak tercantum di SHA256SUMS.txt")
	}
	if _, ok := verified["mtd3-ecc.bin"]; !ok {
		return "", "", fmt.Errorf("mtd3-ecc.bin tidak tercantum di SHA256SUMS.txt")
	}
	mtd2Path := filepath.Join(receipt.Dir, "mtd2-ecc.bin")
	if err := c.EnsureNANDTool(nil); err != nil {
		return "", "", err
	}
	same, _, err := c.partitionIdentityMatches("/dev/mtd2ro", mtd2Path)
	if err != nil {
		return "", "", fmt.Errorf("verifikasi identitas mtd2 gagal: %w", err)
	}
	if !same {
		return "", "", fmt.Errorf("backup milik unit lain (identitas mtd2 tidak cocok); menolak ekstraksi MAC mtd3")
	}
	mtd2Dump, err := os.ReadFile(mtd2Path)
	if err != nil {
		return "", "", err
	}
	mtd3Dump, err := os.ReadFile(filepath.Join(receipt.Dir, "mtd3-ecc.bin"))
	if err != nil {
		return "", "", err
	}
	return ExtractWiFiMACFromMTD3Data(mtd2Dump, mtd3Dump)
}
