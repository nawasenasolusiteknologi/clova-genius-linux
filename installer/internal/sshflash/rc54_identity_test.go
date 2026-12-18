package sshflash

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRC54UBIIdentityDigestBindsMTD2AcrossEraseCounterMove(t *testing.T) {
	const idA = "dev_model_name=NL-S300KRL\ndev_serial_num=10000002\ndev_ruid=unitA\n"
	const idB = "dev_model_name=NL-S300KRL\ndev_serial_num=61539999\ndev_ruid=unitB\n"

	dA1 := UBIIdentityDigestHex(ubiIdentityDump(1, idA))
	dA2 := UBIIdentityDigestHex(ubiIdentityDump(2, idA))
	dB1 := UBIIdentityDigestHex(ubiIdentityDump(1, idB))

	if len(dA1) != 64 || dA1 != dA2 {
		t.Fatalf("same physical unit with moved UBI erase counter must keep identical UBIIdentityDigest: %q vs %q", dA1, dA2)
	}
	if dA1 == dB1 {
		t.Fatalf("different physical units must never produce the same UBIIdentityDigest: %q", dA1)
	}
	if got := UBIIdentityDigestHex(make([]byte, 4096)); got != "" {
		t.Fatalf("blank dump lacking nv_ro identity evidence must return empty digest, got %q", got)
	}
}

func TestRC54MTD3MACExtractionStrictRules(t *testing.T) {
	mtd2 := ubiIdentityDump(1, "dev_model_name=NL-S300KRL\ndev_serial_num=10000002\ndev_ruid=unit2\n")

	// 1. Authoritative Wi-Fi records (serial-bound MacAddr + wlan0 + wifi-fw),
	// mixed with BT MAC (+1), BT peer, router BSSID, and USB RNDIS MAC.
	mixedMTD3 := []byte(
		"Register interface [wlan0]  MAC: d4:12:43:00:00:02\n" +
			"Firmware up: op_mode=0x0005, MAC=d4:12:43:00:00:02\n" +
			"Name:Broadcom Bluetooth Device Bdaddr d4:12:43:00:00:03\n" +
			"<bd_addr>D4:12:43:00:00:03</bd_addr>\n" +
			"Connecting with 1c:a5:32:00:00:61 ssid \"Router\"\n" +
			"usb0: HOST MAC 4a:8d:d6:00:00:d7\n" +
			`"modelName":"NL-S300KRL","serial":"10000002","MacAddr":"D4:12:43:00:00:02"` + "\n",
	)
	mac, src, err := ExtractWiFiMACFromMTD3Data(mtd2, mixedMTD3)
	if err != nil || mac != "d4:12:43:00:00:02" {
		t.Fatalf("expected unanimous Wi-Fi MAC d4:12:43:00:00:02, got mac=%q src=%q err=%v", mac, src, err)
	}

	// 2. Bluetooth MAC ONLY must NEVER be accepted as sole proof.
	btOnlyMTD3 := []byte(
		"Name:CLOVA-ON+_002 Bdaddr d4:12:43:00:00:02\n" +
			"<bt_config><bd_addr>D4:12:43:00:00:02</bd_addr></bt_config>\n" +
			"Name:Broadcom Bluetooth Device Bdaddr d4:12:43:00:00:03\n",
	)
	if got, _, err := ExtractWiFiMACFromMTD3Data(mtd2, btOnlyMTD3); err == nil || got != "" {
		t.Fatalf("Bluetooth MAC alone must be rejected, got mac=%q err=%v", got, err)
	}

	// 3. Broadcom NVRAM placeholder and virtual MACs must be rejected.
	placeholderMTD3 := []byte(
		"Register interface [wlan0]  MAC: 00:90:4c:c5:12:38\n" +
			"Firmware up: op_mode=0x0005, MAC=02:11:22:33:44:55\n",
	)
	if got, _, err := ExtractWiFiMACFromMTD3Data(mtd2, placeholderMTD3); err == nil || got != "" {
		t.Fatalf("placeholder/virtual Wi-Fi MAC must be rejected, got mac=%q err=%v", got, err)
	}

	// 4. Conflicting Wi-Fi MACs must be rejected (no guessing).
	conflictMTD3 := []byte(
		"Register interface [wlan0]  MAC: d4:12:43:00:00:02\n" +
			"Firmware up: op_mode=0x0005, MAC=c0:84:7d:00:00:01\n",
	)
	if got, _, err := ExtractWiFiMACFromMTD3Data(mtd2, conflictMTD3); err == nil || got != "" || !strings.Contains(err.Error(), "konflik") {
		t.Fatalf("conflicting Wi-Fi MACs must be rejected, got mac=%q err=%v", got, err)
	}

	// 5. MacAddr paired with a DIFFERENT serial must NOT match.
	wrongSerialMTD3 := []byte(`"serial":"99998888","MacAddr":"D4:12:43:00:00:02"`)
	if got, _, err := ExtractWiFiMACFromMTD3Data(mtd2, wrongSerialMTD3); err == nil || got != "" {
		t.Fatalf("MacAddr with mismatched serial must be rejected, got mac=%q err=%v", got, err)
	}

	// 6. Ambiguous/empty mtd2 must be rejected.
	if got, _, err := ExtractWiFiMACFromMTD3Data(make([]byte, 4096), mixedMTD3); err == nil || got != "" {
		t.Fatalf("ambiguous mtd2 dump must be rejected, got mac=%q err=%v", got, err)
	}
}

func TestRC54DeviceMACFromVerifiedBackupForUnitRequiresLiveMTD2AndSHA256(t *testing.T) {
	dir := t.TempDir()
	mtd2UnitA := ubiIdentityDump(1, "dev_serial_num=10000002\ndev_ruid=unitA\n")
	mtd2UnitALiveMovedEC := ubiIdentityDump(2, "dev_serial_num=10000002\ndev_ruid=unitA\n")
	mtd2UnitB := ubiIdentityDump(1, "dev_serial_num=99990000\ndev_ruid=unitB\n")
	mtd3UnitA := []byte("Register interface [wlan0]  MAC: d4:12:43:00:00:02\n")

	if err := os.WriteFile(filepath.Join(dir, "mtd2-ecc.bin"), mtd2UnitA, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mtd3-ecc.bin"), mtd3UnitA, 0o600); err != nil {
		t.Fatal(err)
	}
	sums := digest121(mtd2UnitA) + "  mtd2-ecc.bin\n" + digest121(mtd3UnitA) + "  mtd3-ecc.bin\n"
	if err := os.WriteFile(filepath.Join(dir, backupManifestName), []byte(sums), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &BackupReceipt{Dir: dir, Verified: true}

	// Same physical unit (even with UBI erase counter moved 1 -> 2): MUST SUCCEED.
	cSame := &Client{
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			if strings.Contains(cmd, "test -x /tmp/clova-nand-tool") {
				return []byte("OK"), nil, 0, nil
			}
			if strings.Contains(cmd, "dump-ecc /dev/mtd2ro") {
				return mtd2UnitALiveMovedEC, nil, 0, nil
			}
			return nil, nil, 0, nil
		},
	}
	mac, src, err := cSame.DeviceMACFromVerifiedBackupForUnit(rec)
	if err != nil || mac != "d4:12:43:00:00:02" {
		t.Fatalf("expected verified same-unit mtd3 MAC, got mac=%q src=%q err=%v", mac, src, err)
	}

	// Foreign unit (unit B plugged in via USB): MUST BE REJECTED.
	cForeign := &Client{
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			if strings.Contains(cmd, "test -x /tmp/clova-nand-tool") {
				return []byte("OK"), nil, 0, nil
			}
			if strings.Contains(cmd, "dump-ecc /dev/mtd2ro") {
				return mtd2UnitB, nil, 0, nil
			}
			return nil, nil, 0, nil
		},
	}
	if got, _, err := cForeign.DeviceMACFromVerifiedBackupForUnit(rec); err == nil || got != "" {
		t.Fatalf("foreign unit mtd2 must reject mtd3 MAC extraction, got mac=%q err=%v", got, err)
	}

	// Tampered mtd3-ecc.bin (violates SHA256SUMS.txt): MUST BE REJECTED.
	if err := os.WriteFile(filepath.Join(dir, "mtd3-ecc.bin"), append(mtd3UnitA, '!'), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, err := cSame.DeviceMACFromVerifiedBackupForUnit(rec); err == nil || got != "" {
		t.Fatalf("tampered mtd3-ecc.bin must fail SHA256SUMS verification, got mac=%q err=%v", got, err)
	}
}

func TestRC54RealStockBackupMTD3ExtractionOffline(t *testing.T) {
	dir := os.Getenv("CG_BASE")
	if dir == "" {
		t.Skip("local original backup required")
	}
	rec := &BackupReceipt{Dir: dir, Verified: true}
	mac, src, err := DeviceMACFromVerifiedBackupMTD3(rec)
	if err != nil || mac == "" {
		t.Fatalf("real stock backup mtd3 extraction failed: mac=%q src=%q err=%v", mac, src, err)
	}
	if NormalizeRealWiFiMAC(mac) != mac {
		t.Fatalf("extracted MAC is not a valid real hardware MAC: %q", mac)
	}
	t.Logf("verified stock backup Wi-Fi MAC extracted cleanly from %s (len=%d)", src, len(mac))
}
