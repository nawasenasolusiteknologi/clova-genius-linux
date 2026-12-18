package sshflash

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/pbkdf2"
)

// TestRC53WiFiProfileMatchesPortalAPExactFormat verifies that Fresh Install and
// ConfigureOnly generate the exact same Wi-Fi profile schema as clova-wifi's
// proven portal AP across special-character SSIDs, UTF-8 SSIDs, hidden SSIDs,
// open networks, and symbol-heavy passwords.
func TestRC53WiFiProfileMatchesPortalAPExactFormat(t *testing.T) {
	cases := []struct {
		name      string
		ssid      string
		pass      string
		open      bool
		multiByte bool
	}{
		{name: "ieee80211i_vector", ssid: "IEEE", pass: "password", open: false},
		{name: "special_chars_and_symbols", ssid: `My "Home" Wi\Fi $100`, pass: `p@ss"word\123!$%^&*()-_=+[]{}|;:',.<>?/~`, open: false},
		{name: "utf8_emoji_ssid_symbol_pass", ssid: "Kafe Kopi \u2615 2.4G", pass: "Sandi#Kopi!2026?", open: false, multiByte: true},
		{name: "utf8_accent_hidden", ssid: "Rumah_\u00c9lan Hidden", pass: "Tricky 'Pass' `2026`", open: false, multiByte: true},
		{name: "open_hidden_network", ssid: "Tamu Terbuka 2.4G", pass: "", open: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.multiByte && len(tc.ssid) == utf8.RuneCountInString(tc.ssid) {
				t.Fatalf("test case %s must contain multi-byte UTF-8 runes, got %q", tc.name, tc.ssid)
			}
			if err := ValidateFresh(UserConfig{WiFiSSID: tc.ssid, WiFiPassword: tc.pass}); err != nil {
				t.Fatalf("ValidateFresh rejected valid case %s: %v", tc.name, err)
			}
			wantSSIDHex := hex.EncodeToString([]byte(tc.ssid))
			wantPSKHex := ""
			if !tc.open {
				wantPSKHex = hex.EncodeToString(pbkdf2.Key([]byte(tc.pass), []byte(tc.ssid), 4096, 32, sha1.New))
			}
			if tc.name == "ieee80211i_vector" {
				const ieeeWant = "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
				if wantPSKHex != ieeeWant {
					t.Fatalf("PBKDF2 vector mismatch: got %s want %s", wantPSKHex, ieeeWant)
				}
			}

			// 1. Validate wifi-profiles.json against clova-wifi's exact readProfiles rules.
			rawJSON, err := BuildWiFiProfilesJSON(tc.ssid, tc.pass)
			if err != nil {
				t.Fatalf("BuildWiFiProfilesJSON error: %v", err)
			}
			var profiles []WiFiProfile
			if err := json.Unmarshal(rawJSON, &profiles); err != nil {
				t.Fatalf("invalid wifi-profiles.json: %v", err)
			}
			if len(profiles) != 1 {
				t.Fatalf("expected 1 profile, got %d", len(profiles))
			}
			if profiles[0].SSID != wantSSIDHex || profiles[0].PSK != wantPSKHex {
				t.Fatalf("profile mismatch: got %+v want SSID=%s PSK=%s", profiles[0], wantSSIDHex, wantPSKHex)
			}
			decodedSSID, err := hex.DecodeString(profiles[0].SSID)
			if err != nil || string(decodedSSID) != tc.ssid || len(decodedSSID) < 1 || len(decodedSSID) > 32 {
				t.Fatalf("decoded SSID invalid: %q err=%v", string(decodedSSID), err)
			}
			decodedPSK, err := hex.DecodeString(profiles[0].PSK)
			if err != nil || (tc.open && len(decodedPSK) != 0) || (!tc.open && len(decodedPSK) != 32) {
				t.Fatalf("decoded PSK invalid: len=%d err=%v", len(decodedPSK), err)
			}

			// 2. Validate wpa_clova.conf matches portal AP network block (hex SSID, scan_ssid=1, raw PSK/NONE).
			conf := BuildWPAConf(tc.ssid, tc.pass)
			if !strings.Contains(conf, "ctrl_interface=/var/run/wpa_supplicant\n") || !strings.Contains(conf, "update_config=1\n") {
				t.Fatalf("missing wpa_clova.conf header: %s", conf)
			}
			if !strings.Contains(conf, "ssid="+wantSSIDHex+"\n") {
				t.Fatalf("wpa_clova.conf missing hex SSID: %s", conf)
			}
			if !strings.Contains(conf, "scan_ssid=1\n") {
				t.Fatalf("wpa_clova.conf missing scan_ssid=1 (required for hidden SSIDs): %s", conf)
			}
			if tc.open {
				if !strings.Contains(conf, "key_mgmt=NONE\n") || strings.Contains(conf, "psk=") {
					t.Fatalf("open network conf malformed: %s", conf)
				}
			} else {
				if !strings.Contains(conf, "key_mgmt=WPA-PSK\npsk="+wantPSKHex+"\n") {
					t.Fatalf("WPA-PSK conf does not match portal AP format: %s", conf)
				}
				if strings.Contains(conf, tc.pass) || strings.Contains(string(rawJSON), tc.pass) {
					t.Fatalf("plaintext password must never appear in stored Wi-Fi files")
				}
			}
		})
	}

	// UTF-8 SSID exceeding 32 bytes (17 x 2-byte U+00E9 = 34 bytes) must be rejected by ValidateFresh.
	overUTF8 := strings.Repeat("\u00e9", 17)
	if len(overUTF8) != 34 {
		t.Fatalf("expected 34 UTF-8 bytes, got %d", len(overUTF8))
	}
	if err := ValidateFresh(UserConfig{WiFiSSID: overUTF8, WiFiPassword: "validpass123"}); err == nil {
		t.Fatal("SSID > 32 UTF-8 bytes must be rejected")
	}
}

// TestRC53WiFiLogsNeverLeakPasswordOrPSK ensures neither plaintext Wi-Fi password
// nor derived 64-hex PSK is ever written to installer logs during ConfigureOnly,
// while verifying exact portal-AP-compatible contents written to both files.
func TestRC53WiFiLogsNeverLeakPasswordOrPSK(t *testing.T) {
	ssid := "Kafe Kopi \u2615 2.4G"
	pass := `S3cr3t!"#$%&/\()=?`
	want := EncodeWiFiProfile(ssid, pass)

	written := map[string][]byte{}
	c := &Client{
		runStdinHook: func(cmd string, stdin []byte) ([]byte, []byte, int, error) {
			switch {
			case strings.Contains(cmd, "/mnt/sys/etc/xiaozhi/wpa_clova.conf"):
				written["wpa_clova.conf"] = append([]byte(nil), stdin...)
			case strings.Contains(cmd, "/mnt/sys/etc/xiaozhi/wifi-profiles.json"):
				written["wifi-profiles.json"] = append([]byte(nil), stdin...)
			}
			return nil, nil, 0, nil
		},
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			return nil, nil, 0, nil
		},
	}
	var logs []string
	err := c.applyUserConfigOnMountedSys(UserConfig{
		WiFiSSID:     ssid,
		WiFiPassword: pass,
		WakeWord:     DefaultWakeWord,
	}, false, func(msg string) {
		logs = append(logs, msg)
	})
	if err != nil {
		t.Fatalf("applyUserConfigOnMountedSys failed: %v", err)
	}
	wpaRaw, okWPA := written["wpa_clova.conf"]
	profRaw, okProf := written["wifi-profiles.json"]
	if !okWPA || !okProf {
		t.Fatalf("expected both wpa_clova.conf (%v) and wifi-profiles.json (%v) to be written", okWPA, okProf)
	}
	if !strings.Contains(string(wpaRaw), "ssid="+want.SSID+"\n") || !strings.Contains(string(wpaRaw), "scan_ssid=1\n") || !strings.Contains(string(wpaRaw), "psk="+want.PSK+"\n") {
		t.Fatalf("written wpa_clova.conf does not match portal AP format: %s", string(wpaRaw))
	}
	var profiles []WiFiProfile
	if err := json.Unmarshal(profRaw, &profiles); err != nil || len(profiles) != 1 || profiles[0] != want {
		t.Fatalf("written wifi-profiles.json = %s, want %+v (err=%v)", string(profRaw), want, err)
	}
	joined := strings.Join(logs, "\n")
	if strings.Contains(joined, pass) {
		t.Fatalf("log leaked plaintext Wi-Fi password: %s", joined)
	}
	if strings.Contains(joined, want.PSK) {
		t.Fatalf("log leaked derived 64-hex PSK: %s", joined)
	}
}

// TestRC53StockWPABinariesUntouched verifies fresh121.json keeps stock Naver
// wpa_supplicant and wpa_cli completely unchanged (no binary swap).
func TestRC53StockWPABinariesUntouched(t *testing.T) {
	p, err := profile()
	if err != nil {
		t.Fatal(err)
	}
	wpa := p.F["usr/sbin/wpa_supplicant"]
	if wpa.S != "usr/sbin/wpa_supplicant" || wpa.H != "5eb8b3a92438857fbace13b714cdaf91cd6671ca76a78cc96ff3e5ad01d36ac9" {
		t.Fatalf("wpa_supplicant must stay stock Naver: got %+v", wpa)
	}
	cli := p.F["usr/sbin/wpa_cli"]
	if cli.S != "usr/sbin/wpa_cli" || cli.H != "6172f6e67cb951d2a3a344b01f5a5ce6fa5cf976e285046f8e4681977d1cfb68" {
		t.Fatalf("wpa_cli must stay stock Naver: got %+v", cli)
	}
}

// TestRC53FreshInstallReuseBackupWritesUserWiFiProfile verifies that reusing an
// original stock backup in make121 never overwrites user-supplied SSID/password
// and writes both wpa_clova.conf and wifi-profiles.json in portal AP format.
func TestRC53FreshInstallReuseBackupWritesUserWiFiProfile(t *testing.T) {
	dir := os.Getenv("CG_BASE")
	if dir == "" {
		t.Skip("local original backup required")
	}
	fw := os.Getenv("CG_FW")
	decode := decode121
	if runtime.GOOS != "windows" {
		decode = func(b []byte) ([]byte, error) {
			v, e := os.ReadFile(os.Getenv("CG_WAV"))
			if e != nil {
				return nil, e
			}
			return wav121(v)
		}
	}
	ssid := "Kafe \"\u00c9lan\" \u2615 2.4G"
	pass := `P@ssw0rd!#$%^&*()`
	m, err := make121(fw, dir, UserConfig{WiFiSSID: ssid, WiFiPassword: pass}, decode)
	if err != nil {
		t.Fatalf("make121 failed: %v", err)
	}
	want := EncodeWiFiProfile(ssid, pass)
	wpa := string(m.files["etc/xiaozhi/wpa_clova.conf"])
	if !strings.Contains(wpa, "ssid="+want.SSID+"\n") || !strings.Contains(wpa, "scan_ssid=1\n") || !strings.Contains(wpa, "psk="+want.PSK+"\n") {
		t.Fatalf("Fresh Install wpa_clova.conf mismatch: %s", wpa)
	}
	if m.modes["etc/xiaozhi/wpa_clova.conf"] != 0600 {
		t.Fatalf("wpa_clova.conf mode = %o, want 0600", m.modes["etc/xiaozhi/wpa_clova.conf"])
	}
	profBytes, ok := m.files["etc/xiaozhi/wifi-profiles.json"]
	if !ok {
		t.Fatal("Fresh Install missing etc/xiaozhi/wifi-profiles.json")
	}
	if m.modes["etc/xiaozhi/wifi-profiles.json"] != 0600 {
		t.Fatalf("wifi-profiles.json mode = %o, want 0600", m.modes["etc/xiaozhi/wifi-profiles.json"])
	}
	var profiles []WiFiProfile
	if err := json.Unmarshal(profBytes, &profiles); err != nil || len(profiles) != 1 || profiles[0] != want {
		t.Fatalf("Fresh Install wifi-profiles.json = %s, want %+v (err=%v)", string(profBytes), want, err)
	}
}

// TestRC53UpdateFirmwarePreservesExistingWiFiConfig guarantees Tier 4 Update
// Firmware scripts never touch wpa_clova.conf or wifi-profiles.json.
func TestRC53UpdateFirmwarePreservesExistingWiFiConfig(t *testing.T) {
	for _, script := range []string{mount121, commit121} {
		for _, forbidden := range []string{"wpa_clova.conf", "wifi-profiles.json", "etc/xiaozhi"} {
			if strings.Contains(script, forbidden) {
				t.Fatalf("UpdateFirmware script must not touch %q: %s", forbidden, script)
			}
		}
	}
}
