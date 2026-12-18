package landiscover

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// lastDeviceFile names the small record of which unit the installer last acted
// on. It lives in the user's config directory, not next to the exe, so an
// extracted ZIP and an installed copy share one answer.
const lastDeviceFile = "last-device.json"

type rememberedDevice struct {
	MAC        string            `json:"mac"`
	IP         string            `json:"ip,omitempty"`
	IdentityID string            `json:"identity_id,omitempty"`
	ByIdentity map[string]string `json:"by_identity,omitempty"`
}

var lastDevicePathFunc = lastDevicePath

func lastDevicePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return "", err
	}
	return filepath.Join(dir, "ClovaXiaozhi", lastDeviceFile), nil
}

func readRememberedDevice() rememberedDevice {
	p, err := lastDevicePathFunc()
	if err != nil || p == "" {
		return rememberedDevice{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return rememberedDevice{}
	}
	var d rememberedDevice
	if json.Unmarshal(b, &d) != nil {
		return rememberedDevice{}
	}
	return d
}

func writeRememberedDevice(d rememberedDevice) error {
	p, err := lastDevicePathFunc()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0600)
}

// RememberDevice records the unit the installer just acted on while preserving
// any verified mtd2 ubiIdentityDigest -> MAC bindings already stored.
func RememberDevice(mac, ip string) error {
	mac = normalizeMAC(mac)
	if mac == "" {
		return nil
	}
	d := readRememberedDevice()
	d.MAC = mac
	if trimmed := strings.TrimSpace(ip); trimmed != "" {
		d.IP = trimmed
	}
	return writeRememberedDevice(d)
}

// RememberDeviceIdentity binds a verified physical unit's mtd2
// ubiIdentityDigest (64-hex) to its verified hardware Wi-Fi MAC. Multiple units
// can coexist in ByIdentity without overwriting one another.
func RememberDeviceIdentity(identityDigest, mac, ip string) error {
	id := normalizeIdentityDigest(identityDigest)
	mac = normalizeMAC(mac)
	if id == "" || mac == "" {
		return nil
	}
	d := readRememberedDevice()
	if d.ByIdentity == nil {
		d.ByIdentity = make(map[string]string)
	}
	d.ByIdentity[id] = mac
	d.IdentityID = id
	d.MAC = mac
	if trimmed := strings.TrimSpace(ip); trimmed != "" {
		d.IP = trimmed
	}
	return writeRememberedDevice(d)
}

// LookupDeviceMACByIdentity returns the verified Wi-Fi MAC bound to the exact
// mtd2 ubiIdentityDigest. Never falls back to an unverified previous MAC when
// the physical identity digest is empty or unknown.
func LookupDeviceMACByIdentity(identityDigest string) string {
	id := normalizeIdentityDigest(identityDigest)
	if id == "" {
		return ""
	}
	d := readRememberedDevice()
	if d.ByIdentity != nil {
		if mac := normalizeMAC(d.ByIdentity[id]); mac != "" {
			return mac
		}
	}
	if normalizeIdentityDigest(d.IdentityID) == id {
		return normalizeMAC(d.MAC)
	}
	return ""
}

// LastDeviceMAC returns the remembered unit's MAC, or "" when nothing is stored.
func LastDeviceMAC() string {
	d := readRememberedDevice()
	return normalizeMAC(d.MAC)
}

// macPattern is the only shape accepted as a device MAC, so a device_id that
// turns out to be a serial number can never be stored as if it were one.
var (
	macPattern            = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	identityDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func normalizeMAC(mac string) string {
	m := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(mac), "-", ":"))
	if !macPattern.MatchString(m) {
		return ""
	}
	return m
}

func normalizeIdentityDigest(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	if !identityDigestPattern.MatchString(d) {
		return ""
	}
	return d
}
