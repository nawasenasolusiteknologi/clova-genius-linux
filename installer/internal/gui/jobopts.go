package gui

import (
	"path/filepath"
	"strings"

	"clova-xiaozhi-installer/internal/landiscover"
	"clova-xiaozhi-installer/internal/orchestrator"
	"clova-xiaozhi-installer/internal/sshflash"
)

// FormInputs captures the GUI fields read when the operator clicks MULAI PROSES.
type FormInputs struct {
	Mode             orchestrator.OperationMode
	BaseDir          string
	BackupDirInput   string
	WiFiSSID         string
	WiFiPassword     string
	OTAURL           string
	DeviceName       string
	WakeWord         string
	DevicePlaneWSURL string
	EnableSSH        bool
	SSHPublicKey     string
}

// BuildJobOptions translates GUI form fields into orchestrator.JobOptions.
// USB operations never consume any LAN-discovered IP address.
func BuildJobOptions(in FormInputs) orchestrator.JobOptions {
	bakDir := strings.TrimSpace(in.BackupDirInput)
	if bakDir == "" {
		bakDir = filepath.Join(in.BaseDir, "backups")
	}
	return orchestrator.JobOptions{
		Mode:             in.Mode,
		BaseDir:          in.BaseDir,
		BackupDir:        bakDir,
		RestoreBackupDir: bakDir,
		UserCfg: sshflash.UserConfig{
			WiFiSSID:         strings.TrimSpace(in.WiFiSSID),
			WiFiPassword:     in.WiFiPassword,
			OTAURL:           strings.TrimSpace(in.OTAURL),
			DeviceName:       strings.TrimSpace(in.DeviceName),
			WakeWord:         in.WakeWord,
			DevicePlaneWSURL: strings.TrimSpace(in.DevicePlaneWSURL),
			EnableSSH:        in.EnableSSH,
			SSHPublicKey:     in.SSHPublicKey,
		},
	}
}

// SessionLANTarget tracks whether a USB device session is active in this GUI
// instance and its real Wi-Fi MAC (validated from the connected USB device).
type SessionLANTarget struct {
	Active         bool
	MAC            string
	IdentityDigest string
}

// EffectiveTargetMAC returns the MAC address that active-ARP LAN discovery
// should match. When a USB session is active without a known MAC, it returns ""
// rather than leaking a stale remembered MAC from another unit.
func (t SessionLANTarget) EffectiveTargetMAC(rememberedMAC string) string {
	if t.Active {
		return landiscover.NormalizeMAC(t.MAC)
	}
	return landiscover.NormalizeMAC(rememberedMAC)
}

// ResolveLANHost picks a LAN host respecting the USB session target first,
// falling back to general LAN detection only when no USB session is active.
func (t SessionLANTarget) ResolveLANHost(hosts []landiscover.DiscoveredHost, rememberedMAC string) (landiscover.DiscoveredHost, string, bool) {
	if t.Active {
		return landiscover.SelectClovaForTarget(hosts, t.MAC, true)
	}
	return landiscover.SelectClovaForTarget(hosts, rememberedMAC, false)
}
