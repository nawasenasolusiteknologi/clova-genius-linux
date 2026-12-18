package orchestrator

import (
	"testing"

	"clova-xiaozhi-installer/internal/sshflash"
)

func TestValidateJobOptionsRequiresSSIDForFreshInstall(t *testing.T) {
	if err := ValidateJobOptions(JobOptions{Mode: ModeFreshInstall}); err == nil {
		t.Fatalf("expected Fresh Install with empty SSID to be rejected")
	}
	if err := ValidateJobOptions(JobOptions{
		Mode:    ModeFreshInstall,
		UserCfg: sshflash.UserConfig{WiFiSSID: "MyHome24G"},
	}); err != nil {
		t.Fatalf("expected Fresh Install with valid SSID to pass: %v", err)
	}
}
