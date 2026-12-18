package usb

import (
	"errors"
	"strings"
	"testing"
)

func TestDiagnoseBootModeCoversEveryCondition(t *testing.T) {
	cases := []struct {
		name string
		det  DetectedDevice
		err  error
		want BootCondition
	}{
		{"belum dicolok", DetectedDevice{State: StateDisconnected}, nil, CondNotDetected},
		{"mode normal/ADB", DetectedDevice{State: StateLegacyOrADB}, nil, CondNotDetected},
		{"boot mode, driver belum pasang", DetectedDevice{State: StateUBootNeedsDriver}, nil, CondDriverMissing},
		{"boot mode, driver sedang init", DetectedDevice{State: StateUBootInitializing}, nil, CondBootModeDetected},
		{"siap (U-Boot)", DetectedDevice{State: StateUBootReady}, nil, CondReady},
		{"siap (RAM Linux)", DetectedDevice{State: StateRAMLinuxRNDIS}, nil, CondReady},
		{"transfer gagal", DetectedDevice{State: StateUBootReady}, errors.New("BulkWrite timeout"), CondCommFailed},
	}
	for _, tc := range cases {
		got, guidance := DiagnoseBootMode(tc.det, tc.err)
		if got != tc.want {
			t.Errorf("%s: condition = %v, want %v", tc.name, got, tc.want)
		}
		if strings.TrimSpace(guidance) == "" {
			t.Errorf("%s: guidance is empty", tc.name)
		}
	}
}

func TestDiagnoseBootModeGuidanceMentionsTheCheckForThatCondition(t *testing.T) {
	checks := []struct {
		det     DetectedDevice
		err     error
		keyword string
	}{
		{DetectedDevice{State: StateUBootNeedsDriver}, nil, "Install Driver WinUSB"},
		{DetectedDevice{State: StateDisconnected}, nil, "Boot Mode"},
		{DetectedDevice{State: StateUBootReady}, errors.New("timeout"), "kabel"},
	}
	for _, c := range checks {
		_, guidance := DiagnoseBootMode(c.det, c.err)
		if !strings.Contains(guidance, c.keyword) {
			t.Errorf("guidance for %v missing %q: %s", c.det.State, c.keyword, guidance)
		}
	}
}
