package gui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"clova-xiaozhi-installer/internal/landiscover"
)

// TestGUILANScanThenStatusCheckWithClosedSSHNeverDialsSSH exercises the exact
// RC5.4 user scenario:
//  1. "Deteksi Clova di LAN" finds Clova #2 (192.168.1.31) with SSH closed and
//     auto-fills IP + caches KnownLANHost.
//  2. Operator clicks "Cek Status & Aktivasi" while IP is already 192.168.1.31.
//  3. GUI stops strictly BEFORE SSH dial (0 ProbeSSH, 0 InspectSSH), shows an
//     informative popup (DoneErr == nil, QuietDone == true), preserves IP
//     192.168.1.31, and reports activation status as SSH disabled.
func TestGUILANScanThenStatusCheckWithClosedSSHNeverDialsSSH(t *testing.T) {
	clova1 := landiscover.DiscoveredHost{IP: "192.168.1.30", MAC: "c0:84:7d:00:00:01", IsClova: true, SSHOpen: true, Note: "Clova ON+ (Dropbear SSH)"}
	clova2 := landiscover.DiscoveredHost{IP: "192.168.1.31", MAC: "d4:12:43:00:00:02", IsClova: true, SSHOpen: false, Note: "Perangkat target via ARP aktif (SSH tertutup)"}
	target := SessionLANTarget{Active: true, MAC: clova2.MAC}

	// Step 1: Deteksi Clova di LAN
	scanOut := BuildLANScanOutcome([]landiscover.DiscoveredHost{clova1, clova2}, target, "")
	if scanOut.SetLANIP != clova2.IP {
		t.Fatalf("Deteksi LAN must fill Clova #2 IP %s, got %q", clova2.IP, scanOut.SetLANIP)
	}
	if scanOut.UpdatedKnownHost == nil || !scanOut.UpdatedKnownHost.Valid || scanOut.UpdatedKnownHost.Host.SSHOpen {
		t.Fatalf("Deteksi LAN must cache KnownLANHost with SSHOpen=false, got %+v", scanOut.UpdatedKnownHost)
	}
	if scanOut.SetActStat != ActivationStatusSSHDisabled {
		t.Fatalf("Deteksi LAN SetActStat = %q, want %q", scanOut.SetActStat, ActivationStatusSSHDisabled)
	}

	// Step 2: Operator clicks "Cek Status & Aktivasi" with edtLANIP already filled
	var scanCalled, probeCalled, inspectCalled int
	deps := LANStatusCheckDeps{
		ScanLAN: func(ctx context.Context, targetMAC string, logFn func(string)) ([]landiscover.DiscoveredHost, error) {
			scanCalled++
			return nil, errors.New("unexpected rescan")
		},
		ProbeSSH: func(ctx context.Context, ip string) (bool, string) {
			probeCalled++
			return false, ""
		},
		ResolveHostMAC: func(ctx context.Context, ip string) (string, bool) {
			return clova2.MAC, true
		},
		InspectSSH: func(ip, keyPath string) (*landiscover.RuntimeStatus, error) {
			inspectCalled++
			return nil, errors.New("SSH dial must NEVER be called when SSH is known closed")
		},
	}

	out := RunLANStatusCheck(context.Background(), LANStatusCheckInput{
		IP:        scanOut.SetLANIP,
		KeyPath:   `C:\Users\Example\.ssh\id_ed25519`,
		Target:    target,
		KnownHost: *scanOut.UpdatedKnownHost,
	}, deps)

	if inspectCalled != 0 || probeCalled != 0 || scanCalled != 0 {
		t.Fatalf("expected 0 SSH/scan calls when SSH already known closed; got scan=%d probe=%d inspect=%d", scanCalled, probeCalled, inspectCalled)
	}
	if out.DoneErr != nil {
		t.Fatalf("closed SSH must NOT mark process as failed (Proses Gagal), got DoneErr=%v", out.DoneErr)
	}
	if !out.QuietDone {
		t.Fatalf("expected QuietDone=true so no error/generic completion popup overrides informative popup")
	}
	if out.SetLANIP != clova2.IP {
		t.Fatalf("target IP must be preserved as %s, got %q", clova2.IP, out.SetLANIP)
	}
	if out.SetActStat != ActivationStatusSSHDisabled {
		t.Fatalf("activation status = %q, want %q", out.SetActStat, ActivationStatusSSHDisabled)
	}
	if out.InfoTitle == "" || !strings.Contains(out.InfoBody, ActivationStatusSSHDisabled) || !strings.Contains(out.InfoBody, clova2.IP) {
		t.Fatalf("expected informative popup naming IP and SSH-disabled status; title=%q body=%q", out.InfoTitle, out.InfoBody)
	}
}

// TestGUIStatusCheckDirectlyWithEmptyIPAndClosedSSH verifies clicking "Cek Status
// & Aktivasi" directly (without clicking "Deteksi Clova di LAN" first) when
// Clova #2 has SSH closed stops before SSH dial and keeps IP without failure.
func TestGUIStatusCheckDirectlyWithEmptyIPAndClosedSSH(t *testing.T) {
	clova2 := landiscover.DiscoveredHost{IP: "192.168.1.31", MAC: "d4:12:43:00:00:02", IsClova: true, SSHOpen: false}
	var inspectCalled int
	out := RunLANStatusCheck(context.Background(), LANStatusCheckInput{
		IP:     "",
		Target: SessionLANTarget{Active: true, MAC: clova2.MAC},
	}, LANStatusCheckDeps{
		ScanLAN: func(ctx context.Context, targetMAC string, logFn func(string)) ([]landiscover.DiscoveredHost, error) {
			return []landiscover.DiscoveredHost{clova2}, nil
		},
		InspectSSH: func(ip, keyPath string) (*landiscover.RuntimeStatus, error) {
			inspectCalled++
			return nil, errors.New("must not dial SSH")
		},
		LastDeviceMAC: func() string { return "" },
	})

	if inspectCalled != 0 {
		t.Fatalf("InspectSSH must not be called when scan reports SSHOpen=false (called %d times)", inspectCalled)
	}
	if out.DoneErr != nil || !out.QuietDone {
		t.Fatalf("expected informative non-error completion, got DoneErr=%v QuietDone=%v", out.DoneErr, out.QuietDone)
	}
	if out.SetLANIP != clova2.IP || out.SetActStat != ActivationStatusSSHDisabled {
		t.Fatalf("got SetLANIP=%q SetActStat=%q", out.SetLANIP, out.SetActStat)
	}
	if out.UpdatedKnownHost == nil || out.UpdatedKnownHost.Host.SSHOpen {
		t.Fatalf("KnownLANHost must be cached with SSHOpen=false: %+v", out.UpdatedKnownHost)
	}
}

// TestGUIStatusCheckHandlesSSHClosingAfterInitialDiscovery verifies that when
// SSH was initially open (SSHOpen=true) during LAN discovery and subsequently
// became closed while the unit remained on LAN, the GUI preflight catches it
// BEFORE SSH dial, updates KnownLANHost to SSHOpen=false, preserves the IP,
// shows an informative popup, and never triggers "Proses Gagal".
func TestGUIStatusCheckHandlesSSHClosingAfterInitialDiscovery(t *testing.T) {
	clova := landiscover.DiscoveredHost{IP: "192.168.1.30", MAC: "c0:84:7d:00:00:01", IsClova: true, SSHOpen: true}
	known := KnownLANHost{Valid: true, Host: clova, Reason: "perangkat target USB"}

	var probeCalled, arpCalled, inspectCalled int
	out := RunLANStatusCheck(context.Background(), LANStatusCheckInput{
		IP:        clova.IP,
		KeyPath:   `C:\Users\Example\.ssh\id_ed25519`,
		Target:    SessionLANTarget{Active: true, MAC: clova.MAC},
		KnownHost: known,
	}, LANStatusCheckDeps{
		ProbeSSH: func(ctx context.Context, ip string) (bool, string) {
			probeCalled++
			return false, ""
		},
		ResolveHostMAC: func(ctx context.Context, ip string) (string, bool) {
			arpCalled++
			return clova.MAC, true
		},
		InspectSSH: func(ip, keyPath string) (*landiscover.RuntimeStatus, error) {
			inspectCalled++
			return nil, errors.New("must stop before SSH dial")
		},
	})

	if probeCalled != 1 || arpCalled != 1 || inspectCalled != 0 {
		t.Fatalf("expected preflight probe=1 arp=1 inspect=0; got probe=%d arp=%d inspect=%d", probeCalled, arpCalled, inspectCalled)
	}
	if out.DoneErr != nil || !out.QuietDone {
		t.Fatalf("SSH becoming closed must NOT mark process as failed: DoneErr=%v QuietDone=%v", out.DoneErr, out.QuietDone)
	}
	if out.SetLANIP != clova.IP || out.SetActStat != ActivationStatusSSHDisabled {
		t.Fatalf("got SetLANIP=%q SetActStat=%q", out.SetLANIP, out.SetActStat)
	}
	if !strings.Contains(out.InfoBody, "menjadi tertutup") {
		t.Fatalf("informative popup should mention SSH closed after initial check: %q", out.InfoBody)
	}
	if out.UpdatedKnownHost == nil || out.UpdatedKnownHost.Host.SSHOpen {
		t.Fatalf("KnownLANHost must be updated to SSHOpen=false: %+v", out.UpdatedKnownHost)
	}
}

// TestGUIStatusCheckHandlesSSHClosingMidDialRace verifies that even if SSH
// closes in the millisecond between preflight probe and InspectSSH dial while
// the device remains alive on LAN, the GUI still returns an informative non-error
// outcome and preserves the target IP.
func TestGUIStatusCheckHandlesSSHClosingMidDialRace(t *testing.T) {
	clova := landiscover.DiscoveredHost{IP: "192.168.1.30", MAC: "c0:84:7d:00:00:01", IsClova: true, SSHOpen: true}
	known := KnownLANHost{Valid: true, Host: clova, Reason: "perangkat target USB"}

	probeCalls := 0
	out := RunLANStatusCheck(context.Background(), LANStatusCheckInput{
		IP:        clova.IP,
		KeyPath:   `C:\Users\Example\.ssh\id_ed25519`,
		Target:    SessionLANTarget{Active: true, MAC: clova.MAC},
		KnownHost: known,
	}, LANStatusCheckDeps{
		ProbeSSH: func(ctx context.Context, ip string) (bool, string) {
			probeCalls++
			return probeCalls == 1, ""
		},
		ResolveHostMAC: func(ctx context.Context, ip string) (string, bool) {
			return clova.MAC, true
		},
		InspectSSH: func(ip, keyPath string) (*landiscover.RuntimeStatus, error) {
			return nil, errors.New("dial tcp 192.168.1.30:22: connectex: connection refused")
		},
	})

	if probeCalls != 2 {
		t.Fatalf("expected 2 SSH probes (preflight + post-error recheck), got %d", probeCalls)
	}
	if out.DoneErr != nil || !out.QuietDone {
		t.Fatalf("mid-dial SSH closure must degrade to informative popup, not failure: DoneErr=%v QuietDone=%v", out.DoneErr, out.QuietDone)
	}
	if out.SetLANIP != clova.IP || out.SetActStat != ActivationStatusSSHDisabled {
		t.Fatalf("got SetLANIP=%q SetActStat=%q", out.SetLANIP, out.SetActStat)
	}
	if out.UpdatedKnownHost == nil || out.UpdatedKnownHost.Host.SSHOpen {
		t.Fatalf("KnownLANHost must be updated to SSHOpen=false: %+v", out.UpdatedKnownHost)
	}
}

// TestGUIStatusCheckManualIPWithClosedSSHAndActiveARP verifies that even when
// the operator types an IP manually (no prior LAN scan cache), an alive LAN
// host with SSH closed stops before SSH dial and shows an informative popup.
func TestGUIStatusCheckManualIPWithClosedSSHAndActiveARP(t *testing.T) {
	var inspectCalled int
	out := RunLANStatusCheck(context.Background(), LANStatusCheckInput{
		IP:      "192.168.1.31",
		KeyPath: "",
	}, LANStatusCheckDeps{
		ProbeSSH: func(ctx context.Context, ip string) (bool, string) {
			return false, ""
		},
		ResolveHostMAC: func(ctx context.Context, ip string) (string, bool) {
			return "d4:12:43:00:00:02", true
		},
		InspectSSH: func(ip, keyPath string) (*landiscover.RuntimeStatus, error) {
			inspectCalled++
			return nil, errors.New("must not dial SSH")
		},
	})

	if inspectCalled != 0 || out.DoneErr != nil || !out.QuietDone || out.SetLANIP != "192.168.1.31" || out.SetActStat != ActivationStatusSSHDisabled {
		t.Fatalf("manual IP with closed SSH failed expectations: inspect=%d out=%+v", inspectCalled, out)
	}
}

// TestGUIStatusCheckSSHOpenSuccessAndAuthErrorStillWork ensures normal SSH
// inspection still succeeds when SSH IS open, and genuine SSH key/auth errors
// still surface as errors while preserving the target IP.
func TestGUIStatusCheckSSHOpenSuccessAndAuthErrorStillWork(t *testing.T) {
	clova := landiscover.DiscoveredHost{IP: "192.168.1.30", MAC: "c0:84:7d:00:00:01", IsClova: true, SSHOpen: true}
	known := KnownLANHost{Valid: true, Host: clova, Reason: "perangkat target USB"}

	var rememberedMAC, rememberedIP string
	okOut := RunLANStatusCheck(context.Background(), LANStatusCheckInput{
		IP:        clova.IP,
		KeyPath:   `C:\Users\Example\.ssh\id_ed25519`,
		Target:    SessionLANTarget{Active: true, MAC: clova.MAC},
		KnownHost: known,
	}, LANStatusCheckDeps{
		ProbeSSH: func(ctx context.Context, ip string) (bool, string) { return true, "SSH-2.0-dropbear" },
		InspectSSH: func(ip, keyPath string) (*landiscover.RuntimeStatus, error) {
			return &landiscover.RuntimeStatus{
				IP:              ip,
				Activated:       true,
				ActivationKnown: true,
				Activation:      landiscover.ActivationInfo{DeviceID: clova.MAC, ClientID: "uuid-1"},
			}, nil
		},
		RememberDevice: func(mac, ip string) error {
			rememberedMAC, rememberedIP = mac, ip
			return nil
		},
		LastDeviceMAC: func() string { return clova.MAC },
	})
	if okOut.DoneErr != nil || !okOut.QuietDone || okOut.SetLANIP != clova.IP || rememberedMAC != clova.MAC || rememberedIP != clova.IP {
		t.Fatalf("SSH open success path broken: out=%+v rem=%s/%s", okOut, rememberedMAC, rememberedIP)
	}

	errOut := RunLANStatusCheck(context.Background(), LANStatusCheckInput{
		IP:        clova.IP,
		KeyPath:   `C:\Users\Example\.ssh\wrong_key`,
		Target:    SessionLANTarget{Active: true, MAC: clova.MAC},
		KnownHost: known,
	}, LANStatusCheckDeps{
		ProbeSSH: func(ctx context.Context, ip string) (bool, string) { return true, "SSH-2.0-dropbear" },
		InspectSSH: func(ip, keyPath string) (*landiscover.RuntimeStatus, error) {
			return nil, errors.New("ssh: unable to authenticate")
		},
	})
	if errOut.DoneErr == nil || errOut.SetLANIP != clova.IP {
		t.Fatalf("auth error while SSH is open must report DoneErr and keep IP: out=%+v", errOut)
	}
}
