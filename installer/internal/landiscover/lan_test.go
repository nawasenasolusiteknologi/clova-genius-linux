package landiscover

import (
	"context"
	"strings"
	"testing"
)

func TestParseARPTableWindowsAndLinux(t *testing.T) {
	winARP := `
Interface: 192.168.1.11 --- 0x10
  Internet Address      Physical Address      Type
  192.168.1.1           00-11-22-33-44-55     dynamic
  192.168.1.100          c0-84-7d-00-00-33     dynamic
  192.168.1.45          c0-84-7d-00-00-cc     dynamic
`
	m := ParseARPTable(winARP)
	if m["192.168.1.100"] != "c0:84:7d:00:00:33" {
		t.Fatalf("failed to parse Windows ARP entry: %+v", m)
	}
	if m["192.168.1.45"] != "c0:84:7d:00:00:cc" {
		t.Fatalf("failed to parse Clova #2 ARP entry: %+v", m)
	}
}

func TestParseRuntimeStatusWithActivationCode(t *testing.T) {
	// Intentionally includes "=== [SUPERVISOR] ... ===" and "========================================"
	// inside @@CLOVA_SEC:LOG@@ to verify the parser NEVER swallows /tmp/xiaozhi-live.log!
	sample := `@@CLOVA_SEC:DATE@@
Thu Dec 10 06:10:00 UTC 2026
@@CLOVA_SEC:WLAN_IP@@
inet addr:192.168.1.31 Bcast:192.168.1.255 Mask:255.255.255.0
@@CLOVA_SEC:WPA_STATUS@@
ssid=Rumah24G
wpa_state=COMPLETED
ip_address=192.168.1.31
@@CLOVA_SEC:LED@@
R=0 G=200 B=0
@@CLOVA_SEC:ACT_JSON@@
{
  "code": "402876",
  "message": "xiaozhi.me\n402876",
  "device_id": "d4:12:43:00:00:33",
  "client_id": "11111111-2222-4333-8444-555555555555"
}
@@CLOVA_SEC:CFG_JSON@@
{"ota_url":"https://api.tenclass.net/xiaozhi/ota/"}
@@CLOVA_SEC:ID@@
device_id=d4:12:43:00:00:33
client_id=11111111-2222-4333-8444-555555555555
@@CLOVA_SEC:PS@@
 1234 root /usr/local/bin/clova-xiaozhi-v2 -iface wlan0
@@CLOVA_SEC:LOG@@
=== [SUPERVISOR] starting /usr/local/bin/clova-xiaozhi-v2 (06:09:57) ===
========================================
  Clova Xiaozhi Edition v1.0 (Tenclass)
========================================
[TIME] Jam disinkronkan via SNTP time.cloudflare.com:123: 2026-12-10 06:09:58 UTC
[OTA] Perangkat belum teraktivasi! Buka https://xiaozhi.me -> Add Device -> Kode: 402876
`
	st := ParseRuntimeStatus("192.168.1.31", sample)
	if st.Activation.Code != "402876" {
		t.Fatalf("expected activation code 402876, got %q", st.Activation.Code)
	}
	if st.Activation.DeviceID != "d4:12:43:00:00:33" {
		t.Fatalf("expected device_id d4:12:43:00:00:33, got %q", st.Activation.DeviceID)
	}
	if !strings.Contains(st.SNTPStatus, "SNTP time.cloudflare.com") {
		t.Fatalf("unexpected SNTP status: %q", st.SNTPStatus)
	}
	if !strings.Contains(st.RuntimeLogTail, "[OTA] Perangkat belum teraktivasi") {
		t.Fatalf("log tail was swallowed/truncated: %q", st.RuntimeLogTail)
	}
	if !strings.Contains(st.LEDColor, "HIJAU") {
		t.Fatalf("unexpected LED color: %q", st.LEDColor)
	}
}

// The scan must never hardcode an address, and must never switch away from the
// unit the operator has been working on just because another Clova has a lower
// address and also answers on port 22.
func TestSelectClovaPrefersTheRememberedUnitOverAddressOrder(t *testing.T) {
	clova1 := DiscoveredHost{IP: "192.168.1.30", MAC: "c0:84:7d:00:00:01", SSHOpen: true}
	clova2 := DiscoveredHost{IP: "192.168.1.31", MAC: "d4:12:43:00:00:02", SSHOpen: true}
	hosts := []DiscoveredHost{clova1, clova2}

	// Remembering Clova #2 must beat Clova #1's lower address.
	got, why, verified := SelectClova(hosts, "d4:12:43:00:00:02")
	if got.IP != "192.168.1.31" {
		t.Fatalf("expected the remembered unit 192.168.1.31, got %q", got.IP)
	}
	if !strings.Contains(why, "terakhir") {
		t.Fatalf("the reason should name the remembered device, got %q", why)
	}
	if !verified {
		t.Fatalf("a remembered unit that is present is a certain choice, got verified=false")
	}

	// When the target/remembered unit is absent, NEVER auto-select another Clova
	// even if only one Clova (e.g. Clova #1) is present on the LAN.
	if got, why, verified := SelectClova([]DiscoveredHost{clova1}, "d4:12:43:00:00:02"); verified || got.IP != "" || !strings.Contains(why, "menunggu perangkat target") {
		t.Fatalf("must not auto-select another Clova when target is absent: got=%+v verified=%v why=%q", got, verified, why)
	}
	// During an active USB session whose MAC is unknown, NEVER auto-select a single LAN host.
	if got, why, verified := SelectClovaForTarget([]DiscoveredHost{clova1}, "", true); verified || got.IP != "" || !strings.Contains(why, "BELUM DIVERIFIKASI") {
		t.Fatalf("must not auto-select LAN host when USB target MAC is unknown: got=%+v verified=%v why=%q", got, verified, why)
	}
	// During an active USB session with known MAC, match exact target only.
	if got, why, verified := SelectClovaForTarget(hosts, "d4:12:43:00:00:02", true); !verified || got.IP != "192.168.1.31" || !strings.Contains(why, "target USB") {
		t.Fatalf("expected exact USB target match, got=%+v verified=%v why=%q", got, verified, why)
	}

	// A dash-separated MAC is the same device, and case must not matter.
	if got, _, _ := SelectClova(hosts, "D4-12-43-00-00-02"); got.IP != "192.168.1.31" {
		t.Fatalf("expected a normalized MAC match, got %q", got.IP)
	}

	// Without a memory, the first host with SSH open wins; then the first found.
	if got, _, _ := SelectClova([]DiscoveredHost{{IP: "192.168.1.30"}, clova2}, ""); got.IP != "192.168.1.31" {
		t.Fatalf("expected the SSH-open host, got %q", got.IP)
	}
	if got, _, _ := SelectClova([]DiscoveredHost{{IP: "10.0.0.5"}}, ""); got.IP != "10.0.0.5" {
		t.Fatalf("expected fallback to first host, got %q", got.IP)
	}
	if got, _, _ := SelectClova(nil, "d4:12:43:00:00:02"); got.IP != "" {
		t.Fatalf("expected empty pick for no hosts, got %q", got.IP)
	}
}

// Two Clova on one LAN with nothing remembered is a guess, and the caller is
// told so: this is the case that once auto-filled Clova #1's address during the
// post-reboot wait and pointed the next click at the wrong unit.
func TestSelectClovaFlagsAnUnverifiedChoice(t *testing.T) {
	twoHosts := []DiscoveredHost{
		{IP: "192.168.1.30", MAC: "c0:84:7d:00:00:01", SSHOpen: true},
		{IP: "192.168.1.31", MAC: "d4:12:43:00:00:02", SSHOpen: true},
	}
	if _, why, verified := SelectClova(twoHosts, ""); verified || !strings.Contains(why, "BELUM DIVERIFIKASI") {
		t.Fatalf("two hosts with no memory must be reported as unverified, got verified=%v why=%q", verified, why)
	}

	// The remembered unit being off the network is also not a certain choice.
	if _, _, verified := SelectClova(twoHosts, "aa:bb:cc:dd:ee:ff"); verified {
		t.Fatalf("an absent remembered unit must not be reported as certain")
	}

	// One candidate needs no memory to be unambiguous.
	if _, _, verified := SelectClova([]DiscoveredHost{{IP: "192.168.1.31", MAC: "d4:12:43:00:00:02"}}, ""); !verified {
		t.Fatalf("a single candidate is certain, got verified=false")
	}
}

// A serial number must never be stored or matched as if it were a MAC.
func TestRememberedDeviceOnlyAcceptsRealMACs(t *testing.T) {
	if got := normalizeMAC("61533322"); got != "" {
		t.Fatalf("a serial number must not be accepted as a MAC, got %q", got)
	}
	if got := normalizeMAC("d4:12:43:00:00:02"); got != "d4:12:43:00:00:02" {
		t.Fatalf("a real MAC must normalize to itself, got %q", got)
	}
	if got := normalizeMAC("D4-12-43-00-00-02"); got != "d4:12:43:00:00:02" {
		t.Fatalf("dashes and case must normalize, got %q", got)
	}
}

func TestActivationStatusTextTellsTheUserWhatToDo(t *testing.T) {
	cases := []struct {
		st   RuntimeStatus
		want string
	}{
		{RuntimeStatus{Activated: true, ActivationKnown: true}, "SUDAH teraktivasi"},
		{RuntimeStatus{ActivationKnown: true}, "BELUM teraktivasi"},
		{RuntimeStatus{}, "belum bisa dipastikan"},
	}
	for _, c := range cases {
		if got := c.st.ActivationStatusText(); !strings.Contains(got, c.want) {
			t.Errorf("ActivationStatusText() = %q, want it to contain %q", got, c.want)
		}
	}
}

// TestScanLANForTargetActiveARPWithoutSSHOrHardcodedOUI verifies that active ARP
// resolves a known target MAC even when SSH port 22 is closed, Genius is absent,
// and the MAC OUI is outside hardcoded Clova prefixes (c0:84:7d / d4:12:43).
func TestScanLANForTargetActiveARPWithoutSSHOrHardcodedOUI(t *testing.T) {
	origPrefixes := localLANPrefixesFunc
	origARP := resolveSubnetARPFunc
	origSSH := probeSSHPortFunc
	defer func() {
		localLANPrefixesFunc = origPrefixes
		resolveSubnetARPFunc = origARP
		probeSSHPortFunc = origSSH
	}()

	const targetMAC = "2a:3b:4c:00:00:7f"
	const otherClovaMAC = "c0:84:7d:00:00:22"
	localLANPrefixesFunc = func() []string { return []string{"192.168.1."} }
	resolveSubnetARPFunc = func(ctx context.Context, prefixes []string) (map[string]string, error) {
		return map[string]string{
			"192.168.1.30": otherClovaMAC,
			"192.168.1.44": targetMAC,
		}, nil
	}
	probeSSHPortFunc = func(ctx context.Context, ip string) (bool, string) {
		// Simulate SSH port 22 completely closed on every host.
		return false, ""
	}

	hosts, err := ScanLANForTarget(context.Background(), targetMAC, nil)
	if err != nil {
		t.Fatalf("ScanLANForTarget failed: %v", err)
	}
	got, why, verified := SelectClovaForTarget(hosts, targetMAC, true)
	if !verified || got.IP != "192.168.1.44" || got.MAC != targetMAC || got.SSHOpen {
		t.Fatalf("expected active-ARP target match without SSH or hardcoded OUI, got=%+v verified=%v why=%q hosts=%+v", got, verified, why, hosts)
	}

	// If target MAC is NOT present in ARP, never auto-select the other Clova.
	resolveSubnetARPFunc = func(ctx context.Context, prefixes []string) (map[string]string, error) {
		return map[string]string{"192.168.1.30": otherClovaMAC}, nil
	}
	hostsAbsent, err := ScanLANForTarget(context.Background(), targetMAC, nil)
	if err != nil {
		t.Fatalf("ScanLANForTarget (absent) failed: %v", err)
	}
	if pick, _, ok := SelectClovaForTarget(hostsAbsent, targetMAC, true); ok || pick.IP != "" {
		t.Fatalf("must not auto-select another Clova when target MAC is absent: pick=%+v ok=%v", pick, ok)
	}

	// If target MAC is unknown during active USB session, never auto-select another Clova.
	hostsUnknown, err := ScanLANForTarget(context.Background(), "", nil)
	if err != nil {
		t.Fatalf("ScanLANForTarget (unknown) failed: %v", err)
	}
	if pick, _, ok := SelectClovaForTarget(hostsUnknown, "", true); ok || pick.IP != "" {
		t.Fatalf("must not auto-select another Clova when USB target MAC is unknown: pick=%+v ok=%v", pick, ok)
	}
}
