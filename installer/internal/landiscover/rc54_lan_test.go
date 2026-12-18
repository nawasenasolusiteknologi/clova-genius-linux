package landiscover

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestRC54IdentityBoundDeviceMemoryAndUnitSwitch(t *testing.T) {
	origPathFn := lastDevicePathFunc
	defer func() { lastDevicePathFunc = origPathFn }()

	tmpFile := filepath.Join(t.TempDir(), "last-device.json")
	lastDevicePathFunc = func() (string, error) { return tmpFile, nil }

	id1 := strings.Repeat("a", 64)
	id2 := strings.Repeat("b", 64)
	idUnknown := strings.Repeat("c", 64)
	mac1 := "c0:84:7d:00:00:01"
	mac2 := "d4:12:43:00:00:02"

	// Record unit 2 (e.g. during Restore), then unit 1 (unit switch).
	if err := RememberDeviceIdentity(id2, mac2, ""); err != nil {
		t.Fatalf("RememberDeviceIdentity(unit2): %v", err)
	}
	if err := RememberDeviceIdentity(id1, mac1, "192.168.1.30"); err != nil {
		t.Fatalf("RememberDeviceIdentity(unit1): %v", err)
	}

	// Both physical units remain independently bound by their mtd2 ubiIdentityDigest.
	if got := LookupDeviceMACByIdentity(id2); got != mac2 {
		t.Fatalf("LookupDeviceMACByIdentity(unit2) = %q, want %q", got, mac2)
	}
	if got := LookupDeviceMACByIdentity(id1); got != mac1 {
		t.Fatalf("LookupDeviceMACByIdentity(unit1) = %q, want %q", got, mac1)
	}

	// Unknown or empty identity digest must NEVER fall back to the previous unit's MAC.
	if got := LookupDeviceMACByIdentity(idUnknown); got != "" {
		t.Fatalf("unknown mtd2 identity must not return another unit's MAC, got %q", got)
	}
	if got := LookupDeviceMACByIdentity(""); got != "" {
		t.Fatalf("empty mtd2 identity must return empty, got %q", got)
	}
	if got := LookupDeviceMACByIdentity("not-a-64-hex-digest"); got != "" {
		t.Fatalf("malformed mtd2 identity must return empty, got %q", got)
	}
}

func TestRC54PhysicalAdapterFilteringNoHardcodedSubnet(t *testing.T) {
	physMAC, _ := net.ParseMAC("18:c0:4d:00:00:4f")
	wifiMAC, _ := net.ParseMAC("a4:5e:60:00:00:33")
	wslMAC, _ := net.ParseMAC("00:15:5d:c6:67:e0")
	vmMAC, _ := net.ParseMAC("00:50:56:aa:bb:cc")
	rndisMAC, _ := net.ParseMAC("02:aa:bb:cc:dd:ee")

	// Non-192.168.1 physical LAN subnets must be discovered while virtual/hypervisor/WSL/VPN/RNDIS are excluded.
	candidates := []lanIfaceCandidate{
		{Name: "vEthernet (WSL (Hyper-V firewall))", Flags: net.FlagUp, MAC: wslMAC, Addrs: []net.IP{net.ParseIP("172.26.16.1")}},
		{Name: "VMware Network Adapter VMnet8", Flags: net.FlagUp, MAC: vmMAC, Addrs: []net.IP{net.ParseIP("192.168.133.1")}},
		{Name: "Tailscale", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("100.76.218.11")}},
		{Name: "USB Ethernet/RNDIS Gadget", Flags: net.FlagUp, MAC: rndisMAC, Addrs: []net.IP{net.ParseIP("192.168.77.2")}},
		{Name: "Ethernet", Flags: net.FlagUp, MAC: physMAC, Addrs: []net.IP{net.ParseIP("10.42.0.15")}},
		{Name: "Wi-Fi", Flags: net.FlagUp, MAC: wifiMAC, Addrs: []net.IP{net.ParseIP("172.20.5.9")}},
	}
	got := selectLANPrefixes(candidates)
	want := []string{"10.42.0.", "172.20.5."}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("selectLANPrefixes = %v, want %v (no hardcoded 192.168.1.x and no virtual WSL/VMware/RNDIS)", got, want)
	}

	// Fallback: if ONLY virtual adapters exist (e.g. bridged VM), fall back to non-RNDIS private prefixes.
	onlyVirtual := []lanIfaceCandidate{
		{Name: "vEthernet (External)", Flags: net.FlagUp, MAC: wslMAC, Addrs: []net.IP{net.ParseIP("10.99.8.5")}},
		{Name: "USB RNDIS", Flags: net.FlagUp, MAC: rndisMAC, Addrs: []net.IP{net.ParseIP("192.168.77.2")}},
	}
	fb := selectLANPrefixes(onlyVirtual)
	if len(fb) != 1 || fb[0] != "10.99.8." {
		t.Fatalf("fallback selectLANPrefixes = %v, want [10.99.8.]", fb)
	}
}

func TestRC54SeparatedLANSSHActivationStatus(t *testing.T) {
	closedSSH := DiscoveredHost{IP: "10.20.30.40", MAC: "2a:3b:4c:00:00:7f", IsClova: true, SSHOpen: false}
	repClosed := SummarizeLANHost(closedSSH, "perangkat target USB")
	if !repClosed.LANFound || repClosed.SSHAvailable {
		t.Fatalf("closed SSH must still report LANFound=true, SSHAvailable=false: %+v", repClosed)
	}
	if !strings.Contains(repClosed.LANStatus, "DITEMUKAN") || !strings.Contains(repClosed.SSHStatus, "bukan kegagalan deteksi LAN") || !strings.Contains(repClosed.ActivationStatus, "SSH tertutup") {
		t.Fatalf("unexpected closed-SSH summary: %+v", repClosed)
	}

	openSSH := DiscoveredHost{IP: "10.20.30.41", MAC: "c0:84:7d:00:00:01", IsClova: true, SSHOpen: true}
	repOpen := SummarizeLANHost(openSSH, "perangkat target USB")
	if !repOpen.LANFound || !repOpen.SSHAvailable || !strings.Contains(repOpen.SSHStatus, "TERSEDIA") {
		t.Fatalf("unexpected open-SSH summary: %+v", repOpen)
	}

	absent := SummarizeLANHost(DiscoveredHost{}, "menunggu perangkat target")
	if absent.LANFound || absent.SSHAvailable {
		t.Fatalf("absent host must report LANFound=false: %+v", absent)
	}
}

func TestRC54IPChangeUnitSwitchAndClosedSSH(t *testing.T) {
	origPrefixes := localLANPrefixesFunc
	origARP := resolveSubnetARPFunc
	origSSH := probeSSHPortFunc
	defer func() {
		localLANPrefixesFunc = origPrefixes
		resolveSubnetARPFunc = origARP
		probeSSHPortFunc = origSSH
	}()

	const clova1MAC = "c0:84:7d:00:00:01"
	const clova2MAC = "2a:3b:4c:00:00:7f" // Non-hardcoded OUI

	// Phase 1: Clova #1 on 10.50.0.30 (SSH open), Clova #2 on 10.50.0.31 (SSH closed).
	localLANPrefixesFunc = func() []string { return []string{"10.50.0."} }
	currentARP := map[string]string{
		"10.50.0.30": clova1MAC,
		"10.50.0.31": clova2MAC,
	}
	resolveSubnetARPFunc = func(ctx context.Context, prefixes []string) (map[string]string, error) {
		return currentARP, nil
	}
	probeSSHPortFunc = func(ctx context.Context, ip string) (bool, string) {
		if ip == "10.50.0.30" {
			return true, "SSH-2.0-dropbear_2024.86"
		}
		return false, ""
	}

	hosts, err := ScanLANForTarget(context.Background(), clova2MAC, nil)
	if err != nil {
		t.Fatalf("ScanLANForTarget phase 1 failed: %v", err)
	}
	got, _, ok := SelectClovaForTarget(hosts, clova2MAC, true)
	if !ok || got.IP != "10.50.0.31" || got.SSHOpen {
		t.Fatalf("phase 1: expected Clova #2 at 10.50.0.31 with SSH=false, got %+v ok=%v", got, ok)
	}

	// Phase 2: Clova #2 DHCP lease changes IP to 10.50.0.99 (still SSH closed).
	currentARP = map[string]string{
		"10.50.0.30": clova1MAC,
		"10.50.0.99": clova2MAC,
	}
	hosts2, err := ScanLANForTarget(context.Background(), clova2MAC, nil)
	if err != nil {
		t.Fatalf("ScanLANForTarget phase 2 failed: %v", err)
	}
	got2, _, ok2 := SelectClovaForTarget(hosts2, clova2MAC, true)
	if !ok2 || got2.IP != "10.50.0.99" || got2.SSHOpen {
		t.Fatalf("phase 2 (IP change): expected Clova #2 at 10.50.0.99, got %+v ok=%v", got2, ok2)
	}

	// Phase 3: Unit switch to Clova #1 -> exact match selects 10.50.0.30 (SSH=true).
	hosts3, err := ScanLANForTarget(context.Background(), clova1MAC, nil)
	if err != nil {
		t.Fatalf("ScanLANForTarget phase 3 failed: %v", err)
	}
	got3, _, ok3 := SelectClovaForTarget(hosts3, clova1MAC, true)
	if !ok3 || got3.IP != "10.50.0.30" || !got3.SSHOpen {
		t.Fatalf("phase 3 (unit switch): expected Clova #1 at 10.50.0.30 with SSH=true, got %+v ok=%v", got3, ok3)
	}
}
