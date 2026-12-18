package landiscover

import (
	"strings"
	"testing"
)

func TestParseARPTableWindowsAndLinux(t *testing.T) {
	winARP := `
Interface: 192.168.1.11 --- 0x10
  Internet Address      Physical Address      Type
  192.168.1.1           00-11-22-33-44-55     dynamic
  192.168.1.30          c0-84-7d-11-22-33     dynamic
  192.168.1.45          c0-84-7d-aa-bb-cc     dynamic
`
	m := ParseARPTable(winARP)
	if m["192.168.1.30"] != "c0:84:7d:11:22:33" {
		t.Fatalf("failed to parse Windows ARP entry: %+v", m)
	}
	if m["192.168.1.45"] != "c0:84:7d:aa:bb:cc" {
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
  "device_id": "d4:12:43:11:22:33",
  "client_id": "11111111-2222-4333-8444-555555555555"
}
@@CLOVA_SEC:CFG_JSON@@
{"ota_url":"https://api.tenclass.net/xiaozhi/ota/"}
@@CLOVA_SEC:ID@@
device_id=d4:12:43:11:22:33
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
	if st.Activation.DeviceID != "d4:12:43:11:22:33" {
		t.Fatalf("expected device_id d4:12:43:11:22:33, got %q", st.Activation.DeviceID)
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
