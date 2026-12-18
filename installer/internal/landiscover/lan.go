package landiscover

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type DiscoveredHost struct {
	IP        string
	MAC       string
	SSHBanner string
	IsClova   bool
	SSHOpen   bool
	Note      string
}

type ActivationInfo struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	DeviceID string `json:"device_id"`
	ClientID string `json:"client_id"`
}

type RuntimeStatus struct {
	IP             string
	WiFiState      string
	WiFiIP         string
	SystemDateUTC  string
	SNTPStatus     string
	OTAStatus      string
	OTAURL         string
	LiveOTACheck   string
	Activation     ActivationInfo
	LEDColor       string
	Processes      string
	FilesSummary   string
	RuntimeLogTail string
}

func isClovaMAC(mac string) bool {
	m := strings.ToLower(strings.TrimSpace(mac))
	return strings.HasPrefix(m, "c0:84:7d:") || strings.HasPrefix(m, "d4:12:43:")
}

// LocalLANPrefixes returns private /24 IPv4 prefixes (e.g. "192.168.1.") excluding USB RNDIS 192.168.77.x.
func LocalLANPrefixes() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			// Skip USB RNDIS point-to-point installer link and link-local 169.254.x.x
			if v4[0] == 192 && v4[1] == 168 && v4[2] == 77 {
				continue
			}
			if v4[0] == 169 && v4[1] == 254 {
				continue
			}
			if !v4.IsPrivate() {
				continue
			}
			pref := fmt.Sprintf("%d.%d.%d.", v4[0], v4[1], v4[2])
			if !seen[pref] {
				seen[pref] = true
				out = append(out, pref)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ParseARPTable extracts IP -> normalized lowercase colon-separated MAC from Windows/Linux `arp -a`.
func ParseARPTable(arpOutput string) map[string]string {
	res := make(map[string]string)
	re := regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})`)
	sc := bufio.NewScanner(strings.NewReader(arpOutput))
	for sc.Scan() {
		line := sc.Text()
		m := re.FindStringSubmatch(line)
		if len(m) == 3 {
			ip := m[1]
			mac := strings.ToLower(strings.ReplaceAll(m[2], "-", ":"))
			res[ip] = mac
		}
	}
	return res
}

func readSystemARP() map[string]string {
	cmd := exec.Command("arp", "-a")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return map[string]string{}
	}
	return ParseARPTable(string(out))
}

// ScanLANForClova scans local /24 LAN subnet(s) concurrently for Dropbear SSH (Clova ON+)
// and cross-references ARP MACs (OUI c0:84:7d = LINE/Ampak Clova ON+).
func ScanLANForClova(ctx context.Context, logFn func(string)) ([]DiscoveredHost, error) {
	prefixes := LocalLANPrefixes()
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("tidak ditemukan antarmuka jaringan LAN IPv4 aktif pada PC ini")
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[LAN] Memindai subnet LAN: %s (port 22 Dropbear & tabel ARP)...", strings.Join(prefixes, ", ")))
	}

	type target struct{ ip string }
	jobs := make(chan target, 256)
	var mu sync.Mutex
	found := make(map[string]DiscoveredHost)

	var wg sync.WaitGroup
	workers := 64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				d := net.Dialer{Timeout: 650 * time.Millisecond}
				conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(j.ip, "22"))
				if err != nil {
					continue
				}
				_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
				buf := make([]byte, 128)
				n, _ := conn.Read(buf)
				_ = conn.Close()
				banner := strings.TrimSpace(string(bytes.Split(buf[:n], []byte{'\n'})[0]))
				isClova := strings.Contains(strings.ToLower(banner), "dropbear")
				note := "SSH lain"
				if isClova {
					note = "Clova ON+ (Dropbear SSH)"
				}
				mu.Lock()
				found[j.ip] = DiscoveredHost{
					IP:        j.ip,
					SSHBanner: banner,
					IsClova:   isClova,
					SSHOpen:   true,
					Note:      note,
				}
				mu.Unlock()
			}
		}()
	}

	for _, pref := range prefixes {
		for i := 1; i <= 254; i++ {
			select {
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				return nil, ctx.Err()
			case jobs <- target{ip: fmt.Sprintf("%s%d", pref, i)}:
			}
		}
	}
	close(jobs)
	wg.Wait()

	// Cross-reference ARP table to attach MACs and catch Clova MAC OUIs even when SSH is OFF
	arpMap := readSystemARP()
	for ip, h := range found {
		if mac, ok := arpMap[ip]; ok {
			h.MAC = mac
			if isClovaMAC(mac) {
				h.IsClova = true
				h.Note = "Clova ON+ (Dropbear SSH + MAC Clova)"
			}
			found[ip] = h
		}
	}
	for ip, mac := range arpMap {
		if !isClovaMAC(mac) {
			continue
		}
		if _, exists := found[ip]; !exists {
			found[ip] = DiscoveredHost{
				IP:      ip,
				MAC:     mac,
				IsClova: true,
				SSHOpen: false,
				Note:    "Clova ON+ terdeteksi via MAC (SSH port 22 tertutup/nonaktif)",
			}
		}
	}

	var list []DiscoveredHost
	for _, h := range found {
		if h.IsClova {
			list = append(list, h)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].IP < list[j].IP })
	return list, nil
}

// DefaultSSHPrivateKeyPath returns a sensible default SSH private key path on Windows/Linux (if it exists).
func DefaultSSHPrivateKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	for _, name := range []string{"id_ed25519", "id_rsa", "id_ecdsa"} {
		p := filepath.Join(home, ".ssh", name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(home, ".ssh", "id_ed25519")
	}
	return ""
}

// InspectClovaOverSSH connects to a Clova ON+ on LAN using the user's authorized SSH private key
// and retrieves IP, Wi-Fi state, SNTP/clock, OTA & 6-digit activation code, LED color, and runtime logs.
func InspectClovaOverSSH(ip, privateKeyPath string) (*RuntimeStatus, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil, fmt.Errorf("IP Clova LAN kosong — klik 'Deteksi Clova di LAN' atau isi IP Clova terlebih dahulu")
	}
	keyPath := strings.TrimSpace(privateKeyPath)
	if keyPath == "" {
		return nil, fmt.Errorf("file SSH private key (mis. id_ed25519) belum dipilih")
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("gagal membaca SSH private key (%s): %w", keyPath, err)
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("gagal mem-parse SSH private key (%s — pastikan bukan file .pub dan tidak ber-passphrase): %w", keyPath, err)
	}

	cfg := &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         8 * time.Second,
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(ip, "22"), cfg)
	if err != nil {
		return nil, fmt.Errorf("gagal SSH ke root@%s:22 (pastikan SSH maintenance aktif & key cocok): %w", ip, err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	cmd := `
echo "@@CLOVA_SEC:DATE@@"
date -u
echo "@@CLOVA_SEC:WLAN_IP@@"
ifconfig wlan0 2>/dev/null | grep "inet addr:" || ip -4 addr show dev wlan0 2>/dev/null | grep "inet " || echo "NO_IP"
echo "@@CLOVA_SEC:WPA_STATUS@@"
wpa_cli -i wlan0 status 2>/dev/null | grep -E "^(ssid|wpa_state|ip_address)=" || echo "WPA_UNKNOWN"
echo "@@CLOVA_SEC:LED@@"
echo "R=$(cat /sys/class/leds/led0/brightness 2>/dev/null) G=$(cat /sys/class/leds/led1/brightness 2>/dev/null) B=$(cat /sys/class/leds/led2/brightness 2>/dev/null)"
echo "@@CLOVA_SEC:ACT_JSON@@"
cat /tmp/xiaozhi-activation.json 2>/dev/null || true
echo ""
echo "@@CLOVA_SEC:CFG_JSON@@"
cat /etc/xiaozhi/config.json 2>/dev/null || true
echo ""
echo "@@CLOVA_SEC:ID@@"
DEV_ID=$(cat /etc/xiaozhi/device_id 2>/dev/null | tr -d '\r\n ')
[ -z "$DEV_ID" ] && DEV_ID=$(cat /sys/class/net/wlan0/address 2>/dev/null | tr -d '\r\n ')
[ -z "$DEV_ID" ] && DEV_ID=$(ifconfig wlan0 2>/dev/null | awk '/HWaddr/{print tolower($5)}' | tr -d '\r\n ')
CLI_ID=$(cat /etc/xiaozhi/client-id 2>/dev/null | tr -d '\r\n ')
[ -z "$CLI_ID" ] && CLI_ID=$(cat /etc/xiaozhi-client-id 2>/dev/null | tr -d '\r\n ')
echo "device_id=$DEV_ID"
echo "client_id=$CLI_ID"
echo "@@CLOVA_SEC:FILES@@"
ls -la /tmp/xiaozhi* /tmp/kws* /etc/xiaozhi 2>/dev/null || true
echo "@@CLOVA_SEC:PS@@"
ps | grep -E "clova-xiaozhi|xiaozhi-clova|kws_stdin|wpa_supplicant|S99xiaozhi" | grep -v grep || true
echo "@@CLOVA_SEC:LOG@@"
tail -n 60 /tmp/xiaozhi-live.log 2>/dev/null || echo "(belum ada /tmp/xiaozhi-live.log)"
`
	if err := sess.Run(cmd); err != nil && stdout.Len() == 0 {
		return nil, fmt.Errorf("perintah diagnostik SSH gagal: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}

	st := ParseRuntimeStatus(ip, stdout.String())

	// Live OTA activation check using Clova's exact Device-Id & Client-Id so activation never depends on speaker audio!
	if st.Activation.DeviceID != "" && st.Activation.ClientID != "" {
		otaURL := st.OTAURL
		if otaURL == "" {
			otaURL = "https://api.tenclass.net/xiaozhi/ota/"
		}
		if code, msg, oerr := QueryTenclassOTA(otaURL, st.Activation.DeviceID, st.Activation.ClientID); oerr == nil {
			if code != "" {
				st.Activation.Code = code
				st.Activation.Message = msg
				st.LiveOTACheck = fmt.Sprintf("Belum teraktivasi — Kode 6-digit: %s", code)
			} else {
				st.LiveOTACheck = "TERAKTIVASI di server Xiaozhi"
			}
		} else {
			st.LiveOTACheck = fmt.Sprintf("Cek OTA langsung gagal: %v", oerr)
		}
	}
	return st, nil
}

// QueryTenclassOTA queries the Xiaozhi/Tenclass OTA endpoint with Clova's exact Device-Id & Client-Id
// to retrieve a pending 6-digit activation code or confirm active registration.
func QueryTenclassOTA(otaURL, deviceID, clientID string) (string, string, error) {
	devID := strings.ToLower(strings.TrimSpace(deviceID))
	cliID := strings.TrimSpace(clientID)
	serial := "CLOVA-" + strings.ToUpper(strings.ReplaceAll(devID, ":", ""))
	payload := map[string]any{
		"version":         2,
		"mac_address":     devID,
		"uuid":            cliID,
		"serial_number":   serial,
		"chip_model_name": "a113x",
		"application": map[string]any{
			"name":    "clova-on",
			"version": "1.6.0",
		},
		"board": map[string]any{
			"type": "clova-on",
			"name": "clova-on",
			"mac":  devID,
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", otaURL, bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Device-Id", devID)
	req.Header.Set("Client-Id", cliID)
	req.Header.Set("Serial-Number", serial)
	req.Header.Set("User-Agent", "clova-on-a113x/1.6.0")
	req.Header.Set("Activation-Version", "1")

	cli := &http.Client{Timeout: 15 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("OTA HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Activation struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"activation"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", "", err
	}
	return strings.TrimSpace(parsed.Activation.Code), strings.TrimSpace(parsed.Activation.Message), nil
}

// ParseRuntimeStatus parses the structured diagnostic output returned by Clova over SSH.
// Uses unique @@CLOVA_SEC:...@@ delimiters so "===" banners inside /tmp/xiaozhi-live.log never truncate log parsing!
func ParseRuntimeStatus(ip, raw string) *RuntimeStatus {
	st := &RuntimeStatus{IP: ip, OTAURL: "https://api.tenclass.net/xiaozhi/ota/"}
	sections := map[string][]string{}
	cur := ""
	inLog := false
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if !inLog && strings.HasPrefix(trim, "@@CLOVA_SEC:") && strings.HasSuffix(trim, "@@") {
			cur = trim
			if cur == "@@CLOVA_SEC:LOG@@" {
				inLog = true
			}
			continue
		}
		sections[cur] = append(sections[cur], line)
	}

	st.SystemDateUTC = strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:DATE@@"], " "))
	st.WiFiIP = strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:WLAN_IP@@"], " "))
	st.WiFiState = strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:WPA_STATUS@@"], " | "))
	st.Processes = strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:PS@@"], "\n"))
	st.FilesSummary = strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:FILES@@"], "\n"))
	st.RuntimeLogTail = strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:LOG@@"], "\n"))

	// Decode LED RGB into human-readable color
	ledRaw := strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:LED@@"], " "))
	st.LEDColor = decodeLEDColor(ledRaw)

	// Parse ota_url from config.json if customized
	cfgJSON := strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:CFG_JSON@@"], "\n"))
	if strings.HasPrefix(cfgJSON, "{") {
		var cfg struct {
			OTAURL string `json:"ota_url"`
		}
		if json.Unmarshal([]byte(cfgJSON), &cfg) == nil && strings.TrimSpace(cfg.OTAURL) != "" {
			st.OTAURL = strings.TrimSpace(cfg.OTAURL)
		}
	}

	// Parse device_id / client_id fallback
	for _, l := range sections["@@CLOVA_SEC:ID@@"] {
		if strings.HasPrefix(l, "device_id=") {
			st.Activation.DeviceID = strings.TrimSpace(strings.TrimPrefix(l, "device_id="))
		} else if strings.HasPrefix(l, "client_id=") {
			st.Activation.ClientID = strings.TrimSpace(strings.TrimPrefix(l, "client_id="))
		}
	}

	// Parse /tmp/xiaozhi-activation.json if present
	actJSON := strings.TrimSpace(strings.Join(sections["@@CLOVA_SEC:ACT_JSON@@"], "\n"))
	if strings.HasPrefix(actJSON, "{") {
		var parsed ActivationInfo
		if json.Unmarshal([]byte(actJSON), &parsed) == nil {
			if parsed.Code != "" {
				st.Activation.Code = parsed.Code
			}
			if parsed.Message != "" {
				st.Activation.Message = parsed.Message
			}
			if parsed.DeviceID != "" {
				st.Activation.DeviceID = parsed.DeviceID
			}
			if parsed.ClientID != "" {
				st.Activation.ClientID = parsed.ClientID
			}
		}
	}

	// Extract SNTP, OTA, and fallback activation code directly from runtime log
	reCode := regexp.MustCompile(`Kode:\s*([0-9]{4,8})`)
	for _, line := range sections["@@CLOVA_SEC:LOG@@"] {
		if strings.Contains(line, "[TIME]") {
			st.SNTPStatus = strings.TrimSpace(line)
		}
		if strings.Contains(line, "[OTA]") {
			st.OTAStatus = strings.TrimSpace(line)
			if st.Activation.Code == "" {
				if m := reCode.FindStringSubmatch(line); len(m) == 2 {
					st.Activation.Code = m[1]
				}
			}
		}
	}
	if st.SNTPStatus == "" {
		if strings.Contains(st.SystemDateUTC, "2015") || strings.Contains(st.SystemDateUTC, "1970") {
			st.SNTPStatus = "BELUM SINKRON (" + st.SystemDateUTC + ")"
		} else if st.SystemDateUTC != "" {
			st.SNTPStatus = "OK (" + st.SystemDateUTC + ")"
		}
	}
	if st.OTAStatus == "" {
		st.OTAStatus = "(belum ada baris [OTA] di log)"
	}
	return st
}

func decodeLEDColor(raw string) string {
	var r, g, b int
	_, _ = fmt.Sscanf(raw, "R=%d G=%d B=%d", &r, &g, &b)
	switch {
	case r > 0 && g > 0 && b == 0:
		return fmt.Sprintf("KUNING (%s)", raw)
	case r == 0 && g > 0 && b == 0:
		return fmt.Sprintf("HIJAU / STANDBY (%s)", raw)
	case r == 0 && g == 0 && b > 0:
		return fmt.Sprintf("BIRU / LISTENING (%s)", raw)
	case r > 0 && g == 0 && b == 0:
		return fmt.Sprintf("MERAH / MUTE (%s)", raw)
	case r > 0 && g == 0 && b > 0:
		return fmt.Sprintf("UNGU / SPEAKING (%s)", raw)
	case r == 0 && g > 0 && b > 0:
		return fmt.Sprintf("CYAN / BLUETOOTH (%s)", raw)
	default:
		return raw
	}
}
