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

	// Activated and ActivationKnown come from the live OTA check. Both stay
	// false when the check could not reach the server, so "not activated" is
	// never claimed from a missing code alone.
	Activated       bool
	ActivationKnown bool
}

// ActivationStatusText is the plain-language activation state for the GUI.
func (st *RuntimeStatus) ActivationStatusText() string {
	switch {
	case st.Activated:
		return "SUDAH teraktivasi di xiaozhi.me"
	case st.ActivationKnown:
		return "BELUM teraktivasi"
	default:
		return "belum bisa dipastikan (cek OTA langsung gagal)"
	}
}

// SelectClova picks the unit to act on, says why in plain language, and reports
// whether the choice is certain.
//
// A remembered MAC outranks both SSH state and address order: with two Clova
// ON+ on one LAN, "first host with SSH open" is the lower address, which is
// often the wrong unit once the operator has been working on the other one. A
// single candidate is also certain, since there is nothing to confuse it with.
//
// Anything else is a guess about which unit is meant, and it is labelled as one.
// Callers that write to the device, or that fill in an address the operator has
// no reason to doubt, must require the certainty flag rather than act on the
// guess: a wrong address is worse than an empty field.
// SelectClovaForTarget resolves which LAN host matches the active target.
// Never auto-selects another Clova even when len(hosts) == 1 if:
//   - a target/remembered MAC is set and absent from hosts, OR
//   - a USB target session is active and its real Wi-Fi MAC is still unknown.
func SelectClovaForTarget(hosts []DiscoveredHost, targetMAC string, usbTargetActive bool) (DiscoveredHost, string, bool) {
	target := normalizeMAC(targetMAC)
	if target != "" {
		for _, h := range hosts {
			if normalizeMAC(h.MAC) == target {
				if usbTargetActive {
					return h, fmt.Sprintf("perangkat target USB (MAC %s)", target), true
				}
				return h, fmt.Sprintf("perangkat terakhir yang di-update (MAC %s)", target), true
			}
		}
		if len(hosts) == 0 {
			return DiscoveredHost{}, fmt.Sprintf("menunggu perangkat target (MAC %s) aktif di Wi-Fi", target), false
		}
		return DiscoveredHost{}, fmt.Sprintf("menunggu perangkat target (MAC %s) aktif di Wi-Fi ? %d Clova lain ditemukan di LAN tetapi tidak dipilih otomatis", target, len(hosts)), false
	}
	if usbTargetActive {
		if len(hosts) == 0 {
			return DiscoveredHost{}, "menunggu perangkat target USB aktif di Wi-Fi (identitas MAC target belum terbaca)", false
		}
		return DiscoveredHost{}, fmt.Sprintf("BELUM DIVERIFIKASI ? identitas MAC target USB belum dapat dipastikan; %d Clova di LAN tidak dipilih otomatis agar tidak salah unit", len(hosts)), false
	}
	if len(hosts) == 0 {
		return DiscoveredHost{}, "", false
	}
	pick := hosts[0]
	for _, h := range hosts {
		if h.SSHOpen {
			pick = h
			break
		}
	}
	if len(hosts) == 1 {
		return pick, "satu-satunya Clova yang ditemukan di jaringan ini", true
	}
	return pick, fmt.Sprintf("BELUM DIVERIFIKASI ? ada %d Clova di jaringan ini dan belum ada yang diingat", len(hosts)), false
}

func SelectClova(hosts []DiscoveredHost, rememberMAC string) (DiscoveredHost, string, bool) {
	return SelectClovaForTarget(hosts, rememberMAC, false)
}

func isClovaMAC(mac string) bool {
	m := strings.ToLower(strings.TrimSpace(mac))
	return strings.HasPrefix(m, "c0:84:7d:") || strings.HasPrefix(m, "d4:12:43:")
}

// LANStatusSummary separates LAN discovery, SSH availability, and Xiaozhi
// activation into distinct states so a closed SSH port (22) is never reported
// as a LAN detection failure.
type LANStatusSummary struct {
	LANFound         bool
	IP               string
	MAC              string
	LANStatus        string
	SSHAvailable     bool
	SSHStatus        string
	ActivationStatus string
}

// SummarizeLANHost builds a clear, separated status report for a verified
// target host discovered on LAN.
func SummarizeLANHost(host DiscoveredHost, why string) LANStatusSummary {
	if strings.TrimSpace(host.IP) == "" {
		return LANStatusSummary{
			LANFound:         false,
			LANStatus:        "BELUM DITEMUKAN (" + why + ")",
			SSHAvailable:     false,
			SSHStatus:        "tidak diperiksa (perangkat belum ditemukan di LAN)",
			ActivationStatus: "belum diperiksa (perangkat belum ditemukan di LAN)",
		}
	}
	mac := normalizeMAC(host.MAC)
	lanText := fmt.Sprintf("DITEMUKAN di %s", host.IP)
	if mac != "" {
		lanText = fmt.Sprintf("DITEMUKAN di %s (MAC %s)", host.IP, mac)
	}
	if why != "" {
		lanText += " - " + why
	}
	if host.SSHOpen {
		return LANStatusSummary{
			LANFound:         true,
			IP:               host.IP,
			MAC:              mac,
			LANStatus:        lanText,
			SSHAvailable:     true,
			SSHStatus:        "TERSEDIA (port 22 terbuka)",
			ActivationStatus: "siap diperiksa via SSH ('Cek Status & Aktivasi')",
		}
	}
	return LANStatusSummary{
		LANFound:         true,
		IP:               host.IP,
		MAC:              mac,
		LANStatus:        lanText,
		SSHAvailable:     false,
		SSHStatus:        "TERTUTUP / nonaktif (port 22) - bukan kegagalan deteksi LAN",
		ActivationStatus: "belum dapat dibaca via SSH karena SSH tertutup (tekan tombol O pada Clova untuk mendengar kode, atau aktifkan 'Configure SSH Access' via USB)",
	}
}

type lanIfaceCandidate struct {
	Name  string
	Flags net.Flags
	MAC   net.HardwareAddr
	Addrs []net.IP
}

func isVirtualOrTunnelInterface(name string, flags net.Flags, mac net.HardwareAddr) bool {
	if (flags & (net.FlagLoopback | net.FlagPointToPoint)) != 0 {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(name))
	for _, token := range []string{
		"vethernet", "wsl", "hyper-v", "default switch",
		"docker", "veth", "br-", "virbr", "cni",
		"vmware", "vmnet", "virtualbox", "vbox",
		"tailscale", "zerotier", "wireguard", "wintun",
		"openvpn", "hamachi", "nordlynx", "proton",
		"bluetooth", "rndis", "npcap", "loopback",
		"teredo", "isatap", "6to4",
	} {
		if strings.Contains(low, token) {
			return true
		}
	}
	if strings.HasPrefix(low, "tun") || strings.HasPrefix(low, "tap") || strings.HasPrefix(low, "utun") || strings.HasPrefix(low, "wg") {
		return true
	}
	if len(mac) == 6 {
		// Known hypervisor virtual OUIs (Hyper-V/WSL, VMware, VirtualBox, QEMU/KVM)
		// or locally-administered virtual adapter MACs.
		if (mac[0] == 0x00 && mac[1] == 0x15 && mac[2] == 0x5d) ||
			(mac[0] == 0x00 && mac[1] == 0x50 && mac[2] == 0x56) ||
			(mac[0] == 0x00 && mac[1] == 0x0c && mac[2] == 0x29) ||
			(mac[0] == 0x08 && mac[1] == 0x00 && mac[2] == 0x27) ||
			(mac[0] == 0x52 && mac[1] == 0x54 && mac[2] == 0x00) ||
			(mac[0]&0x02) != 0 {
			return true
		}
	}
	return false
}

// selectLANPrefixes chooses private /24 IPv4 prefixes from physical LAN
// adapters first (excluding USB RNDIS 192.168.77.x, link-local 169.254.x.x,
// and virtual/hypervisor/tunnel switches such as WSL vEthernet), falling back
// to all non-RNDIS private IPv4 prefixes only when no physical adapter exists.
// Never hardcodes any specific private subnet.
func selectLANPrefixes(ifaces []lanIfaceCandidate) []string {
	physSeen := make(map[string]bool)
	allSeen := make(map[string]bool)
	var physOut, allOut []string
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		virtual := isVirtualOrTunnelInterface(iface.Name, iface.Flags, iface.MAC)
		for _, ip := range iface.Addrs {
			v4 := ip.To4()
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
			if !allSeen[pref] {
				allSeen[pref] = true
				allOut = append(allOut, pref)
			}
			if !virtual && !physSeen[pref] {
				physSeen[pref] = true
				physOut = append(physOut, pref)
			}
		}
	}
	sort.Strings(physOut)
	sort.Strings(allOut)
	if len(physOut) > 0 {
		return physOut
	}
	return allOut
}

// LocalLANPrefixes returns private /24 IPv4 prefixes for active physical LAN
// adapters (excluding USB RNDIS 192.168.77.x and virtual switches like WSL
// vEthernet), without hardcoding any LAN subnet.
func LocalLANPrefixes() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	candidates := make([]lanIfaceCandidate, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ips []net.IP
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				ips = append(ips, ipNet.IP)
			}
		}
		candidates = append(candidates, lanIfaceCandidate{
			Name:  iface.Name,
			Flags: iface.Flags,
			MAC:   iface.HardwareAddr,
			Addrs: ips,
		})
	}
	return selectLANPrefixes(candidates)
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

// NormalizeMAC normalizes a hardware MAC address to lowercase colon-separated
// form, or returns "" when input is not a valid 6-octet MAC address.
func NormalizeMAC(mac string) string {
	return normalizeMAC(mac)
}

var (
	localLANPrefixesFunc = LocalLANPrefixes
	resolveSubnetARPFunc = activeARPResolve
	resolveHostARPFunc   = resolveHostARP
	probeSSHPortFunc     = defaultProbeSSHPort
)

// ProbeSSHPort checks whether TCP port 22 answers on ip without running an SSH
// authentication handshake.
func ProbeSSHPort(ctx context.Context, ip string) (bool, string) {
	return probeSSHPortFunc(ctx, strings.TrimSpace(ip))
}

// ResolveHostMAC checks via single-IP active ARP whether ip is live on the
// local LAN without depending on SSH port 22.
func ResolveHostMAC(ctx context.Context, ip string) (string, bool) {
	mac, ok := resolveHostARPFunc(ctx, strings.TrimSpace(ip))
	if !ok {
		return "", false
	}
	return normalizeMAC(mac), true
}

func defaultProbeSSHPort(ctx context.Context, ip string) (bool, string) {
	d := net.Dialer{Timeout: 650 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "22"))
	if err != nil {
		return false, ""
	}
	_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	buf := make([]byte, 128)
	n, _ := conn.Read(buf)
	_ = conn.Close()
	banner := strings.TrimSpace(string(bytes.Split(buf[:n], []byte{'\n'})[0]))
	return true, banner
}

// ScanLANForClova scans local /24 LAN subnet(s) using active ARP resolution
// (independent of SSH port 22) and optional Dropbear SSH probing.
func ScanLANForClova(ctx context.Context, logFn func(string)) ([]DiscoveredHost, error) {
	return ScanLANForTarget(ctx, "", logFn)
}

// ScanLANForTarget resolves live LAN hosts via active ARP without depending on
// Genius or SSH port 22. When targetMAC is known, any ARP entry matching that
// exact MAC is detected regardless of MAC OUI or whether SSH port 22 is open.
func ScanLANForTarget(ctx context.Context, targetMAC string, logFn func(string)) ([]DiscoveredHost, error) {
	prefixes := localLANPrefixesFunc()
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("tidak ditemukan antarmuka jaringan LAN IPv4 aktif pada PC ini")
	}
	target := normalizeMAC(targetMAC)
	if logFn != nil {
		if target != "" {
			logFn(fmt.Sprintf("[LAN] Resolusi ARP aktif pada subnet %s untuk MAC target %s (tanpa bergantung port SSH 22/OUI)...", strings.Join(prefixes, ", "), target))
		} else {
			logFn(fmt.Sprintf("[LAN] Resolusi ARP aktif pada subnet %s (tanpa bergantung port SSH 22)...", strings.Join(prefixes, ", ")))
		}
	}

	arpMap, err := resolveSubnetARPFunc(ctx, prefixes)
	if err != nil {
		return nil, err
	}

	found := make(map[string]DiscoveredHost)
	var mu sync.Mutex

	// First pass: direct exact-MAC matching from active ARP (no hardcoded OUI, no SSH port 22 required).
	var targetMatchedIPs []string
	if target != "" {
		for ip, rawMAC := range arpMap {
			if normalizeMAC(rawMAC) == target {
				targetMatchedIPs = append(targetMatchedIPs, ip)
			}
		}
		sort.Strings(targetMatchedIPs)
		for _, ip := range targetMatchedIPs {
			sshOpen, banner := probeSSHPortFunc(ctx, ip)
			note := "Perangkat target terdeteksi via ARP aktif (MAC cocok, SSH port 22 tertutup/nonaktif)"
			if sshOpen {
				note = "Perangkat target terdeteksi via ARP aktif (MAC cocok, SSH aktif)"
			}
			found[ip] = DiscoveredHost{
				IP:        ip,
				MAC:       target,
				SSHBanner: banner,
				IsClova:   true,
				SSHOpen:   sshOpen,
				Note:      note,
			}
		}
	}

	// Optional SSH metadata probe on live ARP hosts (or full /24 fallback only when ARP is empty and target unknown).
	var probeIPs []string
	if len(arpMap) > 0 {
		for ip := range arpMap {
			if _, already := found[ip]; already {
				continue
			}
			probeIPs = append(probeIPs, ip)
		}
		sort.Strings(probeIPs)
	} else if target == "" {
		for _, pref := range prefixes {
			for i := 1; i <= 254; i++ {
				probeIPs = append(probeIPs, fmt.Sprintf("%s%d", pref, i))
			}
		}
	}

	if len(probeIPs) > 0 {
		jobs := make(chan string, len(probeIPs))
		var wg sync.WaitGroup
		workers := 64
		if len(probeIPs) < workers {
			workers = len(probeIPs)
		}
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ip := range jobs {
					if ctx.Err() != nil {
						return
					}
					sshOpen, banner := probeSSHPortFunc(ctx, ip)
					if !sshOpen {
						continue
					}
					mac := normalizeMAC(arpMap[ip])
					isDropbear := strings.Contains(strings.ToLower(banner), "dropbear")
					isClova := isDropbear || isClovaMAC(mac)
					note := "SSH lain"
					if isDropbear && isClovaMAC(mac) {
						note = "Clova ON+ (Dropbear SSH + MAC Clova)"
					} else if isDropbear {
						note = "Clova ON+ (Dropbear SSH)"
					} else if isClovaMAC(mac) {
						note = "Clova ON+ (MAC Clova + SSH aktif)"
					}
					mu.Lock()
					found[ip] = DiscoveredHost{
						IP:        ip,
						MAC:       mac,
						SSHBanner: banner,
						IsClova:   isClova,
						SSHOpen:   true,
						Note:      note,
					}
					mu.Unlock()
				}
			}()
		}
		for _, ip := range probeIPs {
			select {
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				return nil, ctx.Err()
			case jobs <- ip:
			}
		}
		close(jobs)
		wg.Wait()
	}

	// Include known-OUI hosts discovered via active ARP even when SSH port 22 is closed.
	for ip, rawMAC := range arpMap {
		mac := normalizeMAC(rawMAC)
		if !isClovaMAC(mac) {
			continue
		}
		if _, exists := found[ip]; !exists {
			found[ip] = DiscoveredHost{
				IP:      ip,
				MAC:     mac,
				IsClova: true,
				SSHOpen: false,
				Note:    "Clova ON+ terdeteksi via ARP aktif (SSH port 22 tertutup/nonaktif)",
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
			st.ActivationKnown = true
			if code != "" {
				st.Activation.Code = code
				st.Activation.Message = msg
				st.LiveOTACheck = fmt.Sprintf("Belum teraktivasi — Kode 6-digit: %s", code)
			} else {
				st.Activated = true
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
