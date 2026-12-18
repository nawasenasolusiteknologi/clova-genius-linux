package sshflash

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/ssh"

	"clova-xiaozhi-installer/internal/edition"
)

const (
	DefaultOTAURL          = "https://api.tenclass.net/xiaozhi/ota/"
	DefaultDevName         = "clova-on-plus"
	DefaultWakeWord        = "alexa"
	WakeWordConfigPath     = "/etc/xiaozhi/wakeword.json"
	WiFiProfilesPath       = "/etc/xiaozhi/wifi-profiles.json"
	MinBackupFreeBytes     = 250 * 1024 * 1024 // 250 MiB minimum free space for fresh backup
	MinFullNANDBackupBytes = 750 * 1024 * 1024 // 750 MiB minimum free space for full mtd0..3 ECC + RAW+OOB + UBIFS backup
	MinCheckpointFreeBytes = 200 * 1024 * 1024 // 200 MiB minimum free space for pre-update checkpoint
)

// CheckDiskSpaceFunc can be overridden in unit tests to simulate low disk space.
var CheckDiskSpaceFunc = DefaultCheckDiskSpace

type ProgressFunc func(stage string, pct int, detail string)
type LogFunc func(msg string)

// BackupReceipt is an unforgeable backend proof that a SHA256-verified backup/checkpoint
// exists on disk before FreshInstall or UpdateFirmware is allowed to touch NAND mtd1.
type BackupReceipt struct {
	owner               *Client
	Dir                 string
	Verified            bool
	HasRawRO            bool
	HasConfigCheckpoint bool
	FilesSHA256         map[string]string
}

// VerifyBackupReceipt enforces at the backend layer that a valid, SHA256-verified
// backup/checkpoint exists on local storage before ANY NAND write can begin.
func VerifyBackupReceipt(receipt *BackupReceipt, requireConfigCheckpoint bool) error {
	if receipt == nil || !receipt.Verified || strings.TrimSpace(receipt.Dir) == "" {
		return fmt.Errorf("BLOKIR KEAMANAN BACKEND: backup/checkpoint wajib belum selesai atau belum terverifikasi SHA256")
	}
	checked, err := VerifySHA256SumsFile(receipt.Dir, "SHA256SUMS.txt")
	if err != nil {
		return fmt.Errorf("BLOKIR KEAMANAN BACKEND: verifikasi SHA256 backup gagal: %w", err)
	}
	if _, ok := checked["mtd1-system-backup.tar.gz"]; !ok {
		return fmt.Errorf("BLOKIR KEAMANAN BACKEND: mtd1-system-backup.tar.gz tidak tercantum di SHA256SUMS.txt")
	}
	st, err := os.Stat(filepath.Join(receipt.Dir, "mtd1-system-backup.tar.gz"))
	if err != nil || st.Size() < 1024 {
		return fmt.Errorf("BLOKIR KEAMANAN BACKEND: file mtd1-system-backup.tar.gz hilang atau tidak valid")
	}
	if requireConfigCheckpoint {
		if !receipt.HasConfigCheckpoint {
			return fmt.Errorf("BLOKIR KEAMANAN BACKEND: Update Firmware wajib memiliki checkpoint konfigurasi pengguna terlebih dahulu")
		}
		if _, ok := checked["user-config-checkpoint.tar.gz"]; !ok {
			return fmt.Errorf("BLOKIR KEAMANAN BACKEND: user-config-checkpoint.tar.gz tidak tercantum di SHA256SUMS.txt")
		}
	}
	return nil
}

type HardwareInfo struct {
	Compatible    string            `json:"compatible"`
	Model         string            `json:"model,omitempty"`
	CompatibleHex string            `json:"compatible_hex,omitempty"`
	Kernel        string            `json:"kernel"`
	MemTotalKB    string            `json:"mem_total_kb"`
	MTDTable      string            `json:"mtd_table"`
	Partitions    map[string]MTDDef `json:"partitions"`

	// WiFiMAC is the unit's own wlan0 address, read from the running device. It
	// is what lets the installer remember *this* Clova for a later LAN scan.
	WiFiMAC string `json:"wifi_mac,omitempty"`
}

type MTDDef struct {
	Dev      string `json:"dev"`
	SizeHex  string `json:"size_hex"`
	EraseHex string `json:"erase_hex"`
	Name     string `json:"name"`
}

type UserConfig struct {
	WiFiSSID         string
	WiFiPassword     string
	OTAURL           string
	DeviceName       string
	WakeWord         string
	DevicePlaneWSURL string
	MCPEndpoint      string
	EnableSSH        bool
	SSHPublicKey     string
	SSHAllowedIPs    string
}

type BackupManifest struct {
	CreatedUTC string            `json:"created_utc"`
	Edition    string            `json:"edition"`
	Hardware   HardwareInfo      `json:"hardware"`
	Files      map[string]string `json:"files_sha256"`
}

const (
	sshKeepaliveInterval = 15 * time.Second
	// MaxSSHExecBytes keeps every SSH exec request safely below Dropbear 2024.86's
	// hardcoded 9000-byte MAX_STRING_LEN / MAX_CMD_LEN limit. Sending a larger
	// exec argument makes Dropbear call dropbear_exit("String too long") and drop
	// the TCP transport with EOF; large scripts must travel via stdin instead.
	MaxSSHExecBytes = 4096
)

type Client struct {
	sshClient     *ssh.Client
	stopKeepalive chan struct{}
	stopOnce      sync.Once
	// Optional test hooks (nil in production -> uses real sshClient)
	runHook         func(cmd string) (string, error)
	runDetailedHook func(cmd string) (stdout, stderr []byte, exitCode int, err error)
	streamHook      func(remoteCmd, localPath string, onBytes func(int64)) (string, int64, error)
	keepaliveHook   func() error
	runStdinHook    func(cmd string, stdin []byte) (stdout, stderr []byte, exitCode int, err error)
}

// startKeepalive sends periodic OpenSSH keepalive probes so idle PC-side stages
// (such as local firmware assembly and MP3 decoding) do not let the USB-RNDIS
// TCP session go silent. Exits cleanly on Close() or transport error.
func (c *Client) startKeepalive(interval time.Duration) {
	if c == nil || interval <= 0 || (c.sshClient == nil && c.keepaliveHook == nil) {
		return
	}
	stop := make(chan struct{})
	c.stopKeepalive = stop
	cli := c.sshClient
	hook := c.keepaliveHook
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				var err error
				if hook != nil {
					err = hook()
				} else {
					_, _, err = cli.SendRequest("keepalive@openssh.com", true, nil)
				}
				if err != nil {
					return
				}
			}
		}
	}()
}

// Connect connects to the ephemeral RAM-Linux Dropbear SSH on 192.168.77.1:22.
func Connect(addr string) (*Client, error) {
	cfg := &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{
			ssh.Password(""),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				ans := make([]string, len(questions))
				return ans, nil
			}),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	var lastErr error
	for attempt := 1; attempt <= 6; attempt++ {
		c, err := ssh.Dial("tcp", addr, cfg)
		if err == nil {
			client := &Client{sshClient: c}
			client.startKeepalive(sshKeepaliveInterval)
			return client, nil
		}
		lastErr = err
		time.Sleep(1500 * time.Millisecond)
	}
	return nil, fmt.Errorf("gagal terhubung SSH ke Clova RAM Linux (%s): %w", addr, lastErr)
}

func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.stopOnce.Do(func() {
		if c.stopKeepalive != nil {
			close(c.stopKeepalive)
		}
	})
	if c.sshClient != nil {
		return c.sshClient.Close()
	}
	return nil
}

func (c *Client) Run(cmd string) (string, error) {
	stdout, stderr, code, err := c.RunDetailed(cmd)
	combined := string(stdout)
	if len(stderr) > 0 {
		if combined != "" && !strings.HasSuffix(combined, "\n") {
			combined += "\n"
		}
		combined += string(stderr)
	}
	if err != nil {
		return combined, fmt.Errorf("perintah SSH gagal (exit=%d, %v): %s", code, err, strings.TrimSpace(combined))
	}
	return combined, nil
}

// RunWithStdin executes an SSH command while streaming stdin to it, capturing
// combined stdout/stderr and the remote exit code.
func (c *Client) RunWithStdin(cmd string, stdin io.Reader) (string, error) {
	stdout, stderr, code, err := c.RunDetailedWithStdin(cmd, stdin)
	combined := string(stdout)
	if len(stderr) > 0 {
		if combined != "" && !strings.HasSuffix(combined, "\n") {
			combined += "\n"
		}
		combined += string(stderr)
	}
	if err != nil {
		return combined, fmt.Errorf("perintah SSH gagal (exit=%d, %v): %s", code, err, strings.TrimSpace(combined))
	}
	return combined, nil
}

// ParseAndValidateMTD enforces strict Clova ON+ (NL-S300KRL / axg_s420_v03) NAND layout safety.
// Refuses to proceed unless mtd0/mtd1/mtd2/mtd3 match exact expected names & sizes.
func ParseAndValidateMTD(mtdText string) (map[string]MTDDef, error) {
	re := regexp.MustCompile(`^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"([^"]+)"`)
	parts := make(map[string]MTDDef)
	sc := bufio.NewScanner(strings.NewReader(mtdText))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		m := re.FindStringSubmatch(line)
		if len(m) == 5 {
			parts[m[1]] = MTDDef{
				Dev:      m[1],
				SizeHex:  strings.ToLower(m[2]),
				EraseHex: strings.ToLower(m[3]),
				Name:     m[4],
			}
		}
	}

	expected := map[string]struct {
		name string
		size string
	}{
		"mtd0": {name: "bootloader_boot_ro", size: "01400000"},
		"mtd1": {name: "system", size: "07000000"},
		"mtd2": {name: "nv_ro", size: "00100000"},
		"mtd3": {name: "bkupgrade_ro", size: "07b00000"},
	}

	for dev, exp := range expected {
		got, ok := parts[dev]
		if !ok {
			return nil, fmt.Errorf("partisi wajib %s (%s) tidak ditemukan di /proc/mtd", dev, exp.name)
		}
		if got.Name != exp.name || got.SizeHex != exp.size {
			return nil, fmt.Errorf("ketidakcocokan layout NAND pada %s: got name=%q size=%s, expected name=%q size=%s (dibatalkan demi keamanan bootloader!)",
				dev, got.Name, got.SizeHex, exp.name, exp.size)
		}
	}
	return parts, nil
}

// RunDetailed executes an SSH command and preserves raw stdout bytes (including embedded NULs),
// separate stderr bytes, and exact remote exit status.
func (c *Client) RunDetailed(cmd string) ([]byte, []byte, int, error) {
	if len(cmd) > MaxSSHExecBytes {
		return nil, nil, -1, fmt.Errorf("perintah SSH exec terlalu panjang (%d B > batas aman %d B untuk Dropbear): kirim skrip lewat stdin", len(cmd), MaxSSHExecBytes)
	}
	if c.runDetailedHook != nil {
		return c.runDetailedHook(cmd)
	}
	if c.runHook != nil {
		out, err := c.runHook(cmd)
		if err != nil {
			return []byte(out), nil, 1, err
		}
		return []byte(out), nil, 0, nil
	}
	return c.runSession(cmd, nil)
}

// RunDetailedWithStdin executes an SSH command with an optional stdin stream,
// enforcing MaxSSHExecBytes on the exec command string and closing the SSH
// session immediately once the remote command exits.
func (c *Client) RunDetailedWithStdin(cmd string, stdin io.Reader) ([]byte, []byte, int, error) {
	if len(cmd) > MaxSSHExecBytes {
		return nil, nil, -1, fmt.Errorf("perintah SSH exec terlalu panjang (%d B > batas aman %d B untuk Dropbear): kirim skrip lewat stdin", len(cmd), MaxSSHExecBytes)
	}
	if c.runStdinHook != nil {
		var data []byte
		if stdin != nil {
			var err error
			data, err = io.ReadAll(stdin)
			if err != nil {
				return nil, nil, -1, err
			}
		}
		return c.runStdinHook(cmd, data)
	}
	return c.runSession(cmd, stdin)
}

func (c *Client) runSession(cmd string, stdin io.Reader) ([]byte, []byte, int, error) {
	if c.sshClient == nil {
		return nil, nil, -1, fmt.Errorf("koneksi SSH belum terbuka")
	}
	sess, err := c.sshClient.NewSession()
	if err != nil {
		return nil, nil, -1, err
	}
	defer sess.Close()
	if stdin != nil {
		sess.Stdin = stdin
	}
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	err = sess.Run(cmd)
	exitCode := 0
	if err != nil {
		exitCode = -1
		if exitErr, ok := err.(*ssh.ExitError); ok {
			exitCode = exitErr.ExitStatus()
		}
	}
	return stdout.Bytes(), stderr.Bytes(), exitCode, err
}

// ParseDTStringList parses raw Device Tree NUL-delimited string-list bytes (e.g. /sys/firmware/devicetree/base/compatible)
// cleanly in Go without shell 'tr' or NUL truncation.
func ParseDTStringList(raw []byte) []string {
	parts := bytes.Split(raw, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(string(p))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ValidateAmlogicAXGCompatible strictly enforces that the Device Tree compatible list
// identifies an Amlogic Meson AXG / A113X / A113D / S400 Clova ON+ board.
func ValidateAmlogicAXGCompatible(compatEntries []string) error {
	for _, entry := range compatEntries {
		low := strings.ToLower(strings.TrimSpace(entry))
		if low == "amlogic,meson-axg" || low == "amlogic,a113d" || low == "amlogic,a113x" || low == "amlogic,s400" || strings.Contains(low, "axg") {
			return nil
		}
	}
	return fmt.Errorf("perangkat bukan Amlogic AXG Clova ON+ (compatible=%q)", strings.Join(compatEntries, ","))
}

func formatBytesHex(b []byte, maxBytes int) string {
	if len(b) == 0 {
		return "(kosong)"
	}
	if maxBytes > 0 && len(b) > maxBytes {
		b = b[:maxBytes]
	}
	var sb strings.Builder
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02x", v)
	}
	return sb.String()
}

// VerifyHardware loads NAND/UBIFS kernel modules and strictly verifies Clova ON+ hardware & MTD layout.
// Reads raw NUL-delimited bytes from /sys/firmware/devicetree/base/compatible (and /proc/device-tree/compatible)
// directly into Go to avoid BusyBox 'tr' NUL-handling bugs.
func (c *Client) VerifyHardware(logFn LogFunc) (*HardwareInfo, error) {
	if logFn != nil {
		logFn("[HW] Memuat driver NAND/UBIFS dan memverifikasi model hardware Clova ON+...")
	}

	// 1. Load NAND/UBIFS kernel modules
	modOut, modErr, modCode, err := c.RunDetailed(`
insmod /lib/modules/nand.ko 2>/dev/null || true
insmod /lib/modules/meson_nand.ko 2>/dev/null || true
insmod /lib/modules/ubi.ko 2>/dev/null || true
insmod /lib/modules/ubifs.ko 2>/dev/null || true
sleep 1
`)
	if err != nil {
		return nil, fmt.Errorf("gagal memuat modul NAND/UBIFS (exit=%d): stdout=%q stderr=%q err=%w",
			modCode, strings.TrimSpace(string(modOut)), strings.TrimSpace(string(modErr)), err)
	}

	// 2. Read raw Device Tree compatible bytes directly (prefer sysfs, fallback procfs) — NO BusyBox 'tr'!
	var compatRaw []byte
	var compatSource string
	for _, dtPath := range []string{"/sys/firmware/devicetree/base/compatible", "/proc/device-tree/compatible"} {
		so, se, code, rerr := c.RunDetailed("cat " + dtPath)
		if logFn != nil {
			logFn(fmt.Sprintf("[HW-DIAG] cat %s -> exit=%d len=%d hex=[%s] stderr=%q",
				dtPath, code, len(so), formatBytesHex(so, 64), strings.TrimSpace(string(se))))
		}
		if rerr == nil && code == 0 && len(so) > 0 {
			compatRaw = so
			compatSource = dtPath
			break
		}
	}

	compatEntries := ParseDTStringList(compatRaw)

	// 3. Read raw Device Tree model for logging & diagnostics
	var modelStr string
	for _, mPath := range []string{"/sys/firmware/devicetree/base/model", "/proc/device-tree/model"} {
		so, se, code, rerr := c.RunDetailed("cat " + mPath)
		if rerr == nil && code == 0 && len(so) > 0 {
			modelStr = strings.Join(ParseDTStringList(so), " ")
			if logFn != nil {
				logFn(fmt.Sprintf("[HW-DIAG] cat %s -> exit=%d model=%q hex=[%s]",
					mPath, code, modelStr, formatBytesHex(so, 48)))
			}
			break
		} else if logFn != nil {
			logFn(fmt.Sprintf("[HW-DIAG] cat %s -> exit=%d len=%d stderr=%q", mPath, code, len(so), strings.TrimSpace(string(se))))
		}
	}

	// 4. Read kernel version, MemTotal, and /proc/mtd
	sysOut, sysErr, sysCode, err := c.RunDetailed(`
set -e
echo "===UNAME==="
uname -r
echo "===MEM==="
grep '^MemTotal:' /proc/meminfo | awk '{print $2}'
echo "===MTD==="
cat /proc/mtd
echo "===MAC==="
cat /sys/class/net/wlan0/address 2>/dev/null || echo ""
`)
	if err != nil {
		return nil, fmt.Errorf("gagal membaca informasi kernel/MTD (exit=%d): stdout=%q stderr=%q err=%w",
			sysCode, strings.TrimSpace(string(sysOut)), strings.TrimSpace(string(sysErr)), err)
	}

	info := &HardwareInfo{
		Compatible:    strings.Join(compatEntries, ","),
		Model:         modelStr,
		CompatibleHex: hex.EncodeToString(compatRaw),
	}
	section := ""
	var mtdLines []string
	sc := bufio.NewScanner(bytes.NewReader(sysOut))
	for sc.Scan() {
		line := sc.Text()
		switch strings.TrimSpace(line) {
		case "===UNAME===", "===MEM===", "===MTD===", "===MAC===":
			section = strings.TrimSpace(line)
			continue
		}
		switch section {
		case "===UNAME===":
			info.Kernel = strings.TrimSpace(line)
		case "===MEM===":
			info.MemTotalKB = strings.TrimSpace(line)
		case "===MTD===":
			mtdLines = append(mtdLines, line)
		case "===MAC===":
			if mac := normalizeRealWiFiMAC(line); mac != "" {
				info.WiFiMAC = mac
			}
		}
	}
	info.MTDTable = strings.Join(mtdLines, "\n")

	if err := ValidateAmlogicAXGCompatible(compatEntries); err != nil {
		return nil, fmt.Errorf("%w (source=%q, rawHex=%s, model=%q)",
			err, compatSource, formatBytesHex(compatRaw, 64), info.Model)
	}
	parts, err := ParseAndValidateMTD(info.MTDTable)
	if err != nil {
		return nil, err
	}
	info.Partitions = parts

	if logFn != nil {
		logFn(fmt.Sprintf("[HW] TERVERIFIKASI: compatible=%s | model=%q | Kernel %s | MemTotal %s kB",
			info.Compatible, info.Model, info.Kernel, info.MemTotalKB))
		logFn("[HW] Layout NAND mtd0..mtd3 cocok 100% (mtd1='system' 112 MiB; mtd0/2/3 dilindungi).")
		if info.WiFiMAC != "" {
			logFn("[HW] MAC Wi-Fi unit ini: " + info.WiFiMAC)
		}
	}
	return info, nil
}

// VerifyFileSHA256 compares a file's SHA256 against an expected hex digest.
func VerifyFileSHA256(path, expectedHex string) error {
	got, err := ComputeFileSHA256(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, strings.TrimSpace(expectedHex)) {
		return fmt.Errorf("SHA256 tidak cocok untuk %s (got=%s want=%s)", filepath.Base(path), got, expectedHex)
	}
	return nil
}

func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifySHA256SumsFile verifies all listed files inside dir against a SHA256SUMS.txt file.
func VerifySHA256SumsFile(dir, sumsFilename string) (map[string]string, error) {
	return VerifySHA256SumsSubset(dir, sumsFilename, nil)
}

// VerifySHA256SumsSubset verifies only the named files. A mode that never
// flashes the rootfs must not be blocked by its absence, so the caller passes
// just the artifacts it will actually read. A nil or empty only means every
// listed file, which is what a backup receipt wants. A named file missing from
// the manifest is an error, so a package that forgot to list an artifact it
// ships is caught here rather than as a confusing read failure later.
func VerifySHA256SumsSubset(dir, sumsFilename string, only []string) (map[string]string, error) {
	sumsPath := filepath.Join(dir, sumsFilename)
	raw, err := os.ReadFile(sumsPath)
	if err != nil {
		return nil, fmt.Errorf("gagal membaca %s: %w", sumsPath, err)
	}
	wanted := make(map[string]bool, len(only))
	for _, n := range only {
		wanted[n] = true
	}
	listed := make(map[string]bool)
	checked := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		want := strings.ToLower(fields[0])
		fname := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(fname) != fname || strings.ContainsAny(fname, "/\\:") || fname == "." || fname == ".." || listed[fname] {
			return nil, fmt.Errorf("nama manifest tidak valid atau duplikat")
		}
		listed[fname] = true
		if len(wanted) > 0 && !wanted[fname] {
			continue
		}
		fpath := filepath.Join(dir, fname)
		if st, err := os.Lstat(fpath); err != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("bukan file biasa: %s", fname)
		}
		if err := VerifyFileSHA256(fpath, want); err != nil {
			return nil, err
		}
		checked[fname] = want
	}
	for _, n := range only {
		if !listed[n] {
			return nil, fmt.Errorf("%s tidak mencantumkan %s", sumsFilename, n)
		}
	}
	if len(checked) == 0 {
		return nil, fmt.Errorf("%s kosong atau tidak valid", sumsPath)
	}
	return checked, nil
}

// EnsureNANDTool uploads the strictly O_RDONLY static ARM64 clova-nand-tool binary into Clova RAM (/tmp).
func (c *Client) EnsureNANDTool(logFn LogFunc) error {
	if c.runDetailedHook != nil {
		return nil // unit test mock mode
	}
	if len(clovaNANDToolARM64) == 0 {
		return fmt.Errorf("binary embedded clova-nand-tool-arm64 kosong")
	}
	_, _, code, err := c.RunDetailed("test -x /tmp/clova-nand-tool")
	if err == nil && code == 0 {
		return nil
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[NAND] Mengunggah tool audit & dump O_RDONLY (clova-nand-tool, %d KiB) ke RAM /tmp...", len(clovaNANDToolARM64)/1024))
	}
	return c.writeRemoteFile("/tmp/clova-nand-tool", clovaNANDToolARM64, "0755")
}

// TestRAMBootReadOnly checks RAM Linux and NAND without attaching UBI.
//
// The RAM session and the NAND audit are deliberately reported separately. A
// reachable RAM Linux, a working USB RNDIS link and a responsive SSH are one
// verdict; the ECC condition of mtd1 is another. An ECC finding on the NAND is
// a property of the flash content — reading an already-damaged block reproduces
// it on every boot — so it must never be reported as a RAM Boot failure. It
// still blocks NAND writes through CheckNANDWriteHealth.
//
// historicalBackup is optional: when given, a matching checksum-verified backup
// lets the diagnostic say the fault is historical rather than new. It never
// unblocks a write.
func (c *Client) TestRAMBootReadOnly(logFn LogFunc, historicalBackup ...string) (*HardwareInfo, error) {
	hw, err := c.VerifyHardware(logFn)
	if err != nil {
		return nil, err
	}
	if logFn != nil {
		logFn("[RAM] RAM Linux, USB RNDIS, SSH, AXG, dan layout mtd0..mtd3 terverifikasi.")
	}
	audit, err := c.scanNANDReadOnly(logFn)
	if err != nil {
		return hw, &NANDAuditError{Detail: err.Error()}
	}
	if finding := audit.eccError(); finding != nil {
		if folders := cleanHistoryDirs(historicalBackup...); len(folders) != 0 {
			finding.SearchedFolder = strings.Join(folders, "; ")
			var reasons []string
			matched := ""
			for _, folder := range folders {
				m, reason := c.proveHistoricalECC(folder, audit)
				if m != "" {
					matched = m
					break
				}
				if reason != "" {
					reasons = append(reasons, reason)
				}
			}
			if matched != "" {
				finding.Detail += " Pola ECC cocok dengan backup historis terverifikasi (" + matched + ")."
				if logFn != nil {
					logFn("[BACKUP-HISTORIS] Pola kerusakan identik dengan backup terverifikasi (" + matched +
						") ? kerusakan lama, bukan kerusakan baru.")
				}
			} else {
				finding.ProofReason = strings.Join(reasons, "; ")
				if logFn != nil {
					logFn("[BACKUP-HISTORIS] " + finding.ProofReason)
				}
			}
		}
		return hw, finding
	}
	if audit.goodHeaders == 0 {
		return hw, &NANDAuditError{Detail: "Audit NAND mtd1 tidak menemukan header UBI EC yang valid."}
	}
	if logFn != nil {
		logFn("[TEST] Lulus: RAM Linux dan audit NAND read-only. Tidak ada penulisan NAND.")
	}
	return hw, nil
}

type mtdDumpSpec struct {
	Idx        int
	Dev        string
	ECCFile    string
	ECCSize    int64
	RawOOBFile string
	RawOOBSize int64
}

var clovaFullMTDSpecs = []mtdDumpSpec{
	{Idx: 0, Dev: "/dev/mtd0ro", ECCFile: "mtd0-ecc.bin", ECCSize: 20971520, RawOOBFile: "mtd0-raw-oob.bin", RawOOBSize: 21626880},
	{Idx: 1, Dev: "/dev/mtd1ro", ECCFile: "mtd1-ecc.bin", ECCSize: 117440512, RawOOBFile: "mtd1-raw-oob.bin", RawOOBSize: 121110528},
	{Idx: 2, Dev: "/dev/mtd2ro", ECCFile: "mtd2-ecc.bin", ECCSize: 1048576, RawOOBFile: "mtd2-raw-oob.bin", RawOOBSize: 1081344},
	{Idx: 3, Dev: "/dev/mtd3ro", ECCFile: "mtd3-ecc.bin", ECCSize: 128974848, RawOOBFile: "mtd3-raw-oob.bin", RawOOBSize: 133005312},
}

// BackupFullNANDComplete creates a complete, SHA256-verified factory recovery backup of ALL 4 partitions:
//
//	Phase 1 (100% O_RDONLY, BEFORE any ubiattach!):
//	  - nand-audit.txt (bad blocks & ECC failure locations across mtd0..mtd3)
//	  - mtd0..mtd3-ecc.bin (exact byte-size verified)
//	  - mtd0..mtd3-raw-oob.bin (exact byte-size verified, 2048B page + 64B OOB)
//	Phase 2 (AFTER all 8 raw/ECC NAND images are safely saved on PC):
//	  - mtd1-system-backup.tar.gz + user-config-checkpoint.tar.gz
//	Phase 3:
//	  - SHA256SUMS.txt + metadata.json + full on-disk SHA256 re-verification of all 10 files.
func (c *Client) BackupFullNANDComplete(backupRoot string, hw *HardwareInfo, prog ProgressFunc, logFn LogFunc) (*BackupReceipt, error) {
	if err := CheckDiskSpaceFunc(backupRoot, MinFullNANDBackupBytes); err != nil {
		return nil, err
	}
	if err := c.EnsureNANDTool(logFn); err != nil {
		return nil, fmt.Errorf("gagal menyiapkan clova-nand-tool di RAM: %w", err)
	}

	stamp := time.Now().Format("20060102-150405")
	outDir, err := makeUniqueBackupDir(backupRoot, "clova-full-backup-"+stamp)
	if err != nil {
		return nil, fmt.Errorf("gagal membuat folder backup: %w", err)
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[BACKUP-FULL] Memulai backup lengkap mtd0..mtd3 (ECC + RAW+OOB + UBIFS) ke: %s", outDir))
	}

	var auditLog strings.Builder
	auditLog.WriteString("=== Clova ON+ Full NAND Audit & Backup Report ===\n")
	auditLog.WriteString("CreatedUTC: " + time.Now().UTC().Format(time.RFC3339) + "\n")
	auditLog.WriteString("Compatible: " + hw.Compatible + "\n")
	auditLog.WriteString("Model: " + hw.Model + "\n\n")

	// Phase 1a: Strictly O_RDONLY audit before any reads/mounts
	audOut, audErr, audCode, err := c.RunDetailed("/tmp/clova-nand-tool audit")
	auditLog.WriteString("=== [1] O_RDONLY Bad Block & UBI Header Audit ===\n")
	auditLog.Write(audOut)
	if len(audErr) > 0 {
		auditLog.WriteString("\n[stderr]\n")
		auditLog.Write(audErr)
	}
	auditLog.WriteString("\n")
	if err != nil || audCode != 0 {
		return nil, fmt.Errorf("audit NAND gagal (exit=%d): %w", audCode, err)
	}
	if logFn != nil {
		for _, line := range strings.Split(strings.TrimSpace(string(audOut)), "\n") {
			if s := strings.TrimSpace(line); s != "" {
				logFn("[NAND-AUDIT] " + s)
			}
		}
	}

	filesHash := make(map[string]string)

	// Phase 1b: Dump ALL 4 ECC + ALL 4 RAW+OOB images strictly O_RDONLY (NO ubiattach yet!)
	totalSteps := len(clovaFullMTDSpecs) * 2
	stepIdx := 0
	auditLog.WriteString("=== [2] Full ECC & RAW+OOB Dump Diagnostics ===\n")

	for _, sp := range clovaFullMTDSpecs {
		// ECC dump
		if logFn != nil {
			logFn(fmt.Sprintf("[BACKUP-FULL] Membaca ECC %s -> %s (target %d B)...", sp.Dev, sp.ECCFile, sp.ECCSize))
		}
		eccPath := filepath.Join(outDir, sp.ECCFile)
		hECC, nECC, eccStderr, derr := c.streamRemoteToLocalFileWithStderr(
			"/tmp/clova-nand-tool dump-ecc "+sp.Dev,
			eccPath,
			func(w int64) {
				if prog != nil && sp.ECCSize > 0 {
					sub := int((w * 100) / sp.ECCSize)
					if sub > 100 {
						sub = 100
					}
					overall := (stepIdx*100 + sub) * 80 / (totalSteps * 100)
					prog("Backup "+sp.ECCFile, overall, fmt.Sprintf("%.1f / %.1f MiB", float64(w)/1048576.0, float64(sp.ECCSize)/1048576.0))
				}
			},
		)
		if eccStderr != "" {
			auditLog.WriteString(eccStderr + "\n")
			if logFn != nil {
				for _, line := range strings.Split(strings.TrimSpace(eccStderr), "\n") {
					if s := strings.TrimSpace(line); s != "" {
						logFn("[NAND-ECC] " + s)
					}
				}
			}
		}
		if derr != nil {
			return nil, fmt.Errorf("dump ECC %s gagal: %w", sp.Dev, derr)
		}
		if c.streamHook == nil && nECC != sp.ECCSize {
			return nil, fmt.Errorf("ukuran %s tidak cocok: got %d B, expected %d B", sp.ECCFile, nECC, sp.ECCSize)
		}
		filesHash[sp.ECCFile] = hECC
		stepIdx++
		if logFn != nil {
			logFn(fmt.Sprintf("[BACKUP-FULL] %s OK (%d B, sha256=%s...)", sp.ECCFile, nECC, hECC[:16]))
		}

		// RAW+OOB dump
		if logFn != nil {
			logFn(fmt.Sprintf("[BACKUP-FULL] Membaca RAW+OOB %s -> %s (target %d B)...", sp.Dev, sp.RawOOBFile, sp.RawOOBSize))
		}
		rawPath := filepath.Join(outDir, sp.RawOOBFile)
		hRaw, nRaw, rawStderr, rerr := c.streamRemoteToLocalFileWithStderr(
			"/tmp/clova-nand-tool dump-raw-oob "+sp.Dev,
			rawPath,
			func(w int64) {
				if prog != nil && sp.RawOOBSize > 0 {
					sub := int((w * 100) / sp.RawOOBSize)
					if sub > 100 {
						sub = 100
					}
					overall := (stepIdx*100 + sub) * 80 / (totalSteps * 100)
					prog("Backup "+sp.RawOOBFile, overall, fmt.Sprintf("%.1f / %.1f MiB", float64(w)/1048576.0, float64(sp.RawOOBSize)/1048576.0))
				}
			},
		)
		if rawStderr != "" {
			auditLog.WriteString(rawStderr + "\n")
			if logFn != nil {
				for _, line := range strings.Split(strings.TrimSpace(rawStderr), "\n") {
					if s := strings.TrimSpace(line); s != "" {
						logFn("[NAND-RAW] " + s)
					}
				}
			}
		}
		if rerr != nil {
			return nil, fmt.Errorf("dump RAW+OOB %s gagal: %w", sp.Dev, rerr)
		}
		if c.streamHook == nil && nRaw != sp.RawOOBSize {
			return nil, fmt.Errorf("ukuran %s tidak cocok: got %d B, expected %d B", sp.RawOOBFile, nRaw, sp.RawOOBSize)
		}
		filesHash[sp.RawOOBFile] = hRaw
		stepIdx++
		if logFn != nil {
			logFn(fmt.Sprintf("[BACKUP-FULL] %s OK (%d B, sha256=%s...)", sp.RawOOBFile, nRaw, hRaw[:16]))
		}
	}

	// Write nand-audit.txt right away (safe even before UBIFS tar step)
	_ = os.WriteFile(filepath.Join(outDir, "nand-audit.txt"), []byte(auditLog.String()), 0644)

	// Phase 2: Now that all 8 untouched ECC + RAW+OOB images are safely stored on PC,
	// mount mtd1 read-only to also archive mtd1-system-backup.tar.gz & user-config-checkpoint.tar.gz
	if logFn != nil {
		logFn("[BACKUP-FULL] Semua 8 image ECC + RAW+OOB (mtd0..mtd3) aman di PC. Membuat arsip UBIFS mtd1-system-backup.tar.gz...")
	}
	_, err = c.Run(`
set -e
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
ubiattach -m 1
mkdir -p /mnt/sys
mount -t ubifs -o ro /dev/ubi0_0 /mnt/sys
`)
	if err != nil {
		return nil, fmt.Errorf("gagal mount mtd1 read-only untuk arsip UBIFS: %w", err)
	}
	unmountSys := func() {
		_, _ = c.Run("umount /mnt/sys 2>/dev/null || true; ubidetach -m 1 2>/dev/null || true")
	}

	sysTar := filepath.Join(outDir, "mtd1-system-backup.tar.gz")
	hSys, nSys, _, err := c.streamRemoteToLocalFileWithStderr("tar -czf - -C /mnt/sys .", sysTar, func(written int64) {
		if prog != nil {
			sub := int((written * 100) / (65 * 1024 * 1024))
			if sub > 100 {
				sub = 100
			}
			prog("Backup UBIFS mtd1", 80+(sub*18)/100, fmt.Sprintf("%.1f MiB tersimpan", float64(written)/1048576.0))
		}
	})
	if err != nil {
		unmountSys()
		return nil, fmt.Errorf("backup UBIFS mtd1-system-backup.tar.gz gagal: %w", err)
	}
	filesHash["mtd1-system-backup.tar.gz"] = hSys

	cfgTar := filepath.Join(outDir, "user-config-checkpoint.tar.gz")
	cfgCmd := `sh -c '
set -e
cd /mnt/sys
TARGETS=""
for p in etc/xiaozhi etc/xiaozhi-client-id etc/dropbear root/.ssh var/lib/bluetooth; do
  [ -e "$p" ] && TARGETS="$TARGETS $p"
done
if [ -z "$TARGETS" ]; then
  mkdir -p /tmp/empty_cfg
  tar -czf - -C /tmp/empty_cfg .
else
  tar -czf - $TARGETS
fi
'`
	hCfg, _, _, cerr := c.streamRemoteToLocalFileWithStderr(cfgCmd, cfgTar, nil)
	unmountSys()
	if cerr != nil {
		return nil, fmt.Errorf("checkpoint konfigurasi pengguna gagal: %w", cerr)
	}
	filesHash["user-config-checkpoint.tar.gz"] = hCfg

	if logFn != nil {
		logFn(fmt.Sprintf("[BACKUP-FULL] mtd1-system-backup.tar.gz OK (%.2f MiB, sha256=%s...)", float64(nSys)/1048576.0, hSys[:16]))
	}

	// Phase 3: Write SHA256SUMS.txt + metadata.json and re-verify ALL 10 files on PC disk!
	var sumsBuf strings.Builder
	for _, sp := range clovaFullMTDSpecs {
		sumsBuf.WriteString(fmt.Sprintf("%s  %s\n", filesHash[sp.ECCFile], sp.ECCFile))
		sumsBuf.WriteString(fmt.Sprintf("%s  %s\n", filesHash[sp.RawOOBFile], sp.RawOOBFile))
	}
	sumsBuf.WriteString(fmt.Sprintf("%s  mtd1-system-backup.tar.gz\n", filesHash["mtd1-system-backup.tar.gz"]))
	sumsBuf.WriteString(fmt.Sprintf("%s  user-config-checkpoint.tar.gz\n", filesHash["user-config-checkpoint.tar.gz"]))

	if err := os.WriteFile(filepath.Join(outDir, "SHA256SUMS.txt"), []byte(sumsBuf.String()), 0644); err != nil {
		return nil, err
	}
	man := BackupManifest{
		CreatedUTC: time.Now().UTC().Format(time.RFC3339),
		Edition:    edition.Name + " Full NAND Recovery Backup (mtd0..mtd3 ECC + RAW+OOB + UBIFS)",
		Hardware:   *hw,
		Files:      filesHash,
	}
	manBytes, _ := json.MarshalIndent(man, "", "  ")
	_ = os.WriteFile(filepath.Join(outDir, "metadata.json"), manBytes, 0644)

	if prog != nil {
		prog("Verifikasi SHA256", 99, "Memverifikasi ulang SHA256 10 file backup di disk PC...")
	}
	verifiedMap, err := VerifySHA256SumsFile(outDir, "SHA256SUMS.txt")
	if err != nil {
		return nil, fmt.Errorf("verifikasi ulang SHA256 backup lengkap di PC gagal: %w", err)
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[BACKUP-FULL] VERIFIKASI LENGKAP LULUS: %d/10 file SHA256 OK + laporan audit di nand-audit.txt!", len(verifiedMap)))
	}
	return &BackupReceipt{
		owner:               c,
		Dir:                 outDir,
		Verified:            true,
		HasRawRO:            true,
		HasConfigCheckpoint: true,
		FilesSHA256:         verifiedMap,
	}, nil
}

func parseKeyValueInt(text, key string) int {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key) {
			return parseFirstInt(strings.TrimPrefix(line, key))
		}
	}
	return 0
}

func parseFirstInt(s string) int {
	var n int
	_, _ = fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n
}

func makeUniqueBackupDir(backupRoot, baseName string) (string, error) {
	if err := os.MkdirAll(backupRoot, 0755); err != nil {
		return "", err
	}
	cand := filepath.Join(backupRoot, baseName)
	for i := 2; i < 1000; i++ {
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			if err := os.Mkdir(cand, 0755); err == nil {
				return cand, nil
			}
		}
		cand = filepath.Join(backupRoot, fmt.Sprintf("%s-%d", baseName, i))
	}
	return "", fmt.Errorf("gagal membuat folder backup unik di %s", backupRoot)
}

// FindExistingVerifiedOriginalBackup searches backupRoot (directly and inside clova-full-backup-* /
// clova-backup-* subdirectories, newest first) for an already-complete, SHA256-verified original
// Clova backup so Fresh Install preserves and reuses it without overwriting.
func FindExistingVerifiedOriginalBackup(backupRoot string, minTarBytes int64) (*BackupReceipt, error) {
	if strings.TrimSpace(backupRoot) == "" {
		return nil, fmt.Errorf("folder backup kosong")
	}
	var candidates []string
	// Check backupRoot itself first (in case user picked a specific clova-full-backup-* folder)
	candidates = append(candidates, backupRoot)

	if entries, err := os.ReadDir(backupRoot); err == nil {
		var subdirs []string
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			n := e.Name()
			if strings.HasPrefix(n, "clova-full-backup-") || strings.HasPrefix(n, "clova-backup-") {
				subdirs = append(subdirs, n)
			}
		}
		// Sort newest timestamp first (descending lexicographical order)
		sort.Sort(sort.Reverse(sort.StringSlice(subdirs)))
		for _, sd := range subdirs {
			candidates = append(candidates, filepath.Join(backupRoot, sd))
		}
	}

	for _, dir := range candidates {
		checked, err := VerifySHA256SumsFile(dir, "SHA256SUMS.txt")
		if err != nil {
			continue
		}
		if _, hasSys := checked["mtd1-system-backup.tar.gz"]; !hasSys {
			continue
		}
		// Must also contain original bootloader backup (mtd0-ecc.bin or mtd0-bootloader_boot_ro.bin)
		_, hasFullMtd0 := checked["mtd0-ecc.bin"]
		_, hasRawMtd0 := checked["mtd0-bootloader_boot_ro.bin"]
		if !hasFullMtd0 && !hasRawMtd0 {
			continue
		}
		st, err := os.Stat(filepath.Join(dir, "mtd1-system-backup.tar.gz"))
		if err != nil || st.Size() < minTarBytes {
			continue
		}
		_, hasCfg := checked["user-config-checkpoint.tar.gz"]
		return &BackupReceipt{
			Dir:                 dir,
			Verified:            true,
			HasRawRO:            true,
			HasConfigCheckpoint: hasCfg,
			FilesSHA256:         checked,
		}, nil
	}
	return nil, os.ErrNotExist
}

// BackupOriginalFirmware creates a mandatory, SHA256-verified backup of mtd1 (UBIFS tar.gz),
// optional raw mtd0/mtd2 read-only dumps, and optional isolated user-config checkpoint.
// Returns a verified BackupReceipt required by FreshInstall and UpdateFirmware.
func (c *Client) BackupOriginalFirmware(backupRoot string, hw *HardwareInfo, includeRawRO bool, includeConfigCheckpoint bool, prog ProgressFunc, logFn LogFunc) (*BackupReceipt, error) {
	reqBytes := uint64(MinCheckpointFreeBytes)
	if includeRawRO {
		reqBytes = uint64(MinBackupFreeBytes)
	}
	if err := CheckDiskSpaceFunc(backupRoot, reqBytes); err != nil {
		return nil, err
	}

	stamp := time.Now().Format("20060102-150405")
	prefix := "clova-backup-"
	if includeConfigCheckpoint && !includeRawRO {
		prefix = "clova-checkpoint-"
	}
	outDir, err := makeUniqueBackupDir(backupRoot, prefix+stamp)
	if err != nil {
		return nil, fmt.Errorf("gagal membuat folder backup: %w", err)
	}

	if logFn != nil {
		logFn(fmt.Sprintf("[BACKUP] Memulai backup wajib ke: %s", outDir))
	}

	// Mount mtd1 read-only for safe clean UBIFS backup
	_, err = c.Run(`
set -e
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
ubiattach -m 1
mkdir -p /mnt/sys
mount -t ubifs -o ro /dev/ubi0_0 /mnt/sys
`)
	if err != nil {
		return nil, fmt.Errorf("gagal mount mtd1 read-only untuk backup: %w", err)
	}
	unmountSys := func() {
		_, _ = c.Run("umount /mnt/sys 2>/dev/null || true; ubidetach -m 1 2>/dev/null || true")
	}

	filesHash := make(map[string]string)

	// 1. Backup full mtd1 UBIFS filesystem as .tar.gz
	sysTar := filepath.Join(outDir, "mtd1-system-backup.tar.gz")
	if logFn != nil {
		logFn("[BACKUP] Menyimpan isi partisi mtd1 (system UBIFS) -> mtd1-system-backup.tar.gz ...")
	}
	hSys, nSys, err := c.streamRemoteToLocalFile("tar -czf - -C /mnt/sys .", sysTar, func(written int64) {
		if prog != nil {
			pct := int((written * 100) / (65 * 1024 * 1024))
			if pct > 95 {
				pct = 95
			}
			prog("Backup mtd1", pct, fmt.Sprintf("%.1f MiB tersimpan", float64(written)/1048576.0))
		}
	})
	if err != nil {
		unmountSys()
		return nil, fmt.Errorf("backup mtd1 gagal (proses dihentikan sebelum penulisan NAND): %w", err)
	}
	minTarBytes := int64(1024 * 1024)
	if c.streamHook != nil {
		minTarBytes = 1024 // allow compact fixtures in unit tests
	}
	if nSys < minTarBytes {
		unmountSys()
		_ = os.Remove(sysTar)
		return nil, fmt.Errorf("ukuran backup mtd1 terlalu kecil (%d bytes) — backup dianggap gagal", nSys)
	}
	filesHash["mtd1-system-backup.tar.gz"] = hSys
	if prog != nil {
		prog("Backup mtd1", 100, fmt.Sprintf("%.1f MiB (SHA256 OK)", float64(nSys)/1048576.0))
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[BACKUP] mtd1-system-backup.tar.gz selesai (%.2f MiB, sha256=%s...)", float64(nSys)/1048576.0, hSys[:16]))
	}

	// 2. Optional isolated user-config checkpoint (MANDATORY for Update Firmware)
	if includeConfigCheckpoint {
		cfgTar := filepath.Join(outDir, "user-config-checkpoint.tar.gz")
		if logFn != nil {
			logFn("[BACKUP] Menyimpan checkpoint konfigurasi pengguna (/etc/xiaozhi, SSH, Bluetooth) -> user-config-checkpoint.tar.gz ...")
		}
		cfgCmd := `sh -c '
set -e
cd /mnt/sys
TARGETS=""
for p in etc/xiaozhi etc/xiaozhi-client-id etc/dropbear root/.ssh var/lib/bluetooth; do
  [ -e "$p" ] && TARGETS="$TARGETS $p"
done
if [ -z "$TARGETS" ]; then
  mkdir -p /tmp/empty_cfg
  tar -czf - -C /tmp/empty_cfg .
else
  tar -czf - $TARGETS
fi
'`
		hCfg, nCfg, cerr := c.streamRemoteToLocalFile(cfgCmd, cfgTar, nil)
		if cerr != nil {
			unmountSys()
			return nil, fmt.Errorf("checkpoint konfigurasi pengguna gagal: %w", cerr)
		}
		filesHash["user-config-checkpoint.tar.gz"] = hCfg
		if logFn != nil {
			logFn(fmt.Sprintf("[BACKUP] user-config-checkpoint.tar.gz selesai (%d bytes, sha256=%s...)", nCfg, hCfg[:16]))
		}
	}

	// Unmount mtd1 cleanly before raw MTD reads
	unmountSys()

	// 3. Optional raw read-only backup of mtd0 (bootloader) & mtd2 (nv_ro)
	if includeRawRO {
		for _, dev := range []struct {
			mtd  string
			file string
			size int64
		}{
			{"mtd0", "mtd0-bootloader_boot_ro.bin", 0x01400000},
			{"mtd2", "mtd2-nv_ro.bin", 0x00100000},
		} {
			if logFn != nil {
				logFn(fmt.Sprintf("[BACKUP] Membaca backup raw read-only %s -> %s ...", dev.mtd, dev.file))
			}
			dst := filepath.Join(outDir, dev.file)
			h, n, rerr := c.streamRemoteToLocalFile(fmt.Sprintf("dd if=/dev/%s bs=65536 2>/dev/null", dev.mtd), dst, func(written int64) {
				if prog != nil && dev.size > 0 {
					pct := int((written * 100) / dev.size)
					if pct > 100 {
						pct = 100
					}
					prog("Backup "+dev.mtd, pct, fmt.Sprintf("%.1f / %.1f MiB", float64(written)/1048576.0, float64(dev.size)/1048576.0))
				}
			})
			if rerr != nil {
				return nil, fmt.Errorf("backup raw %s gagal: %w", dev.mtd, rerr)
			}
			filesHash[dev.file] = h
			if logFn != nil {
				logFn(fmt.Sprintf("[BACKUP] %s selesai (%.2f MiB, sha256=%s...)", dev.file, float64(n)/1048576.0, h[:16]))
			}
		}
	}

	// Write SHA256SUMS.txt and metadata.json
	var sumsBuf strings.Builder
	for fname, digest := range filesHash {
		sumsBuf.WriteString(fmt.Sprintf("%s  %s\n", digest, fname))
	}
	if err := os.WriteFile(filepath.Join(outDir, "SHA256SUMS.txt"), []byte(sumsBuf.String()), 0644); err != nil {
		return nil, err
	}
	man := BackupManifest{
		CreatedUTC: time.Now().UTC().Format(time.RFC3339),
		Edition:    edition.Name + " Installer Backup",
		Hardware:   *hw,
		Files:      filesHash,
	}
	manBytes, _ := json.MarshalIndent(man, "", "  ")
	_ = os.WriteFile(filepath.Join(outDir, "metadata.json"), manBytes, 0644)

	// Re-verify backup files on PC disk before returning verified receipt!
	verifiedMap, err := VerifySHA256SumsFile(outDir, "SHA256SUMS.txt")
	if err != nil {
		return nil, fmt.Errorf("verifikasi ulang SHA256 backup di PC gagal: %w", err)
	}
	if logFn != nil {
		logFn("[BACKUP] Verifikasi integritas SHA256 backup LULUS 100%!")
	}
	return &BackupReceipt{
		Dir:                 outDir,
		Verified:            true,
		HasRawRO:            includeRawRO,
		HasConfigCheckpoint: includeConfigCheckpoint,
		FilesSHA256:         verifiedMap,
	}, nil
}

func (c *Client) streamRemoteToLocalFile(remoteCmd, localPath string, onBytes func(int64)) (string, int64, error) {
	h, n, _, err := c.streamRemoteToLocalFileWithStderr(remoteCmd, localPath, onBytes)
	return h, n, err
}

func (c *Client) streamRemoteToLocalFileWithStderr(remoteCmd, localPath string, onBytes func(int64)) (string, int64, string, error) {
	if c.streamHook != nil {
		h, n, err := c.streamHook(remoteCmd, localPath, onBytes)
		return h, n, "", err
	}
	if c.sshClient == nil {
		return "", 0, "", fmt.Errorf("koneksi SSH belum terbuka")
	}
	sess, err := c.sshClient.NewSession()
	if err != nil {
		return "", 0, "", err
	}
	defer sess.Close()

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return "", 0, "", err
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr

	if err := sess.Start(remoteCmd); err != nil {
		return "", 0, "", err
	}

	f, err := os.Create(localPath)
	if err != nil {
		return "", 0, "", err
	}
	cleanupPartial := func() {
		_ = f.Close()
		_ = os.Remove(localPath)
	}
	h := sha256.New()
	mw := io.MultiWriter(f, h)

	buf := make([]byte, 128*1024)
	var total int64
	lastReport := time.Now()
	for {
		n, rerr := stdout.Read(buf)
		if n > 0 {
			if _, werr := mw.Write(buf[:n]); werr != nil {
				cleanupPartial()
				return "", total, stderr.String(), fmt.Errorf("gagal menulis file backup ke disk (ruang disk penuh?): %w", werr)
			}
			total += int64(n)
			if onBytes != nil && time.Since(lastReport) >= 250*time.Millisecond {
				lastReport = time.Now()
				onBytes(total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			cleanupPartial()
			return "", total, stderr.String(), fmt.Errorf("koneksi terputus saat membaca stream backup: %w", rerr)
		}
	}
	if onBytes != nil {
		onBytes(total)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(localPath)
		return "", total, stderr.String(), err
	}
	if err := sess.Wait(); err != nil {
		_ = os.Remove(localPath)
		return "", total, stderr.String(), fmt.Errorf("perintah backup remote gagal (USB/SSH terputus?): %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return hex.EncodeToString(h.Sum(nil)), total, stderr.String(), nil
}

// WiFiProfile matches clova-wifi's on-device /etc/xiaozhi/wifi-profiles.json schema:
// lowercase hex-encoded raw SSID bytes and lowercase 64-hex PBKDF2-HMAC-SHA1 PSK
// (empty string for open networks).
type WiFiProfile struct {
	SSID string
	PSK  string
}

// EncodeWiFiProfile encodes an SSID and optional WPA-PSK passphrase identically
// to the proven on-device clova-wifi portal AP (hex SSID + PBKDF2-SHA1 4096x32 PSK).
func EncodeWiFiProfile(ssid, password string) WiFiProfile {
	p := WiFiProfile{SSID: hex.EncodeToString([]byte(ssid))}
	if password != "" {
		p.PSK = hex.EncodeToString(pbkdf2.Key([]byte(password), []byte(ssid), 4096, 32, sha1.New))
	}
	return p
}

// BuildWiFiProfilesJSON builds /etc/xiaozhi/wifi-profiles.json in the exact JSON
// schema consumed by clova-wifi (proven portal AP format).
func BuildWiFiProfilesJSON(ssid, password string) ([]byte, error) {
	return json.Marshal([]WiFiProfile{EncodeWiFiProfile(ssid, password)})
}

// BuildWPAConf builds /etc/xiaozhi/wpa_clova.conf using the exact proven portal
// AP network block format (hex SSID, scan_ssid=1, raw 64-hex PBKDF2 PSK or NONE)
// so special characters, UTF-8 SSIDs, hidden SSIDs, and symbol passwords work
// reliably on stock Naver wpa_supplicant without storing plaintext passwords.
func BuildWPAConf(ssid, password string) string {
	p := EncodeWiFiProfile(ssid, password)
	if p.PSK == "" {
		return fmt.Sprintf("ctrl_interface=/var/run/wpa_supplicant\nupdate_config=1\n\nnetwork={\nssid=%s\nscan_ssid=1\nkey_mgmt=NONE\n}\n", p.SSID)
	}
	return fmt.Sprintf("ctrl_interface=/var/run/wpa_supplicant\nupdate_config=1\n\nnetwork={\nssid=%s\nscan_ssid=1\nkey_mgmt=WPA-PSK\npsk=%s\n}\n", p.SSID, p.PSK)
}

// BuildConfigJSON generates clean /etc/xiaozhi/config.json with xiaozhi.me defaults and optional integrations.
func BuildConfigJSON(cfg UserConfig) ([]byte, error) {
	ota := strings.TrimSpace(cfg.OTAURL)
	if ota == "" {
		ota = DefaultOTAURL
	}
	devName := strings.TrimSpace(cfg.DeviceName)
	if devName == "" {
		devName = DefaultDevName
	}
	doc := map[string]any{
		"ota_url":             ota,
		"device_name":         devName,
		"device_plane_ws_url": strings.TrimSpace(cfg.DevicePlaneWSURL),
		"mcp_endpoint":        strings.TrimSpace(cfg.MCPEndpoint),
	}
	return json.MarshalIndent(doc, "", "  ")
}

// WakeWordOptions are the models the firmware ships in /opt/mww/model. Only one
// is ever loaded by the wake word engine, so CPU and RAM stay flat.
var WakeWordOptions = []struct {
	Name  string
	Label string
}{
	{Name: "alexa", Label: "Alexa (bawaan)"},
	{Name: "jarvis", Label: "Jarvis"},
}

// NormalizeWakeWord maps a user-supplied value onto a shipped model. An empty
// value means "keep the built-in default".
func NormalizeWakeWord(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" || value == DefaultWakeWord {
		return "", nil
	}
	for _, option := range WakeWordOptions {
		if value == option.Name {
			return option.Name, nil
		}
	}
	return "", fmt.Errorf("kata pemicu %q tidak tersedia pada firmware ini", strings.TrimSpace(raw))
}

// BuildWakeWordJSON renders the file the firmware client reads on start-up.
func BuildWakeWordJSON(name string) ([]byte, error) {
	normalized, err := NormalizeWakeWord(name)
	if err != nil {
		return nil, err
	}
	if normalized == "" {
		return nil, nil
	}
	return json.MarshalIndent(map[string]any{"wake_word": normalized}, "", "  ")
}

// applyWakeWordOnMountedSys writes the chosen wake word into the mounted system
// partition. The default is represented by the absence of the file, so the
// firmware keeps its built-in fallback.
func (c *Client) applyWakeWordOnMountedSys(cfg UserConfig, logFn LogFunc) error {
	payload, err := BuildWakeWordJSON(cfg.WakeWord)
	if err != nil {
		return err
	}
	if payload == nil {
		if _, err := c.Run(fmt.Sprintf("rm -f '%s'", "/mnt/sys"+WakeWordConfigPath)); err != nil {
			return err
		}
		if logFn != nil {
			logFn("[CFG] Kata pemicu memakai bawaan firmware (Alexa).")
		}
		return nil
	}
	if err := c.writeRemoteFile("/mnt/sys"+WakeWordConfigPath, append(payload, '\n'), "0600"); err != nil {
		return err
	}
	normalized, _ := NormalizeWakeWord(cfg.WakeWord)
	if logFn != nil {
		logFn(fmt.Sprintf("[CFG] Kata pemicu '%s' disimpan (0600).", normalized))
	}
	return nil
}

func GenerateUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (c *Client) writeRemoteFile(remotePath string, content []byte, mode string) error {
	cmd := fmt.Sprintf("mkdir -p \"$(dirname '%s')\" && cat > '%s' && chmod %s '%s'", remotePath, remotePath, mode, remotePath)
	stdout, stderr, _, err := c.RunDetailedWithStdin(cmd, bytes.NewReader(content))
	if err != nil {
		return fmt.Errorf("gagal menulis %s: %v (stdout=%q stderr=%q)", remotePath, err, strings.TrimSpace(string(stdout)), strings.TrimSpace(string(stderr)))
	}
	return nil
}

func (c *Client) applyUserConfigOnMountedSys(cfg UserConfig, freshClientID bool, logFn LogFunc) error {
	if freshClientID {
		uid := GenerateUUIDv4()
		if err := c.writeRemoteFile("/mnt/sys/etc/xiaozhi/client-id", []byte(uid+"\n"), "0644"); err != nil {
			return err
		}
		if logFn != nil {
			logFn("[CFG] Client-Id UUID unik baru dibuat untuk perangkat ini.")
		}
	}

	if ssid := strings.TrimSpace(cfg.WiFiSSID); ssid != "" {
		wpa := BuildWPAConf(ssid, cfg.WiFiPassword)
		if err := c.writeRemoteFile("/mnt/sys/etc/xiaozhi/wpa_clova.conf", []byte(wpa), "0600"); err != nil {
			return err
		}
		profilesJSON, err := BuildWiFiProfilesJSON(ssid, cfg.WiFiPassword)
		if err != nil {
			return err
		}
		if err := c.writeRemoteFile("/mnt/sys"+WiFiProfilesPath, profilesJSON, "0600"); err != nil {
			return err
		}
		if logFn != nil {
			logFn(fmt.Sprintf("[CFG] Konfigurasi Wi-Fi '%s' disimpan (wpa_clova.conf & wifi-profiles.json, 0600).", ssid))
		}
	}

	cfgBytes, err := BuildConfigJSON(cfg)
	if err != nil {
		return err
	}
	if err := c.writeRemoteFile("/mnt/sys/etc/xiaozhi/config.json", append(cfgBytes, '\n'), "0600"); err != nil {
		return err
	}
	if logFn != nil {
		if strings.TrimSpace(cfg.DevicePlaneWSURL) == "" {
			logFn("[CFG] Mode standar Xiaozhi/Tenclass (xiaozhi.me) diterapkan.")
		} else {
			logFn("[CFG] Mode Xiaozhi/Tenclass + Optional Device Plane diterapkan.")
		}
	}

	// The wake word lives in its own file so config.json — Genius MCP and Device
	// Plane included — is never rewritten when the choice changes.
	if err := c.applyWakeWordOnMountedSys(cfg, logFn); err != nil {
		return err
	}

	if cfg.EnableSSH && strings.TrimSpace(cfg.SSHPublicKey) != "" {
		pub := strings.TrimSpace(cfg.SSHPublicKey) + "\n"
		if err := c.writeRemoteFile("/mnt/sys/root/.ssh/authorized_keys", []byte(pub), "0600"); err != nil {
			return err
		}
		if err := c.writeRemoteFile("/mnt/sys/etc/xiaozhi/enable_ssh", []byte("1\n"), "0644"); err != nil {
			return err
		}
		if strings.TrimSpace(cfg.SSHAllowedIPs) != "" {
			lines := strings.ReplaceAll(strings.TrimSpace(cfg.SSHAllowedIPs), ",", "\n") + "\n"
			if err := c.writeRemoteFile("/mnt/sys/etc/xiaozhi/ssh_allowed_ips", []byte(lines), "0644"); err != nil {
				return err
			}
		}
		if logFn != nil {
			logFn("[CFG] SSH maintenance (key-only) diaktifkan dengan public key pengguna.")
		}
	} else if freshClientID || !cfg.EnableSSH {
		// Explicitly ensure SSH stays OFF when disabled
		_, _ = c.Run("rm -f /mnt/sys/etc/xiaozhi/enable_ssh /mnt/sys/etc/xiaozhi/ssh_allowed_ips")
	}
	return nil
}

func (c *Client) streamTarGzToMountedSys(tarGzPath string, prog ProgressFunc, stageName string) error {
	rawFile, err := os.Open(tarGzPath)
	if err != nil {
		return err
	}
	defer rawFile.Close()

	st, err := rawFile.Stat()
	if err != nil {
		return err
	}
	totalGz := st.Size()

	gz, err := gzip.NewReader(rawFile)
	if err != nil {
		return fmt.Errorf("file tar.gz rusak (%s): %w", filepath.Base(tarGzPath), err)
	}
	defer gz.Close()

	if c.sshClient == nil {
		return fmt.Errorf("koneksi SSH belum terbuka")
	}
	sess, err := c.sshClient.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	if err := sess.Start("set -e; tar -xf - -C /mnt/sys"); err != nil {
		return err
	}

	buf := make([]byte, 256*1024)
	lastPct := -1
	for {
		n, rerr := gz.Read(buf)
		if n > 0 {
			if _, werr := stdin.Write(buf[:n]); werr != nil {
				_ = stdin.Close()
				return fmt.Errorf("gagal menulis stream tar ke NAND: %w", werr)
			}
			if pos, serr := rawFile.Seek(0, io.SeekCurrent); serr == nil && totalGz > 0 {
				pct := int((pos * 100) / totalGz)
				if pct > 100 {
					pct = 100
				}
				if prog != nil && pct != lastPct {
					lastPct = pct
					prog(stageName, pct, fmt.Sprintf("%.1f / %.1f MiB", float64(pos)/1048576.0, float64(totalGz)/1048576.0))
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = stdin.Close()
			return fmt.Errorf("gagal membaca tar.gz: %w", rerr)
		}
	}
	_ = stdin.Close()
	if err := sess.Wait(); err != nil {
		return fmt.Errorf("ekstraksi tar ke mtd1 gagal: %v (stdout=%q stderr=%q)", err, strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()))
	}
	if prog != nil {
		prog(stageName, 100, "Ekstraksi selesai, menyinkronkan NAND...")
	}
	return nil
}

// DeviceMACFromCheckpoint reads the unit's own wlan MAC back out of the
// checkpoint the installer just made of that unit.
//
// It exists because the RAM-boot session cannot answer the question: the
// initrd carries only the RNDIS gadget modules, so there is no wlan0 to read
// and /sys/class/net/wlan0/address comes back empty. Without this the run ends
// with no idea which unit it touched, and a later LAN scan has nothing to match
// on — which is how the installer once pointed at a different Clova.
//
// The device's own record is used, not a value derived here: /etc/xiaozhi/
// device_id is what the unit wrote about itself. It is read from the verified
// config checkpoint first (small, and always present for an update), falling
// back to the system backup for a fresh install, where no config checkpoint is
// taken. Empty means the unit has never been activated and has no record.
func DeviceMACFromCheckpoint(receipt *BackupReceipt) string {
	if receipt == nil {
		return ""
	}
	const member = "etc/xiaozhi/device_id"
	for _, name := range []string{"user-config-checkpoint.tar.gz", "mtd1-system-backup.tar.gz"} {
		mac := readTarGzMember(filepath.Join(receipt.Dir, name), member)
		if mac = normalizeRealWiFiMAC(mac); mac != "" {
			return mac
		}
	}
	return ""
}

// readTarGzMember returns the contents of one member, or "" when the archive or
// the member is absent. It stops at the member instead of reading the whole
// archive, so the 140 MB system backup is not decompressed for one small file.
func readTarGzMember(path, member string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return ""
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return ""
		}
		if strings.TrimPrefix(strings.TrimPrefix(hdr.Name, "./"), "/") != member {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 128))
		if err != nil {
			return ""
		}
		return string(b)
	}
}

// normalizeDeviceMAC accepts only a plausible MAC, so a placeholder or a
// half-written file can never be mistaken for the unit's identity.
func normalizeDeviceMAC(raw string) string {
	mac := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "-", ":"))
	if !macPattern.MatchString(mac) {
		return ""
	}
	return mac
}

// normalizeRealWiFiMAC validates format and hardware provenance of a Wi-Fi MAC:
// it rejects empty, malformed, zero, broadcast, multicast (bit 0x01), and
// locally-administered virtual MACs (bit 0x02, e.g. USB RNDIS gadget usb0).
func normalizeRealWiFiMAC(raw string) string {
	mac := normalizeDeviceMAC(raw)
	if isPlaceholderWiFiMAC(mac) {
		return ""
	}
	b, err := hex.DecodeString(mac[:2])
	if err != nil || len(b) != 1 {
		return ""
	}
	if (b[0] & 0x03) != 0 {
		return ""
	}
	return mac
}

// NormalizeRealWiFiMAC exposes real hardware Wi-Fi MAC validation for callers
// and regression tests.
func NormalizeRealWiFiMAC(raw string) string {
	return normalizeRealWiFiMAC(raw)
}

// ProbeDeviceWiFiMACReadOnly reads the live USB unit's real Wi-Fi MAC from
// validated sources (wlan0 sysfs first, then read-only /mnt/sys/etc/xiaozhi/device_id),
// rejecting virtual RNDIS usb0 MACs and malformed/placeholder strings. Never
// writes to NAND.
func (c *Client) ProbeDeviceWiFiMACReadOnly() (string, string) {
	if c == nil {
		return "", ""
	}
	out, _, code, err := c.RunDetailed(`
set -e
if [ -r /sys/class/net/wlan0/address ]; then
  echo "WLAN0=$(cat /sys/class/net/wlan0/address 2>/dev/null || true)"
fi
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
if ubiattach -m 1 >/dev/null 2>&1; then
  mkdir -p /mnt/sys
  if mount -t ubifs -o ro /dev/ubi0_0 /mnt/sys >/dev/null 2>&1; then
    if [ -f /mnt/sys/etc/xiaozhi/device_id ] && [ ! -L /mnt/sys/etc/xiaozhi/device_id ]; then
      echo "DEVID=$(head -c 64 /mnt/sys/etc/xiaozhi/device_id 2>/dev/null || true)"
    fi
    umount /mnt/sys 2>/dev/null || true
  fi
  ubidetach -m 1 2>/dev/null || true
fi
`)
	if err != nil || code != 0 {
		return "", ""
	}
	var wlanMAC, devIDMAC string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "WLAN0="); ok {
			wlanMAC = normalizeRealWiFiMAC(v)
		} else if v, ok := strings.CutPrefix(line, "DEVID="); ok {
			devIDMAC = normalizeRealWiFiMAC(v)
		}
	}
	if wlanMAC != "" {
		return wlanMAC, "wlan0"
	}
	if devIDMAC != "" {
		return devIDMAC, "mtd1:/etc/xiaozhi/device_id"
	}
	return "", ""
}

var macPattern = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// VendorTreePath is the stock vendor firmware tree. It is the part of the
// rootfs this project does not own and must not redistribute, so a Tier 4
// package ships none of it and takes the device's own copy instead.
const VendorTreePath = "system/workdir"

// VendorTreeRequired are the only files under VendorTreePath the boot chain
// reaches: /etc/init.d/S05linkplay.sh sources evn_amlogic.sh, which copies
// lib/alsa to /tmp as the ALSA config and misc/config as the mplayer home.
// Everything else in the tree is read by vendor binaries this project never
// starts, so the tree can be smaller than the stock one and still boot.
var VendorTreeRequired = []string{
	"system/workdir/evn_amlogic.sh",
	"system/workdir/misc/config",
	"system/workdir/lib/alsa/alsa.conf",
}

// vendorRequireList renders VendorTreeRequired as a shell word list.
func vendorRequireList() string {
	return " " + strings.Join(VendorTreeRequired, " ")
}

// vendorKeepScript moves the device's own vendor tree aside and refuses the
// update outright when the files the boot chain reads are not there. It runs
// before anything is wiped, so a device that cannot supply the tree is left
// untouched rather than flashed with a rootfs that cannot configure ALSA.
//
// The move is a rename inside the same filesystem, not a copy: the stock tree
// is ~48 MB and does not fit in the RAM boot session's tmpfs. /mnt/sys/* does
// not match a dotfile, so .clova-vendor survives the wipe that follows.
func vendorKeepScript() string {
	return `
# Tier 4: this package ships no vendor tree, so the device's own tree is the
# only copy. A run interrupted between the park and the restore leaves the tree
# at .clova-vendor with system/workdir gone, so put it back first and a retry
# heals instead of refusing.
if [ ! -e /mnt/sys/system/workdir ] && [ -e /mnt/sys/.clova-vendor ]; then
  mkdir -p /mnt/sys/system
  mv /mnt/sys/.clova-vendor /mnt/sys/system/workdir
fi
rm -rf /mnt/sys/.clova-vendor
# Refuse before wiping if the files the boot chain reads are absent.
for f in` + vendorRequireList() + `; do
  [ -e "/mnt/sys/$f" ] || { echo "VENDOR_TREE_MISSING:$f"; exit 1; }
done
mv /mnt/sys/system/workdir /mnt/sys/.clova-vendor
`
}

// vendorRestoreScript puts the device's own vendor tree back over the newly
// written rootfs and re-checks it, so a restore that silently did nothing is
// caught here instead of at the next boot.
func vendorRestoreScript() string {
	return `
rm -rf /mnt/sys/system/workdir
mkdir -p /mnt/sys/system
mv /mnt/sys/.clova-vendor /mnt/sys/system/workdir
for f in` + vendorRequireList() + `; do
  [ -e "/mnt/sys/$f" ] || { echo "VENDOR_TREE_LOST:$f"; exit 1; }
done
`
}

// ConfigureOnly updates Wi-Fi, OTA/MCP/Device Plane config, and optional SSH without reflashing rootfs.
func (c *Client) ConfigureOnly(cfg UserConfig, logFn LogFunc) error {
	if logFn != nil {
		logFn("[CFG] Mount mtd1 untuk pembaruan konfigurasi tanpa reflash...")
	}
	_, err := c.Run(`
set -e
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
ubiattach -m 1
mkdir -p /mnt/sys
mount -t ubifs /dev/ubi0_0 /mnt/sys
`)
	if err != nil {
		return fmt.Errorf("gagal mount mtd1: %w", err)
	}

	if err := c.applyUserConfigOnMountedSys(cfg, false, logFn); err != nil {
		_, _ = c.Run("umount /mnt/sys 2>/dev/null || true; ubidetach -m 1 2>/dev/null || true")
		return err
	}

	_, err = c.Run(`
set -e
sync
umount /mnt/sys
ubidetach -m 1 2>/dev/null || true
(sleep 1; reboot -f) >/dev/null 2>&1 &
`)
	if err != nil {
		return err
	}
	if logFn != nil {
		logFn("[DONE] Konfigurasi berhasil diperbarui! Clova sedang reboot...")
	}
	return nil
}

// RestoreOriginalFirmware restores a previously verified backup folder (mtd1-system-backup.tar.gz)
// back onto mtd1 without touching mtd0, mtd2, or mtd3.
// ResolveRestoreBackupDir resolves a selected folder to a concrete backup
// directory containing SHA256SUMS.txt and mtd1-system-backup.tar.gz.
func ResolveRestoreBackupDir(selectedDir string) (string, error) {
	selectedDir = strings.TrimSpace(selectedDir)
	if selectedDir == "" {
		return "", fmt.Errorf("pilih folder backup original (berisi mtd1-system-backup.tar.gz & SHA256SUMS.txt) terlebih dahulu")
	}
	if isRegularFile(filepath.Join(selectedDir, backupManifestName)) {
		return selectedDir, nil
	}
	entries, err := os.ReadDir(selectedDir)
	if err != nil {
		return "", fmt.Errorf("gagal membaca folder backup %s: %w", selectedDir, err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))

	var matches, fullMatches []string
	for _, name := range names {
		dir := filepath.Join(selectedDir, name)
		if !isRegularFile(filepath.Join(dir, backupManifestName)) || !isRegularFile(filepath.Join(dir, system121)) {
			continue
		}
		matches = append(matches, dir)
		if isRegularFile(filepath.Join(dir, "mtd2-ecc.bin")) || strings.HasPrefix(name, "clova-full-backup-") {
			fullMatches = append(fullMatches, dir)
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("tidak ditemukan %s dan %s di %s maupun di subfolder backup langsung di dalamnya", backupManifestName, system121, selectedDir)
	case 1:
		return matches[0], nil
	default:
		if len(fullMatches) == 1 {
			return fullMatches[0], nil
		}
		shown := make([]string, 0, len(matches))
		for i, m := range matches {
			if i >= 5 {
				shown = append(shown, fmt.Sprintf("+%d lagi", len(matches)-5))
				break
			}
			shown = append(shown, filepath.Base(m))
		}
		return "", fmt.Errorf("ditemukan %d subfolder backup di %s (%s) ? pilih langsung subfolder backup spesifik yang ingin di-restore agar tidak salah unit/waktu",
			len(matches), selectedDir, strings.Join(shown, ", "))
	}
}

func (c *Client) RestoreOriginalFirmware(backupDir string, prog ProgressFunc, logFn LogFunc) error {
	resolved, err := ResolveRestoreBackupDir(backupDir)
	if err != nil {
		return fmt.Errorf("verifikasi folder backup GAGAL ? restore dibatalkan demi keamanan: %w", err)
	}
	if resolved != backupDir && logFn != nil {
		logFn(fmt.Sprintf("[RESTORE] Subfolder backup terdeteksi otomatis: %s", resolved))
	}
	backupDir = resolved
	if logFn != nil {
		logFn(fmt.Sprintf("[RESTORE] Memverifikasi SHA256SUMS.txt di folder backup: %s", backupDir))
	}
	sums, err := VerifySHA256SumsFile(backupDir, "SHA256SUMS.txt")
	if err != nil {
		return fmt.Errorf("verifikasi integritas backup GAGAL — restore dibatalkan demi keamanan: %w", err)
	}
	if len(sums[system121]) != 64 {
		return fmt.Errorf("arsip sistem tidak terverifikasi")
	}
	if _, ok := sums["mtd2-ecc.bin"]; ok {
		if err := c.matchFresh(backupDir); err != nil {
			return err
		}
	}
	tarPath := filepath.Join(backupDir, "mtd1-system-backup.tar.gz")
	if _, err := os.Stat(tarPath); err != nil {
		return fmt.Errorf("file mtd1-system-backup.tar.gz tidak ditemukan di %s", backupDir)
	}

	if logFn != nil {
		logFn("[RESTORE] SHA256 backup VALID! Menyiapkan partisi mtd1 untuk restore...")
	}
	_, err = c.Run(`
set -e
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
ubiattach -m 1
mkdir -p /mnt/sys
mount -t ubifs /dev/ubi0_0 /mnt/sys
rm -rf /mnt/sys/* /mnt/sys/.cg-new /mnt/sys/.cg-old /mnt/sys/.hashes
`)
	if err != nil {
		return fmt.Errorf("gagal menyiapkan mtd1 untuk restore: %w", err)
	}

	if err := c.streamTarGzToMountedSys(tarPath, prog, "Restore Original"); err != nil {
		return err
	}

	_, err = c.Run(`
set -e
sync
umount /mnt/sys
ubidetach -m 1 2>/dev/null || true
echo "RESTORE_DONE"
(sleep 1; reboot -f) >/dev/null 2>&1 &
`)
	if err != nil {
		return fmt.Errorf("gagal finalisasi restore mtd1: %w", err)
	}
	if logFn != nil {
		logFn("[DONE] Restore Original Firmware BERHASIL! Bootloader (mtd0/2/3) tetap utuh. Clova sedang reboot...")
	}
	return nil
}
