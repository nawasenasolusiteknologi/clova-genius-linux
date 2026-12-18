//go:build linux

package netcfg

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	ClovaIP      = "192.168.77.1"
	HostIP       = "192.168.77.2"
	HostNetmask  = "255.255.255.252"
	ExpectedMAC  = "02-43-4C-56-00-02"
	ClovaSSHAddr = "192.168.77.1:22"
)

const expectedMACColon = "02:43:4c:56:00:02"

func IsSSHReachable() bool {
	c, err := net.DialTimeout("tcp", ClovaSSHAddr, 1200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// FindClovaRNDISAdapter locates the Linux network interface created by the
// Clova RNDIS gadget, matched by its deterministic host MAC so the user's
// real NIC is never touched.
func FindClovaRNDISAdapter() (string, error) {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return "", fmt.Errorf("gagal membaca /sys/class/net: %w", err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join("/sys/class/net", e.Name(), "address"))
		if err != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(string(b)), expectedMACColon) {
			return e.Name(), nil
		}
	}
	return "", fmt.Errorf("adapter USB RNDIS Clova (MAC %s) belum muncul di Linux", expectedMACColon)
}

func runIP(args ...string) (string, error) {
	cmd := exec.Command("ip", args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func isPermissionText(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "permission denied") ||
		strings.Contains(s, "operation not permitted") ||
		strings.Contains(s, "rtnetlink answers: operation not permitted")
}

// ConfigureRNDIS waits for the Clova RNDIS interface (bound by the kernel
// rndis_host driver), assigns 192.168.77.2/30 without a default gateway, and
// waits until Dropbear SSH on 192.168.77.1:22 answers.
func ConfigureRNDIS(ctx context.Context, logFn func(string)) error {
	log := func(msg string) {
		if logFn != nil {
			logFn(msg)
		}
	}
	if IsSSHReachable() {
		log("[NET] Koneksi USB RNDIS SSH (192.168.77.1:22) sudah aktif.")
		return nil
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return fmt.Errorf("perintah 'ip' (iproute2) tidak ditemukan; pasang paket iproute2 dulu")
	}

	deadline := time.Now().Add(45 * time.Second)
	configuredIface := ""

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if IsSSHReachable() {
			log("[NET] SSH RAM Linux siap di 192.168.77.1:22!")
			return nil
		}

		iface, err := FindClovaRNDISAdapter()
		if err == nil && iface != "" && iface != configuredIface {
			log(fmt.Sprintf("[NET] Adapter RNDIS terdeteksi: '%s' — mengatur IP %s/30...", iface, HostIP))

			// Keep NetworkManager from running DHCP on this point-to-point
			// link and removing our static address. Best effort only.
			nmCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = exec.CommandContext(nmCtx, "nmcli", "device", "set", iface, "managed", "no").Run()
			cancel()

			if out, err := runIP("link", "set", iface, "up"); err != nil {
				if isPermissionText(out) {
					return fmt.Errorf("permission denied mengatur interface %s: jalankan installer dengan sudo", iface)
				}
				log(fmt.Sprintf("[NET] Peringatan ip link set %s up (%v): %s — mencoba ulang...", iface, err, out))
			} else if out, err := runIP("addr", "add", HostIP+"/30", "dev", iface); err != nil &&
				!strings.Contains(strings.ToLower(out), "file exists") {
				if isPermissionText(out) {
					return fmt.Errorf("permission denied memasang IP %s/30 di %s: jalankan installer dengan sudo", HostIP, iface)
				}
				log(fmt.Sprintf("[NET] Peringatan ip addr add (%v): %s — mencoba ulang...", err, out))
			} else {
				configuredIface = iface
				log(fmt.Sprintf("[NET] IP %s/30 berhasil diterapkan pada '%s'.", HostIP, iface))
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(700 * time.Millisecond):
		}
	}

	return fmt.Errorf("timeout menunggu jaringan USB RNDIS Clova (192.168.77.1:22). Pastikan kabel USB terhubung langsung ke port USB-A PC dan driver rndis_host termuat (lsmod | grep rndis)")
}
