//go:build windows

package netcfg

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const (
	ClovaIP      = "192.168.77.1"
	HostIP       = "192.168.77.2"
	HostNetmask  = "255.255.255.252"
	ExpectedMAC  = "02-43-4C-56-00-02"
	ClovaSSHAddr = "192.168.77.1:22"
)

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}

func IsSSHReachable() bool {
	c, err := net.DialTimeout("tcp", ClovaSSHAddr, 1200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// FindClovaRNDISAdapter locates the Windows network adapter created by our Clova RNDIS gadget.
// Targets exact deterministic host MAC 02-43-4C-56-00-02 first so it NEVER touches the user's real NIC.
func FindClovaRNDISAdapter() (string, error) {
	ps := `
$a = Get-NetAdapter | Where-Object { $_.MacAddress -eq '02-43-4C-56-00-02' } | Select-Object -First 1
if (-not $a) {
  $a = Get-NetAdapter | Where-Object {
    ($_.InterfaceDescription -match 'Remote NDIS|Clova USB RNDIS|RNDIS') -and ($_.Status -ne 'Not Present')
  } | Select-Object -First 1
}
if ($a) { Write-Output $a.Name }
`
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gagal mencari adapter RNDIS Windows: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	name := strings.TrimSpace(string(out))
	if name == "" {
		return "", fmt.Errorf("adapter USB RNDIS Clova belum muncul di Windows")
	}
	return name, nil
}

// ConfigureRNDIS waits for Clova RNDIS network adapter, configures 192.168.77.2/30
// without setting a default gateway, and waits until Dropbear SSH on 192.168.77.1:22 answers.
func ConfigureRNDIS(ctx context.Context, logFn func(string)) error {
	if IsSSHReachable() {
		if logFn != nil {
			logFn("[NET] Koneksi USB RNDIS SSH (192.168.77.1:22) sudah aktif.")
		}
		return nil
	}

	deadline := time.Now().Add(45 * time.Second)
	ipConfigured := false
	var lastAdapter string

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if IsSSHReachable() {
			if logFn != nil {
				logFn("[NET] SSH RAM Linux siap di 192.168.77.1:22!")
			}
			return nil
		}

		adapter, err := FindClovaRNDISAdapter()
		if err == nil && adapter != "" && (!ipConfigured || adapter != lastAdapter) {
			lastAdapter = adapter
			if logFn != nil {
				logFn(fmt.Sprintf("[NET] Adapter RNDIS terdeteksi: '%s' — mengatur IP %s/30...", adapter, HostIP))
			}
			cmd := exec.Command("netsh", "interface", "ip", "set", "address",
				fmt.Sprintf("name=%s", adapter), "static", HostIP, HostNetmask)
			hideWindow(cmd)
			out, nerr := cmd.CombinedOutput()
			if nerr != nil {
				if logFn != nil {
					logFn(fmt.Sprintf("[NET] Peringatan netsh (%v): %s — mencoba ulang...", nerr, strings.TrimSpace(string(out))))
				}
			} else {
				ipConfigured = true
				if logFn != nil {
					logFn(fmt.Sprintf("[NET] IP %s (%s) berhasil diterapkan pada '%s'.", HostIP, HostNetmask, adapter))
				}
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
	}

	return fmt.Errorf("timeout menunggu jaringan USB RNDIS Clova (192.168.77.1:22). Pastikan kabel USB terhubung langsung ke port USB-A PC")
}
