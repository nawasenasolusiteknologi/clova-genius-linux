//go:build !windows && !linux

package netcfg

import (
	"context"
	"fmt"
)

const (
	ClovaIP      = "192.168.77.1"
	HostIP       = "192.168.77.2"
	HostNetmask  = "255.255.255.252"
	ExpectedMAC  = "02-43-4C-56-00-02"
	ClovaSSHAddr = "192.168.77.1:22"
)

func IsSSHReachable() bool {
	return false
}

func FindClovaRNDISAdapter() (string, error) {
	return "", fmt.Errorf("auto-konfigurasi RNDIS hanya berjalan di Windows dan Linux")
}

func ConfigureRNDIS(ctx context.Context, logFn func(string)) error {
	return fmt.Errorf("auto-konfigurasi RNDIS hanya berjalan di Windows dan Linux")
}
