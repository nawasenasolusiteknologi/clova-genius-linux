//go:build !windows && !linux

package usb

import "fmt"

func DetectClovaDevices() DetectedDevice {
	return DetectedDevice{State: StateDisconnected}
}

func OpenUBoot(devicePath string) (Transport, error) {
	return nil, fmt.Errorf("backend USB U-Boot hanya tersedia di Windows dan Linux")
}

func LaunchDriverInstaller(baseDir string, logFn func(string)) error {
	return fmt.Errorf("installer driver hanya tersedia di Windows")
}
