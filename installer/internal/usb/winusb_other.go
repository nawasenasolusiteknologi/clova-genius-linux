//go:build !windows && !linux

package usb

import "fmt"

func DetectClovaDevices() DetectedDevice {
	return DetectedDevice{State: StateDisconnected}
}

func OpenUBoot(devicePath string) (Transport, error) {
	return nil, fmt.Errorf("WinUSB native hanya tersedia di Windows 10/11 64-bit")
}

func LaunchDriverInstaller(baseDir string, logFn func(string)) error {
	return fmt.Errorf("installer driver WinUSB hanya tersedia di Windows 10/11 64-bit")
}
