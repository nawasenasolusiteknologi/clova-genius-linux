//go:build windows

package sshflash

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// DefaultCheckDiskSpace verifies that the filesystem hosting dir has at least requiredBytes free.
func DefaultCheckDiskSpace(dir string, requiredBytes uint64) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	// Walk up until an existing directory is found (in case backups/ doesn't exist yet)
	probe := abs
	for {
		if _, err := os.Stat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	pUTF16, err := windows.UTF16PtrFromString(probe)
	if err != nil {
		return err
	}
	var freeBytesAvail, totalBytes, totalFreeBytes uint64
	if err := windows.GetDiskFreeSpaceEx(pUTF16, &freeBytesAvail, &totalBytes, &totalFreeBytes); err != nil {
		return fmt.Errorf("gagal memeriksa ruang kosong disk pada %s: %w", probe, err)
	}
	if freeBytesAvail < requiredBytes {
		return fmt.Errorf("ruang penyimpanan tidak cukup di %s: tersedia %.1f MiB, dibutuhkan minimal %.1f MiB untuk backup wajib",
			probe, float64(freeBytesAvail)/1048576.0, float64(requiredBytes)/1048576.0)
	}
	return nil
}
