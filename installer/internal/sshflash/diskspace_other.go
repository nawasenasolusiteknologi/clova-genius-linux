//go:build !windows

package sshflash

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// DefaultCheckDiskSpace verifies that the filesystem hosting dir has at least requiredBytes free.
func DefaultCheckDiskSpace(dir string, requiredBytes uint64) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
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
	var st syscall.Statfs_t
	if err := syscall.Statfs(probe, &st); err != nil {
		return fmt.Errorf("gagal memeriksa ruang kosong disk pada %s: %w", probe, err)
	}
	avail := st.Bavail * uint64(st.Bsize)
	if avail < requiredBytes {
		return fmt.Errorf("ruang penyimpanan tidak cukup di %s: tersedia %.1f MiB, dibutuhkan minimal %.1f MiB untuk backup wajib",
			probe, float64(avail)/1048576.0, float64(requiredBytes)/1048576.0)
	}
	return nil
}
