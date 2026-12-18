package sshflash

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DryRunReport is the result of assembling a fresh-install image locally
// from an existing verified backup, without touching any device.
type DryRunReport struct {
	BackupDir    string
	Revision     string
	FileCount    int
	LinkCount    int
	PayloadBytes int64
	ClientSHA256 string
	BackupFiles  int
}

// DryRunFresh assembles the complete fresh-install image in memory from a
// local backup folder and the firmware payload, running every host-side
// gate make121 applies (factory revision detection, vendor component
// selection, ELF/module ABI checks, boot-sound decode, client assembly).
// It never connects to a device and never writes NAND.
func DryRunFresh(fwDir, backupDir string, cfg UserConfig) (*DryRunReport, error) {
	dir, err := resolveDryRunBackupDir(backupDir)
	if err != nil {
		return nil, err
	}
	rep := &DryRunReport{BackupDir: dir}
	if _, err := os.Stat(filepath.Join(dir, "SHA256SUMS.txt")); err == nil {
		verified, err := VerifySHA256SumsFile(dir, "SHA256SUMS.txt")
		if err != nil {
			return nil, fmt.Errorf("verifikasi SHA256 folder backup gagal: %w", err)
		}
		rep.BackupFiles = len(verified)
	}
	m, err := make121(fwDir, dir, cfg, decode121)
	if err != nil {
		return nil, err
	}
	rep.Revision = m.rev
	rep.FileCount = len(m.files)
	rep.LinkCount = len(m.links)
	rep.PayloadBytes = m.payload()
	if client, ok := m.files["usr/local/bin/clova-xiaozhi-v2"]; ok {
		rep.ClientSHA256 = digest121(client)
	}
	return rep, nil
}

// resolveDryRunBackupDir accepts either a backup folder itself (containing
// mtd1-system-backup.tar.gz) or a parent holding exactly one such folder.
func resolveDryRunBackupDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", fmt.Errorf("folder backup wajib diisi (-backup-dir)")
	}
	if _, err := os.Stat(filepath.Join(dir, system121)); err == nil {
		return dir, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("folder backup tidak bisa dibaca: %w", err)
	}
	var found []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sub := filepath.Join(dir, e.Name())
		if _, err := os.Stat(filepath.Join(sub, system121)); err == nil {
			found = append(found, sub)
		}
	}
	sort.Strings(found)
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", fmt.Errorf("tidak ada %s di %s atau subfoldernya", system121, dir)
	default:
		return "", fmt.Errorf("ada %d folder backup di %s; tunjuk satu folder spesifik dengan -backup-dir", len(found), dir)
	}
}

// RestoreDryRunReport is the result of validating a backup folder for
// Restore Original locally, without touching any device.
type RestoreDryRunReport struct {
	BackupDir   string
	BackupFiles int
	HasIdentity bool
	TarEntries  int
	TarBytes    int64
	HasWorkdir  bool
	HasInit     bool
}

// DryRunRestore runs every host-side gate RestoreOriginalFirmware applies
// before connecting: folder resolution, SHA256 verification of the whole
// backup, system archive presence in the manifest, and a full scan of the
// archive for unsafe paths. The mtd2 identity match itself needs the
// device and still happens inside the real restore.
func DryRunRestore(backupDir string) (*RestoreDryRunReport, error) {
	dir, err := ResolveRestoreBackupDir(backupDir)
	if err != nil {
		return nil, err
	}
	sums, err := VerifySHA256SumsFile(dir, "SHA256SUMS.txt")
	if err != nil {
		return nil, fmt.Errorf("verifikasi integritas backup gagal: %w", err)
	}
	if len(sums[system121]) != 64 {
		return nil, fmt.Errorf("arsip sistem tidak terverifikasi di SHA256SUMS.txt")
	}
	rep := &RestoreDryRunReport{BackupDir: dir, BackupFiles: len(sums)}
	_, rep.HasIdentity = sums["mtd2-ecc.bin"]

	f, err := os.Open(filepath.Join(dir, system121))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("arsip sistem bukan gzip valid: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("arsip sistem rusak: %w", err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		if strings.HasPrefix(name, "/") || strings.Contains(name, "../") || name == ".." {
			return nil, fmt.Errorf("arsip sistem memuat path tidak aman: %s", h.Name)
		}
		rep.TarEntries++
		rep.TarBytes += h.Size
		if strings.HasPrefix(name, "system/workdir/") {
			rep.HasWorkdir = true
		}
		if strings.HasPrefix(name, "etc/init.d/") {
			rep.HasInit = true
		}
	}
	if rep.TarEntries == 0 {
		return nil, fmt.Errorf("arsip sistem kosong")
	}
	return rep, nil
}
