package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"clova-xiaozhi-installer/internal/gui"
	"clova-xiaozhi-installer/internal/landiscover"
	"clova-xiaozhi-installer/internal/orchestrator"
	"clova-xiaozhi-installer/internal/sshflash"
	"clova-xiaozhi-installer/internal/usb"
)

// resolveBaseDir finds the release root: the directory that holds firmware/.
// The exe normally sits beside firmware/ inside the package folder, but it is
// also launched from the folder the ZIP was extracted into, so a package
// directory one level down is accepted too. Getting this wrong surfaced as a
// confusing "file rootfs tidak ditemukan" from deep inside the flash flow.
func resolveBaseDir() string {
	if exe, err := os.Executable(); err == nil {
		if dir := packageRoot(filepath.Dir(exe)); dir != "" {
			return dir
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if dir := packageRoot(wd); dir != "" {
			return dir
		}
		return wd
	}
	return "."
}

// packageRoot returns dir when dir/firmware exists, or the package directory
// dir/Clova-Xiaozhi-*/firmware when exactly one is present below it.
func packageRoot(dir string) string {
	if isDir(filepath.Join(dir, "firmware")) {
		return dir
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "Clova-Xiaozhi-*"))
	sort.Strings(matches)
	for _, m := range matches {
		if isDir(filepath.Join(m, "firmware")) {
			return m
		}
	}
	return ""
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func main() {
	cliMode := flag.Bool("cli", false, "Jalankan mode CLI tanpa GUI (untuk diagnostik)")
	action := flag.String("action", "detect", "Aksi CLI tahap aman: detect | test-ramboot | backup | fresh-dryrun (fresh/update/restore dikunci di build ini)")
	ssid := flag.String("ssid", "", "Wi-Fi SSID (2.4 GHz)")
	pass := flag.String("pass", "", "Wi-Fi Password")
	bakDir := flag.String("backup-dir", "", "Folder backup / restore")
	lanIP := flag.String("ip", "", "IP Clova di LAN (untuk -action lan-status)")
	sshKey := flag.String("ssh-key", "", "Path SSH private key (untuk -action lan-status)")
	wake := flag.String("wake", "", "Wake word untuk fresh-dryrun: alexa | jarvis")
	flag.Parse()

	baseDir := resolveBaseDir()
	if !*cliMode && runtime.GOOS == "linux" {
		fmt.Fprintln(os.Stderr, "Clova Xiaozhi Installer RC6.1 — port Linux tahap aman (detect + test RAM boot + backup + fresh-dryrun, tanpa flash).")
		fmt.Fprintln(os.Stderr, "Pakai mode CLI, contoh:")
		fmt.Fprintln(os.Stderr, "  ./clova-installer-linux -cli -action detect")
		fmt.Fprintln(os.Stderr, "  sudo ./clova-installer-linux -cli -action test-ramboot")
		fmt.Fprintln(os.Stderr, "  sudo ./clova-installer-linux -cli -action backup -backup-dir ./backups")
		fmt.Fprintln(os.Stderr, "  ./clova-installer-linux -cli -action fresh-dryrun -backup-dir ./backups")
		os.Exit(2)
	}
	if !*cliMode {
		if err := gui.RunGUI(baseDir); err != nil {
			fmt.Fprintf(os.Stderr, "Error GUI: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *action == "detect" {
		det := usb.DetectClovaDevices()
		fmt.Println("USB Status:", det.Summary())
		if det.DevicePath != "" {
			fmt.Println("Device node:", det.DevicePath)
		}
		fmt.Println("Catatan: detect hanya membaca sysfs. Untuk test-ramboot/backup jalankan dengan sudo (atau pasang udev rule).")
		return
	}
	if *action == "fresh" || *action == "update" || *action == "restore" || *action == "configure" || *action == "ssh-access" {
		fmt.Fprintf(os.Stderr, "DITOLAK: aksi %q dikunci di build Linux tahap aman ini. Yang diizinkan: detect, test-ramboot, backup, fresh-dryrun. Flash baru dibuka setelah dry-run lulus, restore siap, dan ada persetujuan eksplisit terpisah.\n", *action)
		os.Exit(2)
	}
	if *action == "fresh-dryrun" {
		cfg := sshflash.UserConfig{WiFiSSID: *ssid, WiFiPassword: *pass, WakeWord: *wake}
		if cfg.WiFiSSID == "" {
			cfg.WiFiSSID = "dryrun"
		}
		rep, err := sshflash.DryRunFresh(filepath.Join(baseDir, "firmware"), *bakDir, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FRESH-DRYRUN GAGAL: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[DRYRUN] Perakitan image fresh install lokal LULUS (tanpa menyentuh perangkat).")
		fmt.Println("[DRYRUN] Folder backup:", rep.BackupDir)
		if rep.BackupFiles > 0 {
			fmt.Printf("[DRYRUN] Verifikasi SHA256 backup: %d file OK\n", rep.BackupFiles)
		}
		fmt.Println("[DRYRUN] Revisi/kompatibilitas pabrik:", rep.Revision)
		fmt.Printf("[DRYRUN] Image: %d berkas, %d symlink, payload %.1f MiB\n", rep.FileCount, rep.LinkCount, float64(rep.PayloadBytes)/1048576)
		fmt.Println("[DRYRUN] SHA256 klien hasil rakitan:", rep.ClientSHA256)
		fmt.Println("[DRYRUN] Berikutnya: kirim log ini untuk ditinjau. Fresh install tetap dikunci.")
		return
	}
	if *action == "lan-scan" {
		hosts, err := landiscover.ScanLANForClova(context.Background(), func(s string) { fmt.Println(s) })
		if err != nil {
			fmt.Fprintf(os.Stderr, "GAGAL: %v\n", err)
			os.Exit(1)
		}
		for _, h := range hosts {
			fmt.Printf("%s  MAC=%s  SSH=%v  %s\n", h.IP, h.MAC, h.SSHOpen, h.Note)
		}
		return
	}
	if *action == "lan-status" {
		key := *sshKey
		if key == "" {
			key = landiscover.DefaultSSHPrivateKeyPath()
		}
		st, err := landiscover.InspectClovaOverSSH(*lanIP, key)
		if err != nil {
			fmt.Fprintf(os.Stderr, "GAGAL: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("IP: %s\nLED: %s\nWi-Fi: %s (%s)\nWaktu/SNTP: %s | %s\nOTA: %s\nDevice-Id: %s\nKode Aktivasi: %s\n--- LOG ---\n%s\n",
			st.IP, st.LEDColor, st.WiFiState, st.WiFiIP, st.SystemDateUTC, st.SNTPStatus, st.OTAStatus, st.Activation.DeviceID, st.Activation.Code, st.RuntimeLogTail)
		return
	}

	dir := *bakDir
	if dir == "" {
		dir = filepath.Join(baseDir, "backups")
	}
	var mode orchestrator.OperationMode
	switch *action {
	case "test-ramboot":
		mode = orchestrator.ModeTestRAMBootOnly
	case "backup":
		mode = orchestrator.ModeBackupOnly
	default:
		fmt.Fprintf(os.Stderr, "Aksi tidak dikenal: %s\n", *action)
		os.Exit(2)
	}

	err := orchestrator.Run(context.Background(), orchestrator.JobOptions{
		Mode:             mode,
		BaseDir:          baseDir,
		BackupDir:        dir,
		RestoreBackupDir: dir,
		UserCfg: sshflash.UserConfig{
			WiFiSSID:     *ssid,
			WiFiPassword: *pass,
		},
	}, orchestrator.Callbacks{
		Log:      func(msg string) { fmt.Println(msg) },
		Progress: func(stage string, pct int, detail string) { fmt.Printf("[%s] %3d%% %s\n", stage, pct, detail) },
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "GAGAL: %v\n", err)
		os.Exit(1)
	}
}
