package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"clova-xiaozhi-installer/internal/gui"
	"clova-xiaozhi-installer/internal/landiscover"
	"clova-xiaozhi-installer/internal/orchestrator"
	"clova-xiaozhi-installer/internal/sshflash"
	"clova-xiaozhi-installer/internal/usb"
)

func resolveBaseDir() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(dir, "firmware")); err == nil {
			return dir
		}
	}
	wd, _ := os.Getwd()
	return wd
}

func main() {
	cliMode := flag.Bool("cli", false, "Jalankan mode CLI tanpa GUI (untuk diagnostik)")
	action := flag.String("action", "detect", "Aksi CLI tahap aman: detect | test-ramboot | backup (fresh/update/restore dikunci di build ini)")
	ssid := flag.String("ssid", "", "Wi-Fi SSID (2.4 GHz)")
	pass := flag.String("pass", "", "Wi-Fi Password")
	bakDir := flag.String("backup-dir", "", "Folder backup / restore")
	lanIP := flag.String("ip", "", "IP Clova di LAN (untuk -action lan-status)")
	sshKey := flag.String("ssh-key", "", "Path SSH private key (untuk -action lan-status)")
	flag.Parse()

	baseDir := resolveBaseDir()
	if !*cliMode && runtime.GOOS == "linux" {
		fmt.Fprintln(os.Stderr, "Clova Xiaozhi Installer — port Linux tahap aman (detect + test RAM boot + backup, tanpa flash).")
		fmt.Fprintln(os.Stderr, "Pakai mode CLI, contoh:")
		fmt.Fprintln(os.Stderr, "  ./clova-installer-linux -cli -action detect")
		fmt.Fprintln(os.Stderr, "  sudo ./clova-installer-linux -cli -action test-ramboot")
		fmt.Fprintln(os.Stderr, "  sudo ./clova-installer-linux -cli -action backup -backup-dir ./backups")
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
	if *action == "fresh" || *action == "update" || *action == "restore" {
		fmt.Fprintf(os.Stderr, "DITOLAK: aksi %q dikunci di build Linux tahap aman ini. Build ini hanya detect, test-ramboot (audit read-only), dan backup. Flash baru dibuka setelah hasil test + backup terverifikasi dan ada persetujuan eksplisit.\n", *action)
		os.Exit(2)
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
