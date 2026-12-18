package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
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
	wake := flag.String("wake", "", "Wake word: alexa | jarvis")
	sshPub := flag.String("ssh-pubkey", "", "Path public key Ed25519 (.pub) untuk mengaktifkan SSH setelah fresh")
	devicePlane := flag.String("device-plane-url", "", "URL WebSocket Device Plane untuk action configure, mis. wss://contoh/device/ws")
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
	if *action == "update" || *action == "ssh-access" {
		fmt.Fprintf(os.Stderr, "DITOLAK: aksi %q dikunci di build ini. Yang diizinkan: detect, test-ramboot, backup, fresh-dryrun, restore-dryrun, fresh, restore, configure.\n", *action)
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

	if *action == "restore-dryrun" {
		rep, err := sshflash.DryRunRestore(*bakDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "RESTORE-DRYRUN GAGAL: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[DRYRUN] Validasi Restore Original lokal LULUS (tanpa menyentuh perangkat).")
		fmt.Println("[DRYRUN] Folder backup:", rep.BackupDir)
		fmt.Printf("[DRYRUN] Verifikasi SHA256 backup: %d file OK, identitas mtd2 tersedia: %v\n", rep.BackupFiles, rep.HasIdentity)
		fmt.Printf("[DRYRUN] Arsip sistem: %d entri, %.1f MiB, vendor workdir: %v, init scripts: %v\n",
			rep.TarEntries, float64(rep.TarBytes)/1048576, rep.HasWorkdir, rep.HasInit)
		fmt.Println("[DRYRUN] Pencocokan identitas mtd2 dengan unit tetap dilakukan di dalam restore asli.")
		return
	}

	dir := *bakDir
	if dir == "" {
		dir = filepath.Join(baseDir, "backups")
	}
	writeConfirmed := false
	userCfg := sshflash.UserConfig{WiFiSSID: *ssid, WiFiPassword: *pass, WakeWord: *wake, DevicePlaneWSURL: *devicePlane}
	if *action == "fresh" {
		if userCfg.WiFiSSID == "" {
			fmt.Fprintln(os.Stderr, "DITOLAK: fresh memerlukan -ssid (Wi-Fi 2.4 GHz).")
			os.Exit(2)
		}
		if isPlaceholderSSID(userCfg.WiFiSSID) {
			fmt.Fprintf(os.Stderr, "DITOLAK: %q itu teks contoh, bukan nama Wi-Fi. Ganti -ssid dengan nama Wi-Fi 2.4 GHz aslimu, misalnya -ssid \"WiFiRumah\".\n", userCfg.WiFiSSID)
			os.Exit(2)
		}
		if userCfg.WiFiPassword == "" {
			fmt.Print("Password Wi-Fi (tidak ditampilkan): ")
			pw, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err != nil {
				fmt.Fprintf(os.Stderr, "gagal membaca password: %v\n", err)
				os.Exit(1)
			}
			userCfg.WiFiPassword = string(pw)
		}
		if *sshPub != "" {
			key, err := os.ReadFile(*sshPub)
			if err != nil {
				fmt.Fprintf(os.Stderr, "gagal membaca public key: %v\n", err)
				os.Exit(1)
			}
			userCfg.EnableSSH = true
			userCfg.SSHPublicKey = strings.TrimSpace(string(key))
		}
		if err := sshflash.ValidateFresh(userCfg); err != nil {
			fmt.Fprintf(os.Stderr, "DITOLAK: %v\n", err)
			os.Exit(2)
		}
		fmt.Println("PERINGATAN: Fresh Install akan MENGHAPUS sistem lama di mtd1 dan memasang Clova Xiaozhi Edition v1.2.1.")
		fmt.Println("Backup penuh baru dibuat dan diverifikasi dulu di sesi yang sama; bootloader/identitas tidak disentuh.")
		fmt.Println("Jangan cabut kabel USB / daya selama proses. Bila terputus setelah wipe, gunakan action restore.")
		fmt.Printf("SSID: %s | wake word: %s | SSH: %v | folder backup: %s\n", userCfg.WiFiSSID, userCfg.WakeWord, userCfg.EnableSSH, dir)
		if !confirmPhrase("FLASH-CLOVA") {
			fmt.Fprintln(os.Stderr, "Dibatalkan: frasa konfirmasi tidak cocok. Tidak ada yang ditulis.")
			os.Exit(2)
		}
		writeConfirmed = true
	}
	if *action == "configure" {
		fmt.Println("Configure menulis ulang /etc/xiaozhi/config.json lewat USB RAM boot, tanpa reflash.")
		fmt.Println("Wi-Fi hanya diubah bila -ssid diisi; kosong berarti Wi-Fi sekarang dipertahankan.")
		fmt.Printf("Device Plane URL: %s | SSID baru: %q\n", *devicePlane, *ssid)
		if !confirmPhrase("CONFIGURE-CLOVA") {
			fmt.Fprintln(os.Stderr, "Dibatalkan: frasa konfirmasi tidak cocok. Tidak ada yang ditulis.")
			os.Exit(2)
		}
		writeConfirmed = true
	}
	if *action == "restore" {
		if *bakDir == "" {
			fmt.Fprintln(os.Stderr, "DITOLAK: restore memerlukan -backup-dir folder backup unit ini.")
			os.Exit(2)
		}
		fmt.Println("PERINGATAN: Restore akan MENGHAPUS sistem di mtd1 dan mengembalikan firmware pabrik dari backup.")
		fmt.Println("Gunakan hanya backup milik unit yang sama. Jangan cabut kabel USB / daya selama proses.")
		fmt.Println("Folder backup:", *bakDir)
		if !confirmPhrase("RESTORE-CLOVA") {
			fmt.Fprintln(os.Stderr, "Dibatalkan: frasa konfirmasi tidak cocok. Tidak ada yang ditulis.")
			os.Exit(2)
		}
		writeConfirmed = true
	}
	var mode orchestrator.OperationMode
	switch *action {
	case "test-ramboot":
		mode = orchestrator.ModeTestRAMBootOnly
	case "backup":
		mode = orchestrator.ModeBackupOnly
	case "fresh":
		mode = orchestrator.ModeFreshInstall
	case "restore":
		mode = orchestrator.ModeRestoreBackup
	case "configure":
		mode = orchestrator.ModeConfigureOnly
	default:
		fmt.Fprintf(os.Stderr, "Aksi tidak dikenal: %s\n", *action)
		os.Exit(2)
	}

	err := orchestrator.Run(context.Background(), orchestrator.JobOptions{
		Mode:             mode,
		BaseDir:          baseDir,
		BackupDir:        dir,
		RestoreBackupDir: dir,
		UserCfg:          userCfg,
		WriteConfirmed:   writeConfirmed,
	}, orchestrator.Callbacks{
		Log:      func(msg string) { fmt.Println(msg) },
		Progress: func(stage string, pct int, detail string) { fmt.Printf("[%s] %3d%% %s\n", stage, pct, detail) },
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "GAGAL: %v\n", err)
		os.Exit(1)
	}
}

// confirmPhrase requires the operator to type the exact phrase before any
// NAND-writing mode runs. Anything else cancels with nothing written.
func confirmPhrase(phrase string) bool {
	fmt.Printf("Ketik %s untuk melanjutkan: ", phrase)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return err == nil && strings.TrimSpace(line) == phrase
}

// isPlaceholderSSID catches example text copied verbatim from the docs, so a
// unit never gets configured for a Wi-Fi network that does not exist.
func isPlaceholderSSID(ssid string) bool {
	switch strings.ToLower(strings.TrimSpace(ssid)) {
	case "ssid-aslimu", "ssid-2.4ghz-kamu", "ssid-kamu", "nama-wifi-kamu", "wifirumah":
		return true
	}
	return false
}
