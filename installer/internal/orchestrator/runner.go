package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clova-xiaozhi-installer/internal/netcfg"
	"clova-xiaozhi-installer/internal/ramboot"
	"clova-xiaozhi-installer/internal/sshflash"
	"clova-xiaozhi-installer/internal/usb"
)

type OperationMode int

const (
	ModeFreshInstall OperationMode = iota
	ModeUpdateKeepConfig
	ModeConfigureOnly
	ModeRestoreBackup
	ModeBackupOnly
	ModeTestRAMBootOnly
)

type JobOptions struct {
	Mode             OperationMode
	BaseDir          string
	BackupDir        string
	RestoreBackupDir string
	UserCfg          sshflash.UserConfig
}

type Callbacks struct {
	Log      func(msg string)
	Progress func(stage string, pct int, detail string)
}

func (cb Callbacks) log(msg string) {
	if cb.Log != nil {
		cb.Log(msg)
	}
}

func (cb Callbacks) progress(stage string, pct int, detail string) {
	if cb.Progress != nil {
		cb.Progress(stage, pct, detail)
	}
}

func ValidateJobOptions(opts JobOptions) error {
	if opts.Mode == ModeFreshInstall {
		if strings.TrimSpace(opts.UserCfg.WiFiSSID) == "" {
			return fmt.Errorf("Wi-Fi SSID (2.4 GHz) wajib diisi sebelum memulai Fresh Install")
		}
	}
	if opts.Mode == ModeRestoreBackup {
		if strings.TrimSpace(opts.RestoreBackupDir) == "" {
			return fmt.Errorf("pilih folder backup original (berisi mtd1-system-backup.tar.gz & SHA256SUMS.txt) terlebih dahulu")
		}
	}
	return nil
}

// Run executes the complete Clova Xiaozhi Edition v1.0 workflow end-to-end:
// 1. Verify local firmware files (SHA256SUMS.txt)
// 2. Detect Clova USB (RAM Linux RNDIS or U-Boot 1B8E:C003 -> USB RAM Boot)
// 3. Configure RNDIS network (192.168.77.2/30) & connect native Go SSH
// 4. Verify hardware model (Amlogic AXG Clova ON+) & exact mtd0..3 layout
// 5. Execute requested operation (Fresh Install with mandatory backup, Update, Configure, Restore, or Backup Only)
func Run(ctx context.Context, opts JobOptions, cb Callbacks) error {
	// Safe-stage Linux build: NAND-writing modes are hard-blocked at the
	// orchestrator layer, not just hidden in the CLI. Remove this gate only
	// after test-ramboot + a verified backup on the target unit, with the
	// payload-matching flash logic reviewed.
	switch opts.Mode {
	case ModeTestRAMBootOnly, ModeBackupOnly:
	default:
		return fmt.Errorf("mode operasi ini dikunci di build tahap aman (hanya test-ramboot dan backup yang diizinkan)")
	}
	fwDir := filepath.Join(opts.BaseDir, "firmware")
	dtbPath := filepath.Join(fwDir, "clova-128m-final.dtb")
	kernelPath := filepath.Join(fwDir, "vmlinuz-6.12.32-current-meson64")
	initrdPath := filepath.Join(fwDir, "initrd-clova-installer.cpio.gz")
	rootfsPath := filepath.Join(fwDir, "clova-xiaozhi-v1.0-rootfs.tar.gz")

	if err := ValidateJobOptions(opts); err != nil {
		return err
	}

	cb.progress("Verifikasi Paket", 5, "Memeriksa integritas SHA256 file firmware...")
	if _, err := sshflash.VerifySHA256SumsFile(fwDir, "SHA256SUMS.txt"); err != nil {
		return fmt.Errorf("verifikasi paket firmware GAGAL: %w", err)
	}
	cb.log("[INIT] Integritas paket firmware (SHA256SUMS.txt) TERVERIFIKASI 100%.")

	// Check if a verified original backup already exists for Fresh Install (preserve without overwriting!)
	var existingOriginalBackup *sshflash.BackupReceipt
	if opts.Mode == ModeFreshInstall && strings.TrimSpace(opts.BackupDir) != "" {
		if rec, err := sshflash.FindExistingVerifiedOriginalBackup(opts.BackupDir, 1024*1024); err == nil && rec != nil {
			existingOriginalBackup = rec
			cb.log(fmt.Sprintf("[BACKUP] Backup original terverifikasi SHA256 (%d file) ditemukan di: %s — dipertahankan dan tidak ditimpa!",
				len(rec.FilesSHA256), rec.Dir))
		}
	}

	// Pre-flight disk space validation BEFORE RAM-booting Clova when new backup/checkpoint is required
	switch opts.Mode {
	case ModeBackupOnly:
		if strings.TrimSpace(opts.BackupDir) == "" {
			return fmt.Errorf("folder backup wajib diisi sebelum memulai proses")
		}
		if err := sshflash.CheckDiskSpaceFunc(opts.BackupDir, sshflash.MinFullNANDBackupBytes); err != nil {
			return err
		}
		cb.log("[INIT] Ruang penyimpanan folder backup lengkap mencukupi (>= 750 MiB untuk mtd0..mtd3 ECC + RAW+OOB + UBIFS).")
	case ModeFreshInstall:
		if strings.TrimSpace(opts.BackupDir) == "" {
			return fmt.Errorf("folder backup wajib diisi sebelum memulai proses")
		}
		if existingOriginalBackup == nil {
			if err := sshflash.CheckDiskSpaceFunc(opts.BackupDir, sshflash.MinBackupFreeBytes); err != nil {
				return err
			}
			cb.log("[INIT] Ruang penyimpanan folder backup mencukupi (>= 250 MiB).")
		}
	case ModeUpdateKeepConfig:
		if strings.TrimSpace(opts.BackupDir) == "" {
			return fmt.Errorf("folder backup/checkpoint wajib diisi sebelum Update Firmware")
		}
		if err := sshflash.CheckDiskSpaceFunc(opts.BackupDir, sshflash.MinCheckpointFreeBytes); err != nil {
			return err
		}
		cb.log("[INIT] Ruang penyimpanan folder checkpoint mencukupi (>= 200 MiB).")
	}

	if opts.Mode == ModeRestoreBackup {
		if strings.TrimSpace(opts.RestoreBackupDir) == "" {
			return fmt.Errorf("pilih folder backup original (berisi mtd1-system-backup.tar.gz & SHA256SUMS.txt) terlebih dahulu")
		}
		if _, err := sshflash.VerifySHA256SumsFile(opts.RestoreBackupDir, "SHA256SUMS.txt"); err != nil {
			return fmt.Errorf("folder backup tidak valid atau korup: %w", err)
		}
		cb.log("[INIT] Folder backup original untuk Restore terverifikasi valid.")
	}

	// Pre-load DTB, Kernel, and Initrd into PC RAM BEFORE connecting to Clova U-Boot!
	// This prevents disk I/O delay from wasting Clova's ~2-3s U-Boot USB burn-mode window.
	dtb, err := os.ReadFile(dtbPath)
	if err != nil {
		return fmt.Errorf("gagal membaca DTB: %w", err)
	}
	kernel, err := os.ReadFile(kernelPath)
	if err != nil {
		return fmt.Errorf("gagal membaca Kernel: %w", err)
	}
	initrd, err := os.ReadFile(initrdPath)
	if err != nil {
		return fmt.Errorf("gagal membaca Initrd: %w", err)
	}
	cb.log(fmt.Sprintf("[INIT] Image RAM Boot siap di memori (DTB=%.0f KiB, Kernel=%.1f MiB, Initrd=%.1f MiB).",
		float64(len(dtb))/1024.0, float64(len(kernel))/1048576.0, float64(len(initrd))/1048576.0))

	// Step 2: Active 120s U-Boot catch loop (polls every 150ms, matching proven Debian Python flow).
	// Catches Clova ON+ 1B8E:C003 within <150ms of plug-in so U-Boot burn mode locks before auto-booting NAND!
	dev, idHex, alreadyRNDIS, err := waitAndCatchUBoot(ctx, cb)
	if err != nil {
		return err
	}

	if !alreadyRNDIS {
		defer dev.Close()
		cb.log("[RAMBOOT] Mengunggah DTB 128 MiB + Kernel 6.12.32 + Initrd RNDIS (256 KiB window / 4096 B bulk)...")
		bootErr := ramboot.BootRAMLinuxIdentifiedLogged(dev, idHex, dtb, kernel, initrd, func(stage string, pct int, detail string) {
			overall := 10
			switch stage {
			case "DTB":
				overall = 12
			case "Kernel":
				overall = 12 + (pct*28)/100
			case "Initrd":
				overall = 40 + (pct*10)/100
			case "Boot":
				overall = 52
			}
			cb.progress("RAM Boot: "+stage, overall, detail)
		}, cb.log)
		_ = dev.Close()
		if bootErr != nil {
			return fmt.Errorf("RAM Boot via USB gagal: %w", bootErr)
		}
		cb.log("[RAMBOOT] RAM Linux diluncurkan! Menunggu sistem mengenali adapter USB RNDIS...")
		time.Sleep(3 * time.Second)
	}

	// Step 3: Auto-configure RNDIS adapter (192.168.77.2/30) & wait for SSH
	cb.progress("Jaringan RNDIS", 55, "Mengatur IP 192.168.77.2/30 pada adapter USB RNDIS...")
	if err := netcfg.ConfigureRNDIS(ctx, cb.log); err != nil {
		return err
	}

	cb.progress("Koneksi SSH", 60, "Menghubungkan SSH native ke 192.168.77.1:22...")
	cli, err := sshflash.Connect(netcfg.ClovaSSHAddr)
	if err != nil {
		return err
	}
	defer cli.Close()
	cb.log("[SSH] Terhubung ke Clova RAM Linux (192.168.77.1:22).")

	// Step 4 & 5: Test RAM Boot Only OR Hardware Verify + Requested Operation
	if opts.Mode == ModeTestRAMBootOnly {
		cb.progress("Test RAM Boot", 75, "Verifikasi AXG, mtd0..3, dan baca read-only mtd1 (0 byte ditulis)...")
		if _, err := cli.TestRAMBootReadOnly(cb.log); err != nil {
			return err
		}
		cb.progress("Selesai", 100, "Test RAM Boot Only LULUS! NAND tidak disentuh sama sekali.")
		return nil
	}

	cb.progress("Verifikasi Hardware", 64, "Memeriksa model AXG & layout partisi NAND...")
	hw, err := cli.VerifyHardware(cb.log)
	if err != nil {
		return err
	}

	switch opts.Mode {
	case ModeBackupOnly:
		receipt, err := cli.BackupFullNANDComplete(opts.BackupDir, hw, func(stage string, pct int, detail string) {
			cb.progress(stage, 65+(pct*35)/100, detail)
		}, cb.log)
		if err != nil {
			return err
		}
		cb.progress("Selesai", 100, "Backup lengkap 10 file (mtd0..mtd3 ECC+RAW+OOB+UBIFS) tersimpan di "+receipt.Dir)
		return nil

	case ModeFreshInstall:
		// BACKEND MANDATORY: Reuse an already-verified original backup if present (never overwrite!),
		// otherwise create & verify a new SHA256 original backup before touching mtd1.
		receipt := existingOriginalBackup
		if receipt != nil {
			cb.log("[BACKUP] Memakai backup original terverifikasi SHA256 yang sudah ada (tidak ditimpa): " + receipt.Dir)
		} else {
			var berr error
			receipt, berr = cli.BackupOriginalFirmware(opts.BackupDir, hw, true, false, func(stage string, pct int, detail string) {
				cb.progress(stage, 65+(pct*15)/100, detail)
			}, cb.log)
			if berr != nil {
				return fmt.Errorf("Fresh Install DIBLOKIR karena backup original wajib gagal: %w", berr)
			}
			cb.log("[BACKUP] Backup original terverifikasi SHA256 tersimpan di: " + receipt.Dir)
		}
		if err := cli.FreshInstall(rootfsPath, receipt, opts.UserCfg, func(stage string, pct int, detail string) {
			cb.progress(stage, 80+(pct*20)/100, detail)
		}, cb.log); err != nil {
			return err
		}
		cb.progress("Selesai", 100, "Fresh Install selesai! Clova sedang reboot.")
		return nil

	case ModeUpdateKeepConfig:
		// BACKEND MANDATORY: Update Firmware ALWAYS creates & verifies firmware + user-config checkpoint first.
		checkpoint, err := cli.BackupOriginalFirmware(opts.BackupDir, hw, false, true, func(stage string, pct int, detail string) {
			cb.progress(stage, 65+(pct*15)/100, detail)
		}, cb.log)
		if err != nil {
			return fmt.Errorf("Update Firmware DIBLOKIR karena checkpoint firmware & konfigurasi gagal: %w", err)
		}
		cb.log("[CHECKPOINT] Checkpoint firmware & konfigurasi terverifikasi SHA256 tersimpan di: " + checkpoint.Dir)
		if err := cli.UpdateFirmware(rootfsPath, checkpoint, func(stage string, pct int, detail string) {
			cb.progress(stage, 80+(pct*20)/100, detail)
		}, cb.log); err != nil {
			return err
		}
		cb.progress("Selesai", 100, "Update firmware selesai! Konfigurasi pengguna tetap utuh.")
		return nil

	case ModeConfigureOnly:
		cb.progress("Konfigurasi", 80, "Menyimpan konfigurasi Wi-Fi/Xiaozhi/SSH...")
		if err := cli.ConfigureOnly(opts.UserCfg, cb.log); err != nil {
			return err
		}
		cb.progress("Selesai", 100, "Konfigurasi berhasil diperbarui! Clova sedang reboot.")
		return nil

	case ModeRestoreBackup:
		if err := cli.RestoreOriginalFirmware(opts.RestoreBackupDir, func(stage string, pct int, detail string) {
			cb.progress(stage, 65+(pct*35)/100, detail)
		}, cb.log); err != nil {
			return err
		}
		cb.progress("Selesai", 100, "Restore Original Firmware selesai! Clova sedang reboot.")
		return nil

	default:
		return fmt.Errorf("mode operasi tidak dikenal")
	}
}

// waitAndCatchUBoot polls SetupAPI every 150ms for up to 120s (matching proven Debian Python flow)
// so it catches Clova ON+'s short ~2-3s U-Boot USB Burn Mode window immediately upon plug-in.
func waitAndCatchUBoot(ctx context.Context, cb Callbacks) (usb.Transport, string, bool, error) {
	if netcfg.IsSSHReachable() {
		cb.log("[USB] Sesi RAM Linux aktif terdeteksi langsung di 192.168.77.1:22 — melanjutkan tanpa mengulang RAM Boot!")
		return nil, "", true, nil
	}

	deadline := time.Now().Add(120 * time.Second)
	var promptedWait bool
	var promptedReplug bool
	var promptedInit bool
	var lastErrMsg string
	var needsDriverSince time.Time

	cb.progress("Menunggu U-Boot", 8, "Mencari Clova U-Boot (1B8E:C003) / RAM Linux RNDIS...")

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, "", false, ctx.Err()
		}
		if netcfg.IsSSHReachable() {
			cb.log("[USB] Sesi RAM Linux aktif terdeteksi di 192.168.77.1:22 — melanjutkan tanpa RAM Boot ulang!")
			return nil, "", true, nil
		}

		det := usb.DetectClovaDevices()
		switch det.State {
		case usb.StateRAMLinuxRNDIS:
			cb.log("[USB] Clova sudah berada di mode RAM Linux RNDIS. Melanjutkan ke konfigurasi jaringan...")
			return nil, "", true, nil

		case usb.StateUBootInitializing:
			// USB driver is bound but the interface path is still being published — keep retrying!
			needsDriverSince = time.Time{}
			if !promptedInit {
				promptedInit = true
				cb.log("[USB] Driver USB terdeteksi pada 1B8E:C003, menunggu interface siap...")
				cb.progress("Inisialisasi USB", 8, "Driver USB terdeteksi, menunggu interface siap...")
			}

		case usb.StateUBootNeedsDriver:
			// Tolerate transient driver startup (wait up to 6s continuously before declaring a missing driver!)
			if needsDriverSince.IsZero() {
				needsDriverSince = time.Now()
				cb.log(fmt.Sprintf("[USB] 1B8E:C003 terdeteksi (service sementara=%q) — menunggu inisialisasi driver USB...", det.Service))
			} else if time.Since(needsDriverSince) >= 6*time.Second {
				return nil, "", false, fmt.Errorf("Clova U-Boot (1B8E:C003) terdeteksi >6 detik tanpa driver USB yang siap (saat ini: %q). Di Windows pasang WinUSB lewat Zadig; di Linux jalankan dengan sudo / pasang udev rule", det.Service)
			}

		case usb.StateUBootReady:
			needsDriverSince = time.Time{}
			dev, err := usb.OpenUBoot(det.DevicePath)
			if err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "permission denied") {
					return nil, "", false, err
				}
				if err.Error() != lastErrMsg {
					lastErrMsg = err.Error()
					cb.log("[USB] Menunggu handle USB siap: " + lastErrMsg)
				}
				break
			}
			cb.log("[USB] USB terbuka: " + dev.Info())
			idHex, idErr := ramboot.IdentifyWithRetry(dev, 4)
			if idErr == nil {
				cb.log(fmt.Sprintf("[USB] U-Boot AXG terkunci! Identify (0xC0/0x20) = %s", idHex))
				return dev, idHex, false, nil
			}
			_ = dev.Close()
			if idErr.Error() != lastErrMsg {
				lastErrMsg = idErr.Error()
				cb.log("[USB] " + lastErrMsg)
			}
			if !promptedReplug {
				promptedReplug = true
				cb.log("[USB] Jendela U-Boot ~3 detik kemungkinan sudah berakhir sebelum tombol diklik (atau perangkat sedang reset).")
				cb.log("[USB] >>> SEKARANG CABUT & COLOKKAN KEMBALI kabel USB-A Clova ON+ (tanpa menutup jendela ini) — installer menangkap U-Boot secara otomatis hingga 120 detik!")
				cb.progress("Menunggu Replug", 9, "Cabut & colokkan kembali kabel USB Clova sekarang...")
			}
			// Wait briefly before re-polling so the OS finishes removal/re-enumeration
			select {
			case <-ctx.Done():
				return nil, "", false, ctx.Err()
			case <-time.After(400 * time.Millisecond):
			}
			continue

		case usb.StateLegacyOrADB:
			needsDriverSince = time.Time{}
			if !promptedWait {
				promptedWait = true
				cb.log("[USB] Clova terdeteksi di mode normal/ADB (18D1:4E26).")
				cb.log("[USB] >>> Cabut & colokkan kembali kabel USB-A Clova agar masuk U-Boot 1B8E:C003...")
				cb.progress("Menunggu U-Boot", 8, "Cabut & colokkan ulang USB Clova untuk masuk U-Boot...")
			}

		default:
			needsDriverSince = time.Time{}
			if !promptedWait {
				promptedWait = true
				cb.log("[USB] Menunggu Clova U-Boot (1B8E:C003)... Silakan colokkan (atau cabut-pasang) kabel USB-A Clova sekarang.")
				cb.progress("Menunggu U-Boot", 8, "Colokkan kabel USB-A Clova sekarang (menunggu hingga 120 dtk)...")
			}
		}

		select {
		case <-ctx.Done():
			return nil, "", false, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}

	if lastErrMsg != "" {
		return nil, "", false, fmt.Errorf("timeout 120 detik menunggu Clova U-Boot (1B8E:C003). Error terakhir: %s", lastErrMsg)
	}
	return nil, "", false, fmt.Errorf("timeout 120 detik menunggu Clova U-Boot (1B8E:C003). Pastikan kabel USB-A terhubung langsung ke port USB-A PC")
}
