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
	// ModeSSHAccess changes only the unit's SSH enrolment. It is deliberately
	// separate from ModeConfigureOnly, which rewrites Wi-Fi and the Xiaozhi
	// configuration along the way: an operator who only wants to add or revoke
	// a key must not have their other settings rewritten to do it.
	ModeSSHAccess
)

// writesNAND reports whether a mode writes to mtd1 and must therefore clear the
// ECC audit first.
//
// Backup Only and Test RAM Boot Only read NAND without writing a byte, and they
// are what produces the audit report a later write compares against. They must
// stay outside the gate: gating them would leave a device with a historical
// fault unable to obtain the backup that proves the fault historical, which is
// exactly the dead end this list exists to prevent.
func writesNAND(mode OperationMode) bool {
	switch mode {
	case ModeFreshInstall, ModeUpdateKeepConfig, ModeConfigureOnly, ModeRestoreBackup, ModeSSHAccess:
		return true
	}
	return false
}

// HistoricalBackupDirs returns the deduplicated list of user-supplied backup
// folders to search for a verified historical ECC baseline for any mode.
// Fresh Install must NEVER drop opts.BackupDir.
func HistoricalBackupDirs(opts JobOptions) []string {
	var raw []string
	if opts.Mode == ModeRestoreBackup {
		raw = []string{opts.RestoreBackupDir, opts.BackupDir}
	} else {
		raw = []string{opts.BackupDir, opts.RestoreBackupDir}
	}
	var out []string
	seen := make(map[string]bool, len(raw))
	for _, dir := range raw {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		cleaned := filepath.Clean(dir)
		if seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, dir)
	}
	return out
}

type JobOptions struct {
	Mode             OperationMode
	BaseDir          string
	BackupDir        string
	RestoreBackupDir string
	UserCfg          sshflash.UserConfig
	// WriteConfirmed is set by the CLI only after the operator typed the
	// exact confirmation phrase for a NAND-writing mode. The GUI never
	// sets it, so write modes stay unreachable from any other caller.
	WriteConfirmed bool
}

type Callbacks struct {
	Log      func(msg string)
	Progress func(stage string, pct int, detail string)
	// Device receives the unit's own wlan0 MAC once the hardware is verified,
	// so the caller can remember which Clova this run acted on.
	Device func(mac string)
	// DeviceIdentity receives the live unit's UBI-normalized mtd2 identity
	// digest (ubiIdentityDigest) so remembered MACs stay bound to this exact
	// physical unit.
	DeviceIdentity func(mtd2Digest string)
	// LookupMACByIdentity resolves a previously verified Wi-Fi MAC ONLY for
	// the exact physical unit matching mtd2Digest.
	LookupMACByIdentity func(mtd2Digest string) string
	// SSHInfo receives the device's SSH host key fingerprint after SSH Access
	// mode runs. The operator has to compare it on first connection, so the
	// success dialog shows it rather than leaving it buried in the log.
	SSHInfo func(fingerprint string)
	// Phase reports the coarse stage of the job. The GUI gates its destructive
	// controls on this rather than on the progress percentage: the percentage is
	// an estimate the operator reads, while the phase is what the job is
	// actually doing to the device.
	Phase func(p Phase)
}

// Phase is the coarse stage of a job. It starts at 1 so the zero value means
// "no phase reported yet" and a UI event never has to carry a separate flag.
type Phase int

const (
	// PhaseCapture covers everything up to the first device write: waiting for
	// U-Boot, RAM boot, RNDIS, SSH, hardware verification and the ECC audit.
	// Nothing has been touched yet, so the job can be abandoned at any point.
	PhaseCapture Phase = iota + 1
	// PhaseWaitingUSB is PhaseCapture while the installer has no device to talk
	// to and is waiting for the operator to plug one in. It is the only phase
	// that wants a standing instruction on screen.
	PhaseWaitingUSB
	// PhaseCritical begins at the first backup, checkpoint or NAND write.
	// Interrupting it leaves a half-written partition, so it must run to
	// completion and the UI must stop offering to cancel.
	PhaseCritical
)

func (cb Callbacks) phase(p Phase) {
	if cb.Phase != nil {
		cb.Phase(p)
	}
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

func (cb Callbacks) device(mac string) {
	if cb.Device != nil && strings.TrimSpace(mac) != "" {
		cb.Device(strings.ToLower(strings.TrimSpace(mac)))
	}
}

func (cb Callbacks) deviceIdentity(mtd2Digest string) {
	if cb.DeviceIdentity != nil && strings.TrimSpace(mtd2Digest) != "" {
		cb.DeviceIdentity(strings.ToLower(strings.TrimSpace(mtd2Digest)))
	}
}

func (cb Callbacks) lookupMACByIdentity(mtd2Digest string) string {
	if cb.LookupMACByIdentity == nil || strings.TrimSpace(mtd2Digest) == "" {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(cb.LookupMACByIdentity(strings.ToLower(strings.TrimSpace(mtd2Digest)))))
}

func (cb Callbacks) sshInfo(fingerprint string) {
	if cb.SSHInfo != nil {
		cb.SSHInfo(strings.TrimSpace(fingerprint))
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
	// SSH Access takes the key field as its whole input, so the key is checked
	// here — before any USB or device work — rather than mid-run.
	if opts.Mode == ModeSSHAccess {
		if err := sshflash.ValidateSSHAccess(opts.UserCfg.SSHPublicKey); err != nil {
			return err
		}
	}
	return nil
}

// findRootfs locates the rootfs image inside the firmware directory. The
// filename carries the firmware version, so it is matched by pattern instead of
// a hardcoded name — otherwise shipping v1.1 would silently need a code change
// and a mismatch would only surface as a confusing "file not found" mid-flash.
func findRootfs(fwDir string) (string, error) {
	matches, err := filepath.Glob(filepath.Join(fwDir, "clova-xiaozhi-*-rootfs.tar.gz"))
	if err != nil {
		return "", fmt.Errorf("pola rootfs tidak valid: %w", err)
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("file rootfs tidak ditemukan di %s (diharapkan clova-xiaozhi-<versi>-rootfs.tar.gz)", fwDir)
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("ada %d file rootfs di %s; sisakan tepat satu", len(matches), fwDir)
	}
}

const (
	dtbArtifact    = "clova-128m-final.dtb"
	kernelArtifact = "vmlinuz-6.12.32-current-meson64"
	initrdArtifact = "initrd-clova-installer.cpio.gz"
)

// vendorFromDeviceArtifact marks a Tier 4 package. Its presence means the
// package deliberately ships no vendor tree and the device's own system/workdir
// must be carried across the write instead. Detected from the package contents
// so a full-rootfs package keeps the behaviour it was tested with.
const vendorFromDeviceArtifact = "vendor-from-device.json"

// vendorFromDevice reports whether fwDir is a Tier 4 (vendor-from-device) package.
func vendorFromDevice(fwDir string) bool {
	st, err := os.Stat(filepath.Join(fwDir, vendorFromDeviceArtifact))
	return err == nil && st.Mode().IsRegular()
}

// vendorModeConflict refuses a combination that would leave the device with no
// vendor firmware at all: a package that ships none cannot supply the tree a
// Fresh Install has just wiped. Kept apart from Run so the rule is testable
// without USB hardware.
func vendorModeConflict(vendor bool, mode OperationMode) error {
	if vendor && mode == ModeFreshInstall {
		return fmt.Errorf("paket Tier 4 (vendor-from-device) tidak membawa pohon vendor %s, sedangkan Fresh Install menghapus isi perangkat: gunakan mode Update Firmware (pertahankan konfigurasi)", sshflash.VendorTreePath)
	}
	return nil
}

// bootArtifacts are the RAM-boot files every mode needs: they are uploaded to
// Clova before any operation runs. The rootfs is deliberately not here.
var bootArtifacts = []string{dtbArtifact, kernelArtifact, initrdArtifact}

// modeNeedsRootfs reports whether the mode writes the rootfs to mtd1. Test RAM
// Boot Only, Backup Only, Configure Only and Restore Backup never read it, so
// requiring it would reject a package that is perfectly valid for them.
func modeNeedsRootfs(mode OperationMode) bool {
	return mode == ModeFreshInstall || mode == ModeUpdateKeepConfig
}

// firmwareArtifacts returns the firmware files the mode must find in fwDir,
// plus the rootfs path when the mode flashes one. Separate from Run so the
// mode-to-artifact rule is testable without USB hardware.
func firmwareArtifacts(fwDir string, mode OperationMode) (required []string, rootfsPath string, err error) {
	required = append(required, bootArtifacts...)
	if _, e := os.Stat(filepath.Join(fwDir, "fresh121.gz")); mode == ModeFreshInstall && e == nil && vendorFromDevice(fwDir) {
		rootfsPath = filepath.Join(fwDir, "fresh121.gz")
		required = append(required, "fresh121.gz", "client-v1.2.1.delta")
	} else if _, e := os.Stat(filepath.Join(fwDir, "client-v1.2.1.delta")); mode == ModeUpdateKeepConfig && e == nil {
		rootfsPath = filepath.Join(fwDir, "client-v1.2.1.delta")
		required = append(required, filepath.Base(rootfsPath), "clova-release")
	} else if modeNeedsRootfs(mode) {
		rootfsPath, err = findRootfs(fwDir)
		if err != nil {
			return nil, "", err
		}
		required = append(required, filepath.Base(rootfsPath))
	}
	// The Tier 4 marker selects which flash path runs, so its integrity matters
	// as much as the rootfs it describes: a marker that failed verification
	// would decide how the partition is written.
	if vendorFromDevice(fwDir) {
		required = append(required, vendorFromDeviceArtifact)
	}
	return required, rootfsPath, nil
}

// Run executes the complete Clova Xiaozhi Edition workflow end-to-end:
// 1. Verify local firmware files (SHA256SUMS.txt)
// 2. Detect Clova USB (RAM Linux RNDIS or U-Boot 1B8E:C003 -> WinUSB RAM Boot)
// 3. Configure RNDIS network (192.168.77.2/30) & connect native Go SSH
// 4. Verify hardware model (Amlogic AXG Clova ON+) & exact mtd0..3 layout
// 5. Execute requested operation (Fresh Install with mandatory backup, Update, Configure, Restore, or Backup Only)
func Run(ctx context.Context, opts JobOptions, cb Callbacks) error {
	// NAND-writing modes need the CLI's typed confirmation; update,
	// configure, and ssh-access stay locked in this build entirely.
	switch opts.Mode {
	case ModeTestRAMBootOnly, ModeBackupOnly:
	case ModeFreshInstall, ModeRestoreBackup, ModeConfigureOnly:
		if !opts.WriteConfirmed {
			return fmt.Errorf("mode tulis NAND memerlukan konfirmasi ketik eksplisit dari CLI")
		}
	default:
		return fmt.Errorf("mode operasi ini dikunci di build ini (update/ssh-access belum dibuka)")
	}
	if opts.Mode == ModeFreshInstall {
		if err := sshflash.ValidateFresh(opts.UserCfg); err != nil {
			return err
		}
	}
	if opts.Mode == ModeConfigureOnly {
		if err := sshflash.ValidateKey121(opts.UserCfg); err != nil {
			return err
		}
	}
	cb.phase(PhaseCapture)
	fwDir := filepath.Join(opts.BaseDir, "firmware")
	dtbPath := filepath.Join(fwDir, dtbArtifact)
	kernelPath := filepath.Join(fwDir, kernelArtifact)
	initrdPath := filepath.Join(fwDir, initrdArtifact)
	requiredArtifacts, rootfsPath, err := firmwareArtifacts(fwDir, opts.Mode)
	if err != nil {
		return err
	}

	vendor := vendorFromDevice(fwDir)
	if opts.Mode == ModeUpdateKeepConfig && (!vendor || filepath.Base(rootfsPath) != "client-v1.2.1.delta") {
		return fmt.Errorf("paket Tier 4 tidak lengkap")
	}
	if filepath.Base(rootfsPath) != "fresh121.gz" {
		if err := vendorModeConflict(vendor, opts.Mode); err != nil {
			return err
		}
	}
	if opts.Mode == ModeFreshInstall && (!vendor || filepath.Base(rootfsPath) != "fresh121.gz") {
		return fmt.Errorf("Fresh Install memerlukan paket universal lengkap")
	}

	if err := ValidateJobOptions(opts); err != nil {
		return err
	}

	cb.progress("Verifikasi Paket", 5, "Memeriksa integritas SHA256 file firmware...")
	if _, err := sshflash.VerifySHA256SumsSubset(fwDir, "SHA256SUMS.txt", requiredArtifacts); err != nil {
		return fmt.Errorf("verifikasi paket firmware GAGAL: %w", err)
	}
	cb.log("[INIT] Integritas paket firmware (SHA256SUMS.txt) TERVERIFIKASI 100%.")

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
			return fmt.Errorf("pilih folder backup")
		}
		if sshflash.HasReusableStockBackupCandidate(opts.BackupDir) {
			cb.log("[INIT] Ditemukan kandidat backup lengkap firmware pabrik terverifikasi di folder backup (identitas mtd2 akan dicocokkan setelah terhubung ke unit USB).")
		} else {
			if err := sshflash.CheckDiskSpaceFunc(opts.BackupDir, sshflash.MinFullNANDBackupBytes); err != nil {
				return err
			}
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
		resolved, err := sshflash.ResolveRestoreBackupDir(opts.RestoreBackupDir)
		if err != nil {
			return fmt.Errorf("folder backup tidak valid atau korup: %w", err)
		}
		if resolved != opts.RestoreBackupDir {
			cb.log("[INIT] Subfolder backup Restore terdeteksi otomatis: " + resolved)
			opts.RestoreBackupDir = resolved
		}
		if _, err := sshflash.VerifySHA256SumsFile(opts.RestoreBackupDir, "SHA256SUMS.txt"); err != nil {
			return fmt.Errorf("folder backup tidak valid atau korup: %w", err)
		}
		cb.log("[INIT] Folder backup original untuk Restore terverifikasi valid: " + opts.RestoreBackupDir)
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
	// A device is in hand: the standing "plug it in now" instruction has done
	// its job and must come down.
	cb.phase(PhaseCapture)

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
		hw, err := cli.TestRAMBootReadOnly(cb.log, HistoricalBackupDirs(opts)...)
		mtd2Digest, _ := cli.ReadLiveMTD2IdentityDigest()
		if mtd2Digest != "" {
			cb.deviceIdentity(mtd2Digest)
		}
		if hw != nil && hw.WiFiMAC != "" {
			cb.device(hw.WiFiMAC)
		} else if mac, src := cli.ProbeDeviceWiFiMACReadOnly(); mac != "" {
			cb.log(fmt.Sprintf("[USB] Identitas MAC Wi-Fi perangkat USB (%s): %s", src, mac))
			cb.device(mac)
		} else if mac := cb.lookupMACByIdentity(mtd2Digest); mac != "" {
			cb.log("[USB] Identitas MAC Wi-Fi perangkat USB terverifikasi lewat identitas mtd2: " + mac)
			cb.device(mac)
		}
		if err != nil {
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
	cb.device(hw.WiFiMAC)
	mtd2Digest, mtd2Err := cli.ReadLiveMTD2IdentityDigest()
	if mtd2Err == nil && mtd2Digest != "" {
		cb.deviceIdentity(mtd2Digest)
		cb.log("[USB] Identitas fisik unit (mtd2 ubiIdentityDigest): " + mtd2Digest[:16] + "...")
	}
	resolveVerifiedMAC := func(receipt *sshflash.BackupReceipt) {
		if hw.WiFiMAC != "" {
			return
		}
		if receipt != nil {
			if mac, src, merr := cli.DeviceMACFromVerifiedBackupForUnit(receipt); merr == nil && mac != "" {
				cb.log(fmt.Sprintf("[USB] Identitas MAC Wi-Fi perangkat USB terverifikasi (%s): %s", src, mac))
				cb.device(mac)
				return
			}
		}
		if mac, src := cli.ProbeDeviceWiFiMACReadOnly(); mac != "" {
			cb.log(fmt.Sprintf("[USB] Identitas MAC Wi-Fi perangkat USB (%s): %s", src, mac))
			cb.device(mac)
			return
		}
		if mac := cb.lookupMACByIdentity(mtd2Digest); mac != "" {
			cb.log("[USB] Identitas MAC Wi-Fi perangkat USB terverifikasi lewat ikatan identitas mtd2: " + mac)
			cb.device(mac)
		}
	}

	// The ECC audit gates NAND writes only. It is deliberately not part of the
	// RAM boot verdict: reaching RAM Linux can succeed while mtd1 still carries
	// an ECC fault, and reporting that as a RAM boot failure hides the real
	// state of the device. Reads and diagnostics stay available either way.
	// A fault already recorded in a verified backup inside the selected folder
	// is treated as historical and only warns; a new or unproven one blocks.
	if writesNAND(opts.Mode) {
		cb.progress("Audit NAND", 64, "Memeriksa ECC mtd1 sebelum operasi tulis...")
		history := HistoricalBackupDirs(opts)
		if len(history) > 0 {
			cb.log("[NAND] Folder pembanding ECC historis: " + strings.Join(history, "; "))
		}
		if err := cli.CheckNANDWriteHealth(cb.log, history...); err != nil {
			return fmt.Errorf("operasi tulis diblokir oleh audit NAND: %w", err)
		}
	}

	// Everything from here on backs up, checkpoints or writes the device. Past
	// this point an abort leaves a half-written partition, so the job is no
	// longer interruptible and the UI must stop offering to cancel.
	cb.phase(PhaseCritical)

	switch opts.Mode {
	case ModeBackupOnly:
		receipt, err := cli.BackupFullNANDComplete(opts.BackupDir, hw, func(stage string, pct int, detail string) {
			cb.progress(stage, 65+(pct*35)/100, detail)
		}, cb.log)
		if err != nil {
			return err
		}
		resolveVerifiedMAC(receipt)
		cb.progress("Selesai", 100, "Backup lengkap 10 file (mtd0..mtd3 ECC+RAW+OOB+UBIFS) tersimpan di "+receipt.Dir)
		return nil

	case ModeFreshInstall:
		// Separate stock-firmware backup reuse from historical ECC reuse:
		// only a 10/10 verified Naver factory backup matching live /dev/mtd2ro is reused.
		receipt, reuseErr := cli.FindReusableFullBackup(opts.BackupDir, cb.log)
		if reuseErr == nil && receipt != nil {
			cb.log("[BACKUP] Memakai ulang backup lengkap firmware pabrik terverifikasi milik unit ini (identitas mtd2 cocok): " + receipt.Dir)
		} else {
			var berr error
			receipt, berr = cli.BackupFullNANDComplete(opts.BackupDir, hw, func(stage string, pct int, detail string) { cb.progress(stage, 65+(pct*15)/100, detail) }, cb.log)
			if berr != nil {
				return berr
			}
			cb.log("Backup lengkap terverifikasi: " + receipt.Dir)
		}
		resolveVerifiedMAC(receipt)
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
		// The RAM-boot session has no wlan0, so hw.WiFiMAC is empty here and the
		// run would end not knowing which unit it touched. Take the unit's own
		// record from the checkpoint instead, so the post-reboot LAN scan can
		// match on it rather than falling back to "first Clova that answers".
		resolveVerifiedMAC(checkpoint)
		if err := cli.UpdateFirmware(rootfsPath, checkpoint, vendor, func(stage string, pct int, detail string) {
			cb.progress(stage, 80+(pct*20)/100, detail)
		}, cb.log); err != nil {
			return err
		}
		cb.progress("Selesai", 100, "Update firmware selesai! Konfigurasi pengguna tetap utuh.")
		return nil

	case ModeConfigureOnly:
		resolveVerifiedMAC(nil)
		cb.progress("Konfigurasi", 80, "Menyimpan konfigurasi Wi-Fi/Xiaozhi/SSH...")
		if err := cli.ConfigureOnly(opts.UserCfg, cb.log); err != nil {
			return err
		}
		cb.progress("Selesai", 100, "Konfigurasi berhasil diperbarui! Clova sedang reboot.")
		return nil

	case ModeSSHAccess:
		resolveVerifiedMAC(nil)
		cb.progress("Akses SSH", 80, "Menyiapkan kunci SSH di mtd1 (tanpa reflash, tanpa mengubah konfigurasi lain)...")
		fingerprint, err := cli.ConfigureSSHAccess(opts.UserCfg.SSHPublicKey, cb.log)
		if err != nil {
			return err
		}
		cb.sshInfo(fingerprint)
		cb.progress("Selesai", 100, "Akses SSH diperbarui. Tidak ada reboot otomatis: cabut kabel USB lalu colokkan kembali adaptor daya Clova.")
		return nil

	case ModeRestoreBackup:
		resolveVerifiedMAC(nil)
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

	// The U-Boot window is only ~3s, so the USB poll must stay fast.
	// IsSSHReachable can block for over a second when nothing answers;
	// checking it every pass starved the poll and missed the window on
	// Linux. Check SSH at most once a second, poll USB every 50ms.
	var lastSSHCheck time.Time
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, "", false, ctx.Err()
		}
		if time.Since(lastSSHCheck) >= time.Second {
			lastSSHCheck = time.Now()
			if netcfg.IsSSHReachable() {
				cb.log("[USB] Sesi RAM Linux aktif terdeteksi di 192.168.77.1:22 — melanjutkan tanpa RAM Boot ulang!")
				return nil, "", true, nil
			}
		}

		det := usb.DetectClovaDevices()
		if det.State != usb.StateRAMLinuxRNDIS {
			// Nothing to talk to yet. Re-emitted every pass, but the UI raises
			// the standing "plug it in" instruction only once and keeps it up
			// until a later phase takes it down.
			cb.phase(PhaseWaitingUSB)
		}
		switch det.State {
		case usb.StateRAMLinuxRNDIS:
			cb.log("[USB] Clova sudah berada di mode RAM Linux RNDIS. Melanjutkan ke konfigurasi jaringan...")
			return nil, "", true, nil

		case usb.StateUBootInitializing:
			// WinUSB is already bound, Windows PnP is still publishing its interface path — keep retrying!
			needsDriverSince = time.Time{}
			if !promptedInit {
				promptedInit = true
				cb.log("[USB] Driver WinUSB terdeteksi pada 1B8E:C003, menunggu interface Windows PnP siap...")
				cb.progress("Inisialisasi WinUSB", 8, "Driver WinUSB terdeteksi, menunggu PnP siap...")
			}

		case usb.StateUBootNeedsDriver:
			// Tolerate transient Windows PnP startup (Wait up to 6s continuously before declaring missing driver!)
			if needsDriverSince.IsZero() {
				needsDriverSince = time.Now()
				cb.log(fmt.Sprintf("[USB] 1B8E:C003 terdeteksi (service sementara=%q) — menunggu inisialisasi driver Windows PnP...", det.Service))
			} else if time.Since(needsDriverSince) >= 6*time.Second {
				return nil, "", false, fmt.Errorf("Clova U-Boot (1B8E:C003) terdeteksi >6 detik tanpa driver WinUSB (saat ini: %q). Klik tombol 'Install Driver WinUSB' terlebih dahulu", det.Service)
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
			// Wait briefly before re-polling so Windows finishes PnP removal/re-enumeration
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
		case <-time.After(50 * time.Millisecond):
		}
	}

	if lastErrMsg != "" {
		return nil, "", false, fmt.Errorf("timeout 120 detik menunggu Clova U-Boot (1B8E:C003). Error terakhir: %s\n%s", lastErrMsg, usbBootModeHint())
	}
	return nil, "", false, fmt.Errorf("timeout 120 detik menunggu Clova U-Boot (1B8E:C003). %s", usbBootModeHint())
}

// usbBootModeHint re-reads the current USB state and returns the plain-language
// checks for it, so a timeout always tells the user what to try next.
func usbBootModeHint() string {
	det := usb.DetectClovaDevices()
	_, guidance := usb.DiagnoseBootMode(det, nil)
	return guidance
}
