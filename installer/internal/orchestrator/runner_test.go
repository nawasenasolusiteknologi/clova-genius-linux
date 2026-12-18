package orchestrator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clova-xiaozhi-installer/internal/sshflash"
)

// Every mode that writes mtd1 must clear the ECC audit first, and the two
// read-only modes must stay outside the gate: they are what produces the audit
// report a later write compares against, so gating them would make a device with
// a historical fault unable to obtain the proof that clears it.
func TestOnlyWritingModesAreGatedByTheECCAudit(t *testing.T) {
	for _, mode := range []OperationMode{ModeFreshInstall, ModeUpdateKeepConfig, ModeConfigureOnly, ModeRestoreBackup, ModeSSHAccess} {
		if !writesNAND(mode) {
			t.Errorf("mode %d writes mtd1 and must pass the ECC audit", mode)
		}
	}
	for _, mode := range []OperationMode{ModeBackupOnly, ModeTestRAMBootOnly} {
		if writesNAND(mode) {
			t.Errorf("mode %d is read-only and must stay able to create the audit baseline", mode)
		}
	}
}

// SSH Access is the one mode that must work without Wi-Fi details and without a
// rootfs: it reuses the unit's existing system and only writes the two SSH
// files, so requiring either would make it unusable for its purpose.
func TestSSHAccessValidatesWithoutWiFiOrRootfs(t *testing.T) {
	if err := ValidateJobOptions(JobOptions{Mode: ModeSSHAccess}); err != nil {
		t.Fatalf("SSH Access with an empty key (revoke) must pass: %v", err)
	}
	if err := ValidateJobOptions(JobOptions{
		Mode:    ModeSSHAccess,
		UserCfg: sshflash.UserConfig{SSHPublicKey: "not-a-key"},
	}); err == nil {
		t.Fatal("SSH Access accepted a malformed public key")
	}
	dir := t.TempDir()
	if _, err := findRootfs(dir); err == nil {
		t.Fatal("the fixture directory unexpectedly holds a rootfs")
	}
	if modeNeedsRootfs(ModeSSHAccess) {
		t.Fatal("SSH Access must not require a rootfs image")
	}
}

func TestValidateJobOptionsRequiresSSIDForFreshInstall(t *testing.T) {
	if err := ValidateJobOptions(JobOptions{Mode: ModeFreshInstall}); err == nil {
		t.Fatalf("expected Fresh Install with empty SSID to be rejected")
	}
	if err := ValidateJobOptions(JobOptions{
		Mode:    ModeFreshInstall,
		UserCfg: sshflash.UserConfig{WiFiSSID: "MyHome24G"},
	}); err != nil {
		t.Fatalf("expected Fresh Install with valid SSID to pass: %v", err)
	}
}

func TestFindRootfsAcceptsAnyShippedVersion(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"clova-xiaozhi-v1.2.1-rootfs.tar.gz"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := findRootfs(dir)
	if err != nil {
		t.Fatalf("findRootfs failed for a v1.2.1 rootfs: %v", err)
	}
	if filepath.Base(got) != "clova-xiaozhi-v1.2.1-rootfs.tar.gz" {
		t.Fatalf("findRootfs=%q want the v1.2.1 rootfs", got)
	}
}

func TestFindRootfsRefusesAmbiguousOrMissing(t *testing.T) {
	empty := t.TempDir()
	if _, err := findRootfs(empty); err == nil {
		t.Fatalf("expected an error when no rootfs is present")
	}

	two := t.TempDir()
	for _, name := range []string{"clova-xiaozhi-v1.0-rootfs.tar.gz", "clova-xiaozhi-v1.1-rootfs.tar.gz"} {
		if err := os.WriteFile(filepath.Join(two, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := findRootfs(two); err == nil {
		t.Fatalf("expected an error when two rootfs images are present")
	}
}

// Only the two flash modes read the rootfs. Requiring it for the rest is what
// made "Test RAM Boot Only" fail with "file rootfs tidak ditemukan" even though
// that mode never touches the rootfs.
func TestOnlyFlashModesRequireTheRootfs(t *testing.T) {
	for _, mode := range []OperationMode{ModeFreshInstall, ModeUpdateKeepConfig} {
		if !modeNeedsRootfs(mode) {
			t.Errorf("mode %d flashes the rootfs and must require it", mode)
		}
	}
	for _, mode := range []OperationMode{ModeTestRAMBootOnly, ModeBackupOnly, ModeConfigureOnly, ModeRestoreBackup} {
		if modeNeedsRootfs(mode) {
			t.Errorf("mode %d never reads the rootfs and must not require it", mode)
		}
	}
}

// A package that ships the boot chain but no rootfs must still pass validation
// for a read-only mode: the boot files are present and verified, the rootfs is
// listed in the manifest but absent, and that absence must be ignored.
func TestReadOnlyModeValidatesWithoutARootfs(t *testing.T) {
	fwDir := t.TempDir()
	sums := ""
	for _, name := range bootArtifacts {
		if err := os.WriteFile(filepath.Join(fwDir, name), []byte("boot-"+name), 0o644); err != nil {
			t.Fatal(err)
		}
		h, err := sshflash.ComputeFileSHA256(filepath.Join(fwDir, name))
		if err != nil {
			t.Fatal(err)
		}
		sums += h + "  " + name + "\n"
	}
	sums += strings.Repeat("0", 64) + "  clova-xiaozhi-v9.9.9-rootfs.tar.gz\n"
	if err := os.WriteFile(filepath.Join(fwDir, "SHA256SUMS.txt"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}

	required, rootfsPath, err := firmwareArtifacts(fwDir, ModeTestRAMBootOnly)
	if err != nil {
		t.Fatalf("Test RAM Boot Only must not need a rootfs: %v", err)
	}
	if rootfsPath != "" {
		t.Fatalf("rootfsPath=%q want empty for a read-only mode", rootfsPath)
	}
	if len(required) != len(bootArtifacts) {
		t.Fatalf("required=%v want just the %d boot artifacts", required, len(bootArtifacts))
	}
	if _, err := sshflash.VerifySHA256SumsSubset(fwDir, "SHA256SUMS.txt", required); err != nil {
		t.Fatalf("verification must skip the absent rootfs: %v", err)
	}

	// The same directory must still be rejected by a mode that does flash.
	if _, _, err := firmwareArtifacts(fwDir, ModeFreshInstall); err == nil {
		t.Fatalf("Fresh Install must require a rootfs")
	}
}

// The shipped package must satisfy both the filename pattern findRootfs uses
// and the SHA256SUMS.txt the installer verifies. Checking the real artifact
// catches a rename or a stale checksum that unit fixtures cannot.
func TestShippedPackageFirmwareIsDiscoverable(t *testing.T) {
	home, _ := os.UserHomeDir()
	matches, _ := filepath.Glob(filepath.Join(home, "Clova-Genius", "release-staging", "Clova-Xiaozhi-*", "firmware"))
	if len(matches) == 0 {
		t.Skip("release package not present in this environment")
	}
	for _, fwDir := range matches {
		rootfs, err := findRootfs(fwDir)
		if err != nil {
			t.Fatalf("findRootfs(%s): %v", fwDir, err)
		}
		checked, err := sshflash.VerifySHA256SumsFile(fwDir, "SHA256SUMS.txt")
		if err != nil {
			t.Fatalf("VerifySHA256SumsFile(%s): %v", fwDir, err)
		}
		if _, ok := checked[filepath.Base(rootfs)]; !ok {
			t.Fatalf("%s: rootfs %s is not listed in SHA256SUMS.txt", fwDir, filepath.Base(rootfs))
		}
	}
}

// The Tier 4 marker decides whether the update keeps the device's own vendor
// tree. It is read from the package contents, so a full-rootfs package — the
// ones already hardware-tested — must not be mistaken for one.
func TestVendorFromDeviceIsDetectedByThePackageMarker(t *testing.T) {
	fwDir := t.TempDir()
	if vendorFromDevice(fwDir) {
		t.Fatalf("a package with no marker must use the full-rootfs path")
	}
	if err := os.WriteFile(filepath.Join(fwDir, vendorFromDeviceArtifact), []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if !vendorFromDevice(fwDir) {
		t.Fatalf("the marker must select the vendor-from-device path")
	}
}

// A vendor-from-device package ships no system/workdir, so a Fresh Install would
// wipe the device's tree with nothing to put back. Refuse it; every mode that
// keeps the device's content stays allowed.
func TestVendorFromDeviceRefusesFreshInstallOnly(t *testing.T) {
	if err := vendorModeConflict(true, ModeFreshInstall); err == nil {
		t.Fatalf("Fresh Install must be refused for a vendor-from-device package")
	}
	for _, mode := range []OperationMode{ModeUpdateKeepConfig, ModeConfigureOnly, ModeBackupOnly, ModeRestoreBackup, ModeTestRAMBootOnly} {
		if err := vendorModeConflict(true, mode); err != nil {
			t.Errorf("mode %d keeps the device's content and must be allowed: %v", mode, err)
		}
	}
	if err := vendorModeConflict(false, ModeFreshInstall); err != nil {
		t.Errorf("a full-rootfs package must still allow Fresh Install: %v", err)
	}
}

func TestUniversalInputs121(t *testing.T) {
	dir := os.Getenv("CG_FW")
	if dir == "" {
		t.Skip("package not set")
	}
	for mode, expected := range map[OperationMode]string{ModeFreshInstall: "fresh121.gz", ModeUpdateKeepConfig: "client-v1.2.1.delta", ModeTestRAMBootOnly: "."} {
		files, p, err := firmwareArtifacts(dir, mode)
		if err != nil || filepath.Base(p) != expected {
			t.Fatal(mode, p, err)
		}
		if _, err = sshflash.VerifySHA256SumsSubset(dir, "SHA256SUMS.txt", files); err != nil {
			t.Fatal(err)
		}
	}
}
