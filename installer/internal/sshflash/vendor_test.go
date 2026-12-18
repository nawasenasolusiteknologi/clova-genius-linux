package sshflash

import (
	"strings"
	"testing"
)

// The vendor tree a Tier 4 package does not ship is taken from the device, so
// the update must refuse to wipe the partition unless the files the boot chain
// actually reads are already there. This pins the list: /etc/init.d/S05linkplay.sh
// sources evn_amlogic.sh, which copies lib/alsa to /tmp as the ALSA config and
// misc/config as the mplayer home. A path added here without the boot chain
// reading it would refuse devices that are perfectly flashable.
func TestVendorTreeRequiresExactlyWhatTheBootChainReads(t *testing.T) {
	want := []string{
		"system/workdir/evn_amlogic.sh",
		"system/workdir/misc/config",
		"system/workdir/lib/alsa/alsa.conf",
	}
	if len(VendorTreeRequired) != len(want) {
		t.Fatalf("require list changed: got %v, want %v", VendorTreeRequired, want)
	}
	for i, p := range want {
		if VendorTreeRequired[i] != p {
			t.Errorf("require[%d] = %q, want %q", i, VendorTreeRequired[i], p)
		}
		if !strings.HasPrefix(p, VendorTreePath+"/") {
			t.Errorf("%q is outside %s, so it is shipped in the package and must not be required from the device", p, VendorTreePath)
		}
	}
}

// The gate has to abort before anything is wiped. An update that wipes first and
// then finds the tree missing leaves the device with no ALSA config and no
// Linkplay environment, which is exactly the state this gate exists to prevent.
func TestVendorKeepRefusesBeforeTouchingAnything(t *testing.T) {
	s := vendorKeepScript()
	if !strings.Contains(s, "VENDOR_TREE_MISSING") || !strings.Contains(s, "exit 1") {
		t.Fatalf("gate must abort when a required file is absent:\n%s", s)
	}
	// The only thing it may delete is a stale parked tree from an interrupted
	// run; the tree itself and the partition must be untouched here.
	for _, bad := range []string{"rm -rf /mnt/sys/*", "rm -rf /mnt/sys/system", "rm -rf /mnt/sys/.clova-vendor/../"} {
		if strings.Contains(s, bad) {
			t.Fatalf("gate must not delete the tree or the partition (%q):\n%s", bad, s)
		}
	}
	// A rename inside the mounted partition, never a copy into the RAM session's
	// tmpfs: the stock tree is ~48 MB and would not fit.
	if !strings.Contains(s, "mv /mnt/sys/system/workdir /mnt/sys/.clova-vendor") {
		t.Fatalf("vendor tree must be renamed aside, not copied:\n%s", s)
	}
	if strings.Contains(s, "cp -a /mnt/sys/system/workdir") {
		t.Fatalf("vendor tree must not be copied into tmpfs:\n%s", s)
	}
	// It is parked as a dotfile because the wipe that follows is `rm -rf /mnt/sys/*`,
	// which does not match dotfiles.
	if !strings.Contains(s, "/mnt/sys/.clova-vendor") {
		t.Fatalf("parked tree must survive `rm -rf /mnt/sys/*`, so it must be a dotfile:\n%s", s)
	}
	// An interrupted run leaves the tree parked and system/workdir gone, which the
	// require loop below would refuse. Putting it back first makes a retry heal.
	if !strings.Contains(s, "mv /mnt/sys/.clova-vendor /mnt/sys/system/workdir") {
		t.Fatalf("a retry after an interrupted run must put the parked tree back:\n%s", s)
	}
	if strings.Index(s, "mv /mnt/sys/.clova-vendor /mnt/sys/system/workdir") > strings.Index(s, "VENDOR_TREE_MISSING") {
		t.Fatalf("the tree must be put back before the require loop runs:\n%s", s)
	}
	for _, f := range VendorTreeRequired {
		if !strings.Contains(s, f) {
			t.Errorf("gate does not check %s:\n%s", f, s)
		}
	}
}

// A restore that silently did nothing must be caught before the reboot, not at
// the next boot when the device is already running the new rootfs.
func TestVendorRestoreReChecksTheTree(t *testing.T) {
	s := vendorRestoreScript()
	if !strings.Contains(s, "mv /mnt/sys/.clova-vendor /mnt/sys/system/workdir") {
		t.Fatalf("restore must put the device's own tree back:\n%s", s)
	}
	if !strings.Contains(s, "VENDOR_TREE_LOST") || !strings.Contains(s, "exit 1") {
		t.Fatalf("restore must re-check the tree before the reboot:\n%s", s)
	}
	for _, f := range VendorTreeRequired {
		if !strings.Contains(s, f) {
			t.Errorf("restore does not re-check %s:\n%s", f, s)
		}
	}
}
