package sshflash

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// writeTarGz lays down a small archive so the reader is exercised against a real
// tar.gz rather than a mock of one.
func writeTarGz(t *testing.T, path string, members map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := gzip.NewWriter(f)
	tw := tar.NewWriter(zw)
	for name, body := range members {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

// The RAM-boot session has no wlan0, so the unit's identity has to come from the
// checkpoint. Reading the wrong thing here is how a post-reboot scan once ended
// up pointing at a different Clova.
func TestDeviceMACFromCheckpoint(t *testing.T) {
	dir := t.TempDir()
	receipt := &BackupReceipt{Dir: dir, Verified: true}
	const member = "etc/xiaozhi/device_id"

	// Nothing on disk yet: no answer, never a guessed one.
	if got := DeviceMACFromCheckpoint(receipt); got != "" {
		t.Fatalf("expected no MAC without an archive, got %q", got)
	}
	if got := DeviceMACFromCheckpoint(nil); got != "" {
		t.Fatalf("expected no MAC for a nil receipt, got %q", got)
	}

	// The config checkpoint is the normal source, and the trailing newline the
	// device writes must not leak into the stored identity.
	writeTarGz(t, filepath.Join(dir, "user-config-checkpoint.tar.gz"), map[string]string{
		"./etc/dropbear/dropbear_ed25519_host_key": "x",
		"./" + member: "d4:12:43:00:00:02\n",
	})
	if got := DeviceMACFromCheckpoint(receipt); got != "d4:12:43:00:00:02" {
		t.Fatalf("expected the unit's own MAC, got %q", got)
	}

	// A checkpoint that exists but says nothing usable must not be mistaken for
	// an identity, and must not stop the system backup from being consulted.
	writeTarGz(t, filepath.Join(dir, "user-config-checkpoint.tar.gz"), map[string]string{
		"./" + member: "belum-teraktivasi\n",
	})
	if got := DeviceMACFromCheckpoint(receipt); got != "" {
		t.Fatalf("a placeholder must not be accepted as a MAC, got %q", got)
	}
	writeTarGz(t, filepath.Join(dir, "mtd1-system-backup.tar.gz"), map[string]string{
		"./" + member: " D4:12:43:00:00:02\n",
	})
	if got := DeviceMACFromCheckpoint(receipt); got != "d4:12:43:00:00:02" {
		t.Fatalf("expected the fallback to the system backup, normalized, got %q", got)
	}
}
