package sshflash

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRejectBadInputs121(t *testing.T) {
	for _, n := range []string{"../bad", "/file", "a/../file", "bad\\name", "symlink", "duplicate", "bad-hash", "etc/clova-release", "missing"} {
		var b bytes.Buffer
		g := gzip.NewWriter(&b)
		w := tar.NewWriter(g)
		h := &tar.Header{Name: n, Mode: 0600}
		if n == "symlink" {
			h.Typeflag = tar.TypeSymlink
			h.Linkname = "foo"
		}
		w.WriteHeader(h)
		if n == "duplicate" {
			w.WriteHeader(h)
		}
		w.Close()
		g.Close()
		if _, e := select121(&b, map[string]string{"missing": "fake"}, true); e == nil {
			t.Fatal(n)
		}
	}
	if ValidateFresh(UserConfig{WiFiSSID: "ssid", EnableSSH: true, SSHPublicKey: "invalid"}) == nil {
		t.Fatal("invalid SSH accepted")
	}
	if ValidateFresh(UserConfig{WiFiSSID: "ssid\ninvalid"}) == nil {
		t.Fatal("invalid SSID accepted")
	}
	if _, err := wav121([]byte("not PCM")); err == nil {
		t.Fatal("bad audio")
	}
}
func TestFreshOffline121(t *testing.T) {
	dir := os.Getenv("CG_BASE")
	if dir == "" {
		t.Skip("local original backup required")
	}
	fw := os.Getenv("CG_FW")
	sums, e := VerifySHA256SumsFile(dir, "SHA256SUMS.txt")
	if e != nil {
		t.Fatal(e)
	}
	r := &BackupReceipt{Dir: dir, Verified: true, HasRawRO: true, HasConfigCheckpoint: true, FilesSHA256: sums}
	if e = full121(r); e != nil {
		t.Fatal(e)
	}
	pin, e := os.ReadFile(filepath.Join(dir, "mtd2-ecc.bin"))
	if e != nil {
		t.Fatal(e)
	}
	c := &Client{runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
		if !strings.Contains(cmd, "dump-ecc /dev/mtd2ro") {
			t.Fatal("unexpected command")
		}
		return pin, nil, 0, nil
	}}
	if e = c.matchFresh(dir); e != nil {
		t.Fatal(e)
	}
	pin[99999] ^= 1
	if e = c.matchFresh(dir); e == nil {
		t.Fatal("foreign unit")
	}
	decode := decode121
	if runtime.GOOS != "windows" {
		decode = func(b []byte) ([]byte, error) {
			v, e := os.ReadFile(os.Getenv("CG_WAV"))
			if e != nil {
				return nil, e
			}
			return wav121(v)
		}
	}
	m, e := make121(fw, dir, UserConfig{WiFiSSID: "lab-offline"}, decode)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"etc/clova-release", "usr/local/bin/clova-xiaozhi-v2", "usr/bin/busybox", "usr/lib/modules/4.9.68/kernel/broadcom/wifi/dhd.ko", "etc/xiaozhi/client-id", "etc/init.d/S99xiaozhi", "opt/bt/bin/brcm-hci-attach", "etc/wifi/6355sd/nvram.txt"} {
		if len(m.files[n]) == 0 {
			t.Fatal(n)
		}
	}
	for _, n := range []string{"etc/xiaozhi/enable_ssh", "root/.ssh/authorized_keys", "etc/dhcpcd.secret", "etc/dhcpcd.duid", "etc/random-seed"} {
		if _, ok := m.files[n]; ok {
			t.Fatal(n)
		}
	}
	t.Log("system files", len(m.files), "links", len(m.links), "client", digest121(m.files["usr/local/bin/clova-xiaozhi-v2"]))
	if runtime.GOOS == "windows" {
		if e = m.stream(io.Discard); e != nil {
			t.Fatal(e)
		}
		return
	}
	for _, mode := range []string{"success", "truncated"} {
		d := t.TempDir()
		// Seed a realistic factory rootfs layout: 5 system dirs with old markers,
		// leftover RC4 .cg-new, root symlinks, and boot mountpoints.
		for _, k := range []string{"root", "usr", "etc", "opt", "var", ".cg-new"} {
			if e = os.Mkdir(filepath.Join(d, k), 0700); e != nil {
				t.Fatal(e)
			}
			os.WriteFile(filepath.Join(d, k, "old"), []byte("ok"), 0600)
		}
		for _, k := range []string{"dev", "proc", "sys", "tmp", "run", "bkupgrade"} {
			if e = os.Mkdir(filepath.Join(d, k), 0755); e != nil {
				t.Fatal(e)
			}
		}
		for _, k := range []string{"bin", "lib", "sbin"} {
			if e = os.Symlink("usr/"+k, filepath.Join(d, k)); e != nil {
				t.Fatal(e)
			}
		}
		if e = os.Symlink("bin/busybox", filepath.Join(d, "linuxrc")); e != nil {
			t.Fatal(e)
		}
		// Run selective wipe portion of prepareFreshScript (skipping UBI mount/umount).
		prep := strings.ReplaceAll(prepareFreshScript(m.payload()), "/mnt/sys", d)
		var kept []string
		for _, line := range strings.Split(prep, "\n") {
			tr := strings.TrimSpace(line)
			if strings.HasPrefix(tr, "umount ") || strings.HasPrefix(tr, "ubidetach ") ||
				strings.HasPrefix(tr, "ubiattach ") || strings.HasPrefix(tr, "mount ") ||
				tr == "sync" {
				continue
			}
			kept = append(kept, line)
		}
		if out, err := exec.Command("sh", "-c", strings.Join(kept, "\n")).CombinedOutput(); err != nil {
			t.Fatalf("selective wipe prep failed: %v: %s", err, string(out))
		}
		// Extract directly into d (in-place wipe-first, no .cg-new).
		cmd := exec.Command("tar", "-xf", "-", "-C", d)
		in, _ := cmd.StdinPipe()
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		if e = m.stream(in); e != nil {
			t.Fatal(e)
		}
		in.Close()
		if e = cmd.Wait(); e != nil {
			t.Fatal(e)
		}
		if mode == "truncated" {
			os.WriteFile(filepath.Join(d, "etc/clova-release"), []byte("bad"), 0600)
		}
		script := "set -e; cd " + d + "\n" + m.linkScript() + strings.ReplaceAll(verifyFresh, "/mnt/sys", d)
		script = strings.ReplaceAll(script, "\nsync\n", "\n")
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		if (err == nil) != (mode == "success") {
			t.Fatal(mode, err, string(out))
		}
		for _, k := range []string{"root", "usr", "etc", "opt", "var"} {
			if _, e = os.Stat(filepath.Join(d, k, "old")); e == nil {
				t.Fatal("old factory file survived wipe", mode, k)
			}
		}
		for _, k := range []string{"bin", "lib", "sbin"} {
			target, err := os.Readlink(filepath.Join(d, k))
			if err != nil || target != "usr/"+k {
				t.Fatalf("root symlink %s damaged: target=%q err=%v", k, target, err)
			}
		}
		for _, k := range []string{"dev", "proc", "sys", "tmp", "run", "bkupgrade"} {
			if st, err := os.Stat(filepath.Join(d, k)); err != nil || !st.IsDir() {
				t.Fatalf("boot mountpoint %s missing after wipe: %v", k, err)
			}
		}
		if _, err := os.Stat(filepath.Join(d, ".cg-new")); err == nil {
			t.Fatal("leftover .cg-new was not cleared")
		}
		if mode == "success" {
			if _, err := os.Stat(filepath.Join(d, ".hashes")); err == nil {
				t.Fatal(".hashes was not cleaned up after verification")
			}
		}
		t.Log(mode, "PASS")
	}
}

func TestSSHAndManifest121(t *testing.T) {
	k, _, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := ssh.NewPublicKey(k)
	if e != nil {
		t.Fatal(e)
	}
	text := string(ssh.MarshalAuthorizedKey(pub))
	if ValidateKey121(UserConfig{EnableSSH: true, SSHPublicKey: text}) != nil {
		t.Fatal("single key rejected")
	}
	for _, s := range []string{text + text, "no-pty " + text, "", "not-a-key"} {
		if ValidateKey121(UserConfig{EnableSSH: true, SSHPublicKey: s}) == nil {
			t.Fatal("bad key accepted")
		}
	}
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "sum"), []byte(digest121(nil)+"  ../outside\n"), 0600)
	if _, e := VerifySHA256SumsFile(d, "sum"); e == nil || !strings.Contains(e.Error(), "manifest") {
		t.Fatal(e)
	}
}
func TestStockMemberSafety121(t *testing.T) {
	for _, kind := range []string{"regular", "link", "duplicate", "foreign", "escape", "tamper", "installed"} {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		tw := tar.NewWriter(z)
		for _, n := range []string{"bin", "lib", "sbin"} {
			dest := "usr/" + n
			if kind == "foreign" {
				dest = "wrong"
			}
			tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeSymlink, Linkname: dest})
		}
		h := tar.Header{Name: "needed", Mode: 0600, Size: 1}
		if kind == "link" {
			h.Typeflag = tar.TypeSymlink
			h.Size = 0
			h.Linkname = "other"
		}
		if kind == "installed" {
			tw.WriteHeader(&tar.Header{Name: "etc/clova-release"})
		}
		if kind == "escape" {
			tw.WriteHeader(&tar.Header{Name: "../ignore"})
		}
		tw.WriteHeader(&h)
		if h.Size > 0 {
			tw.Write([]byte("x"))
		}
		if kind == "duplicate" {
			tw.WriteHeader(&h)
			tw.Write([]byte("x"))
		}
		tw.Close()
		z.Close()
		want := digest121([]byte("x"))
		if kind == "tamper" {
			want = digest121([]byte("y"))
		}
		_, e := select121(&b, map[string]string{"needed": want}, true)
		if (e == nil) != (kind == "regular") {
			t.Fatal(kind, e)
		}
	}
}
