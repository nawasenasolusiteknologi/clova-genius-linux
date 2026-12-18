package sshflash

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func mustEd25519(t *testing.T) string {
	t.Helper()
	k, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func TestValidateSSHAccess121(t *testing.T) {
	good := mustEd25519(t)
	if err := ValidateSSHAccess(good); err != nil {
		t.Fatalf("valid Ed25519 key rejected: %v", err)
	}
	// Empty means revoke, which is a legitimate request.
	if err := ValidateSSHAccess(""); err != nil {
		t.Fatalf("revoke rejected: %v", err)
	}
	if err := ValidateSSHAccess("   \n "); err != nil {
		t.Fatalf("blank revoke rejected: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"rsa key":      strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaPub))),
		"two keys":     good + "\n" + good,
		"with options": `no-pty ` + good,
		"garbage":      "not-a-key",
		"private key":  "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
	} {
		if err := ValidateSSHAccess(s); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A trailing comment is part of a normal .pub line, so it must be kept.
	if err := ValidateSSHAccess(good + " user@laptop"); err != nil {
		t.Errorf("key with a comment rejected: %v", err)
	}
}

func TestSSHOnlyModeTouchesOnlySSHFiles121(t *testing.T) {
	// The whole point of a separate mode is that Wi-Fi and the Xiaozhi
	// configuration are left alone. If any of these paths ever appears in a
	// script that runs on the device, the mode has silently become
	// Configure Only again.
	forbidden := []string{
		"wpa_clova.conf", "config.json", "wakeword.json", "client-id",
		"clova-xiaozhi-v2", "ssh_allowed_ips", "S99xiaozhi",
	}
	for name, script := range map[string]string{
		"mountSSHAccess":    mountSSHAccess,
		"commitSSHAccess":   commitSSHAccess,
		"revokeSSHAccess":   revokeSSHAccess,
		"rollbackSSHAccess": rollbackSSHAccess,
		"hostKeyPubScript":  hostKeyPubScript,
	} {
		for _, f := range forbidden {
			if strings.Contains(script, f) {
				t.Errorf("%s references %q; SSH-only mode must not rewrite other settings", name, f)
			}
		}
	}
	if len(SSHOnlyFiles) != 2 || SSHOnlyFiles[0] != sshAuthKeys || SSHOnlyFiles[1] != sshFlag {
		t.Fatalf("SSH-only file list changed: %v", SSHOnlyFiles)
	}
	// etc/clova-release may only ever be *tested* for, never written.
	if !strings.Contains(mountSSHAccess, "test -f etc/clova-release") {
		t.Error("the stock-firmware guard is gone")
	}
	for name, script := range map[string]string{"commit": commitSSHAccess, "revoke": revokeSSHAccess, "rollback": rollbackSSHAccess} {
		if strings.Contains(script, "clova-release") {
			t.Errorf("%s must not touch etc/clova-release", name)
		}
	}
	// A symlink where a directory is expected would send the write outside the
	// partition, so every component of both target paths is checked.
	for _, p := range []string{"etc", "etc/xiaozhi", "root", "root/.ssh", "etc/xiaozhi/enable_ssh"} {
		if !strings.Contains(mountSSHAccess, "test ! -L "+p) {
			t.Errorf("symlink guard missing for %s", p)
		}
	}
}

// stubBin makes the device-only commands the mount scripts call succeed
// locally, so the file-handling part of each script can be exercised here.
func stubBin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, n := range []string{"umount", "ubidetach", "ubiattach", "mount", "sync"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// runScript executes a device script with /mnt/sys rewritten to a local tree.
func runScript(t *testing.T, bin, dir, script string) error {
	t.Helper()
	cmd := exec.Command("sh", "-c", strings.ReplaceAll(script, "/mnt/sys", dir))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	return cmd.Run()
}

func seedInstalledTree(t *testing.T, dir string) {
	t.Helper()
	for _, d := range []string{"usr/local/bin", "etc/xiaozhi", "root/.ssh"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for n, v := range map[string]string{
		"usr/local/bin/clova-xiaozhi-v2": "old-client",
		"etc/clova-release":              "old-release",
		"root/.ssh/authorized_keys":      "ssh-ed25519 OLDKEY\n",
		"etc/xiaozhi/enable_ssh":         "1\n",
		"etc/xiaozhi/config.json":        `{"keep":"me"}`,
		"etc/xiaozhi/wpa_clova.conf":     "ssid=keep",
	} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSSHAccessRollback121(t *testing.T) {
	d := t.TempDir()
	bin := stubBin(t)
	seedInstalledTree(t, d)

	// Mount step: stage the current state so a failed write is recoverable.
	if err := runScript(t, bin, d, mountSSHAccess); err != nil {
		t.Fatalf("mount/stage: %v", err)
	}
	if _, err := os.Stat(filepath.Join(d, ".ssh121/ak")); err != nil {
		t.Fatalf("authorized_keys was not staged for rollback: %v", err)
	}

	// Stage a new key, then make the commit fail half way through.
	if err := os.WriteFile(filepath.Join(d, ".ssh121/authorized_keys"), []byte("ssh-ed25519 NEWKEY\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, ".ssh121/enable_ssh"), []byte("1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(d, ".ssh121/enable_ssh")); err != nil {
		t.Fatal(err)
	}
	if err := runScript(t, bin, d, commitSSHAccess); err == nil {
		t.Fatal("commit with a missing staged flag should have failed")
	}
	if err := runScript(t, bin, d, rollbackSSHAccess); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(d, "root/.ssh/authorized_keys"))
	if err != nil || string(b) != "ssh-ed25519 OLDKEY\n" {
		t.Fatalf("rollback did not restore the previous key: %q %v", string(b), err)
	}
	if _, err := os.Stat(filepath.Join(d, ".ssh121")); !os.IsNotExist(err) {
		t.Error("rollback left its staging directory behind")
	}
	if _, err := os.Stat(filepath.Join(d, "etc/xiaozhi/config.json")); err != nil {
		t.Error("SSH-only mode disturbed config.json")
	}

	// Success path: stage and commit a replacement key.
	if err := runScript(t, bin, d, mountSSHAccess); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, ".ssh121/authorized_keys"), []byte("ssh-ed25519 NEWKEY\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, ".ssh121/enable_ssh"), []byte("1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := runScript(t, bin, d, commitSSHAccess); err != nil {
		t.Fatalf("commit: %v", err)
	}
	b, _ = os.ReadFile(filepath.Join(d, "root/.ssh/authorized_keys"))
	if string(b) != "ssh-ed25519 NEWKEY\n" {
		t.Fatalf("key not replaced: %q", string(b))
	}
	if fi, err := os.Stat(filepath.Join(d, "root/.ssh")); err != nil || fi.Mode().Perm() != 0700 {
		t.Errorf("root/.ssh permissions wrong: %v %v", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(filepath.Join(d, "root/.ssh/authorized_keys")); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("authorized_keys permissions wrong: %v %v", fi.Mode().Perm(), err)
	}

	// Revoke removes both files and nothing else.
	if err := runScript(t, bin, d, mountSSHAccess); err != nil {
		t.Fatal(err)
	}
	if err := runScript(t, bin, d, revokeSSHAccess); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	for _, n := range []string{"root/.ssh/authorized_keys", "etc/xiaozhi/enable_ssh"} {
		if _, err := os.Stat(filepath.Join(d, n)); !os.IsNotExist(err) {
			t.Errorf("%s still present after revoke", n)
		}
	}
	if _, err := os.Stat(filepath.Join(d, "etc/xiaozhi/config.json")); err != nil {
		t.Error("revoke disturbed config.json")
	}
}

// An enrolled key must survive a firmware update: the update only moves the
// client binary and the release marker, so it must never reach the SSH files.
func TestExistingSSHKeySurvivesUpdateFirmware121(t *testing.T) {
	for _, script := range []string{mount121, commit121} {
		for _, f := range []string{"authorized_keys", "enable_ssh", "root/.ssh", "etc/xiaozhi"} {
			if strings.Contains(script, f) {
				t.Fatalf("the Tier 4 update path references %q, so it would disturb the enrolled key", f)
			}
		}
	}

	d := t.TempDir()
	bin := stubBin(t)
	seedInstalledTree(t, d)
	if err := os.MkdirAll(filepath.Join(d, ".update121"), 0700); err != nil {
		t.Fatal(err)
	}
	client, release := []byte("new-client"), []byte("new-release")
	if err := os.WriteFile(filepath.Join(d, ".update121/client"), client, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, ".update121/release"), release, 0644); err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(commit121, "/mnt/sys", d)
	cmd := exec.Command("sh", "-c", sprintf2(script, digest121(client), digest121(release)))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("update commit failed: %v %s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "root/.ssh/authorized_keys")); string(b) != "ssh-ed25519 OLDKEY\n" {
		t.Fatalf("the enrolled key did not survive the update: %q", string(b))
	}
	if b, _ := os.ReadFile(filepath.Join(d, "etc/xiaozhi/enable_ssh")); string(b) != "1\n" {
		t.Fatalf("the SSH enable flag did not survive the update: %q", string(b))
	}
	if b, _ := os.ReadFile(filepath.Join(d, "usr/local/bin/clova-xiaozhi-v2")); string(b) != "new-client" {
		t.Fatalf("the client was not updated: %q", string(b))
	}
}

// sprintf2 substitutes the two digests commit121 carries.
func sprintf2(format, a, b string) string {
	return strings.Replace(strings.Replace(format, "%s", a, 1), "%s", b, 1)
}

func TestHostKeyPubLine121(t *testing.T) {
	pub := mustEd25519(t)
	out := "Public key portion is:\n" + pub + " root@clova\nFingerprint: SHA256:abc\n"
	if got := hostKeyPubLine(out); !strings.HasPrefix(got, pub) || SSHPublicKeyFingerprint(got) != SSHPublicKeyFingerprint(pub) {
		t.Fatalf("host key not extracted: %q", got)
	}
	for _, s := range []string{"", "Fingerprint: SHA256:abc\n", "Public key portion is:\n"} {
		if got := hostKeyPubLine(s); got != "" {
			t.Errorf("extracted %q from output with no key", got)
		}
	}
	if fp := SSHPublicKeyFingerprint(pub); !strings.HasPrefix(fp, "SHA256:") || len(fp) < 20 {
		t.Errorf("fingerprint looks wrong: %q", fp)
	}
	if fp := SSHPublicKeyFingerprint("garbage"); fp != "" {
		t.Errorf("fingerprint of garbage should be empty, got %q", fp)
	}
}
