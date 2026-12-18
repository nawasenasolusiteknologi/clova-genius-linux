package sshflash

import (
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SSH-only maintenance mode. It reuses the RAM-boot session that every other
// mode already has, mounts the device's own mtd1 and changes exactly the two
// files S55dropbear reads: /root/.ssh/authorized_keys and the enable flag.
// Nothing else on the partition is read or rewritten, and no reboot is issued.
//
// The device's S55dropbear starts Dropbear with "-s -g -j -k": password logins
// off, root password logins off, port forwarding off. There is therefore no
// root password anywhere in this flow, and the installer never holds or ships a
// private key — it only ever receives the operator's public key.
const (
	sshAuthKeys = "root/.ssh/authorized_keys"
	sshFlag     = "etc/xiaozhi/enable_ssh"
)

// SSHOnlyFiles are the only paths SSH-only mode may write. Update Firmware and
// Fresh Install are unaffected by them, which is what lets an enrolled key
// survive a later firmware update.
var SSHOnlyFiles = []string{sshAuthKeys, sshFlag}

// ValidateSSHAccess accepts either a single Ed25519 public key line (enroll or
// replace) or nothing at all (revoke). Anything else is refused before the
// device is touched: a malformed key that reached authorized_keys would leave
// SSH permanently refusing the operator's real key.
func ValidateSSHAccess(pub string) error {
	pub = strings.TrimSpace(pub)
	if pub == "" {
		return nil
	}
	k, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil || len(opts) != 0 || len(rest) != 0 || k.Type() != ssh.KeyAlgoED25519 || strings.ContainsAny(pub, "\r\n") {
		return fmt.Errorf("kunci SSH harus tepat satu public key Ed25519 (.pub) dalam satu baris; kosongkan kolom untuk mencabut akses")
	}
	return nil
}

// SSHPublicKeyFingerprint returns the OpenSSH-style SHA256 fingerprint of a
// public key line, so the operator can compare it with what the device offers
// on first connection. It only ever sees public material.
func SSHPublicKeyFingerprint(pubLine string) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(pubLine)))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

// hostKeyPubLine picks the device's Ed25519 host public key out of a shell
// transcript. Kept separate from the script so the parsing is testable.
func hostKeyPubLine(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ssh-ed25519 ") {
			return line
		}
	}
	return ""
}

// The mount is the point where a stock unit is refused. Stock vendor firmware
// has neither etc/clova-release nor etc/xiaozhi, so there is nothing for
// S55dropbear to read and enabling SSH would be meaningless. Every path that is
// written through is also checked for symlinks first: a link where a directory
// is expected would send the write outside the partition.
const mountSSHAccess = `
set -e
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
ubiattach -m 1
mkdir -p /mnt/sys
mount -t ubifs /dev/ubi0_0 /mnt/sys
cd /mnt/sys
test ! -L etc
test ! -L etc/xiaozhi
test ! -L root
test ! -L root/.ssh
test ! -L etc/xiaozhi/enable_ssh
test -d etc/xiaozhi
test -f etc/clova-release
rm -rf .ssh121
mkdir -m 700 .ssh121
if [ -e root/.ssh/authorized_keys ]; then cp -p root/.ssh/authorized_keys .ssh121/ak; fi
if [ -e etc/xiaozhi/enable_ssh ]; then cp -p etc/xiaozhi/enable_ssh .ssh121/flag; fi
`

// commitSSHAccess moves the staged files into place. The previous contents were
// copied to .ssh121 by the mount step, so a failure here is recoverable.
const commitSSHAccess = `
set -e
cd /mnt/sys
test -s .ssh121/authorized_keys
mkdir -p root/.ssh
chmod 0700 root/.ssh
mv -f .ssh121/authorized_keys root/.ssh/authorized_keys
chmod 0600 root/.ssh/authorized_keys
mv -f .ssh121/enable_ssh etc/xiaozhi/enable_ssh
chmod 0644 etc/xiaozhi/enable_ssh
sync
rm -rf .ssh121
`

// revokeSSHAccess removes both files, which is what turns Dropbear off: it
// starts only when the flag and a non-empty authorized_keys are both present.
const revokeSSHAccess = `
set -e
cd /mnt/sys
rm -f root/.ssh/authorized_keys etc/xiaozhi/enable_ssh
sync
rm -rf .ssh121
`

// rollbackSSHAccess puts back whatever the mount step saved.
const rollbackSSHAccess = `
cd /mnt/sys 2>/dev/null || exit 0
if [ -e .ssh121/ak ]; then
 mkdir -p root/.ssh
 mv -f .ssh121/ak root/.ssh/authorized_keys
 chmod 0700 root/.ssh 2>/dev/null || true
 chmod 0600 root/.ssh/authorized_keys 2>/dev/null || true
else
 rm -f root/.ssh/authorized_keys
fi
if [ -e .ssh121/flag ]; then
 mv -f .ssh121/flag etc/xiaozhi/enable_ssh
else
 rm -f etc/xiaozhi/enable_ssh
fi
sync
rm -rf .ssh121
exit 0
`

// hostKeyPubScript prints the device's own Ed25519 host public key, if it has
// one. It is read-only and never emits private material: only the public half,
// either from the .pub file Dropbear writes or from dropbearkey -y.
const hostKeyPubScript = `
cd /mnt/sys 2>/dev/null || exit 0
pub=""
if [ -s etc/dropbear/dropbear_ed25519_host_key.pub ]; then
 pub=$(grep '^ssh-ed25519 ' etc/dropbear/dropbear_ed25519_host_key.pub 2>/dev/null | head -n1)
fi
if [ -z "$pub" ] && [ -s etc/dropbear/dropbear_ed25519_host_key ]; then
 for cmd in "/mnt/sys/opt/ssh/lib/ld-musl-aarch64.so.1 --library-path /mnt/sys/opt/ssh/lib /mnt/sys/opt/ssh/bin/dropbearkey" "/usr/bin/dropbearkey"; do
  pub=$($cmd -y -f /mnt/sys/etc/dropbear/dropbear_ed25519_host_key 2>/dev/null | grep '^ssh-ed25519 ' | head -n1)
  [ -n "$pub" ] && break
 done
fi
[ -n "$pub" ] && echo "$pub"
exit 0
`

// ConfigureSSHAccess enrolls, replaces or revokes the operator's public key on
// a unit that is already running the Xiaozhi system, without rewriting the
// firmware or any other configuration file. It returns the device's SSH host
// key fingerprint when the device has one, so the operator can verify the unit
// they are about to trust.
func (c *Client) ConfigureSSHAccess(publicKey string, logFn LogFunc) (string, error) {
	pub := strings.TrimSpace(publicKey)
	if err := ValidateSSHAccess(pub); err != nil {
		return "", err
	}
	revoke := pub == ""
	if logFn != nil {
		if revoke {
			logFn("[SSH] Mencabut akses SSH (authorized_keys & flag enable_ssh dihapus).")
		} else {
			logFn("[SSH] Mendaftarkan public key Ed25519 pada unit ini (tanpa reflash).")
		}
		logFn("[SSH] Mount mtd1 read-write (hanya berkas SSH yang disentuh)...")
	}
	if _, err := c.Run(mountSSHAccess); err != nil {
		return "", fmt.Errorf("unit ini tidak dapat dikonfigurasi lewat mode SSH: pastikan perangkat sudah terpasang Xiaozhi (bukan firmware pabrik): %w", err)
	}
	mounted := true
	defer func() {
		if mounted {
			_, _ = c.Run("sync; umount /mnt/sys 2>/dev/null || true; ubidetach -m 1 2>/dev/null || true")
		}
	}()

	if !revoke {
		if err := c.writeRemoteFile("/mnt/sys/.ssh121/authorized_keys", []byte(pub+"\n"), "0600"); err != nil {
			_, _ = c.Run(rollbackSSHAccess)
			return "", err
		}
		if err := c.writeRemoteFile("/mnt/sys/.ssh121/enable_ssh", []byte("1\n"), "0644"); err != nil {
			_, _ = c.Run(rollbackSSHAccess)
			return "", err
		}
	}
	commit := commitSSHAccess
	if revoke {
		commit = revokeSSHAccess
	}
	if _, err := c.Run(commit); err != nil {
		_, _ = c.Run(rollbackSSHAccess)
		return "", fmt.Errorf("gagal menerapkan perubahan SSH; keadaan sebelumnya dikembalikan: %w", err)
	}

	fingerprint := c.sshHostKeyFingerprint(logFn)

	if _, err := c.Run("sync && umount /mnt/sys && ubidetach -m 1 || exit 1"); err != nil {
		return "", err
	}
	mounted = false
	if logFn != nil {
		logFn("[SSH] Selesai. Tidak ada reboot otomatis: cabut kabel USB, lalu cabut & colokkan kembali adaptor daya Clova.")
	}
	return fingerprint, nil
}

// sshHostKeyFingerprint reads the unit's own host key fingerprint. A device
// that has not booted the Xiaozhi system yet has no host key, and that is not a
// failure — it just means there is nothing to verify until its first boot.
func (c *Client) sshHostKeyFingerprint(logFn LogFunc) string {
	out, err := c.Run(hostKeyPubScript)
	if err != nil {
		return ""
	}
	line := hostKeyPubLine(out)
	if line == "" {
		if logFn != nil {
			logFn("[SSH] Host key perangkat belum dibuat (Dropbear membuatnya saat boot pertama Xiaozhi), jadi belum ada sidik jari yang bisa dicocokkan.")
		}
		return ""
	}
	fp := SSHPublicKeyFingerprint(line)
	if fp == "" {
		return ""
	}
	if logFn != nil {
		logFn("[SSH] Sidik jari host key perangkat (SHA256): " + fp)
		logFn("[SSH] Cocokkan nilai ini pada koneksi pertama; bila berbeda, JANGAN lanjutkan.")
	}
	return fp
}
