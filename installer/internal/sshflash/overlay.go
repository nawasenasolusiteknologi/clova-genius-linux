package sshflash

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const targetSHA = "a94e89e67ee33a4df721510459b15927c3cfa40b1ebb30f83ba24822b3b07bba"
const releaseSHA = "86947a79e944ab183ad58e3efe76a6029a2566189073d756306dcde26b517a4e"

func digest121(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func assemble121(old, delta []byte) ([]byte, error) {
	offset := map[string]int{"9a1a67c0259a342f7022e1f53bbb80b64fdcce3e019a2fafb783c52fbcee1b4e": 7634464, "b4a6797bad1a627e29ed6ea84bc5b2ed920b89b1cc5b181e03cc660c96d4bdb6": 7404384}[digest121(old)]
	if offset == 0 || len(old) < offset+1317308 || len(delta) != 10944664-1317308 {
		return nil, fmt.Errorf("basis klien atau paket tidak kompatibel, update dibatalkan")
	}
	b := append(delta[:9537216:9537216], old[offset:offset+1317308]...)
	b = append(b, delta[9537216:]...)
	if digest121(b) != targetSHA {
		return nil, fmt.Errorf("SHA256 klien tidak cocok")
	}
	return b, nil
}
func checkpoint121(dir string) ([]byte, error) {
	f, e := os.Open(filepath.Join(dir, "mtd1-system-backup.tar.gz"))
	if e != nil {
		return nil, e
	}
	defer f.Close()
	z, e := gzip.NewReader(f)
	if e != nil {
		return nil, e
	}
	defer z.Close()
	t := tar.NewReader(z)
	need := map[string]bool{"system/workdir/evn_amlogic.sh": true, "system/workdir/misc/config": true, "system/workdir/lib/alsa/alsa.conf": true, "etc/clova-release": true, "etc/init.d/S99xiaozhi": true}
	var old []byte
	for {
		h, e := t.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		n := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag != tar.TypeReg || h.Size <= 0 {
			continue
		}
		delete(need, n)
		if n == "usr/local/bin/clova-xiaozhi-v2" && h.Size <= 16<<20 {
			if old != nil {
				return nil, fmt.Errorf("duplikat klien")
			}
			old, e = io.ReadAll(t)
			if e != nil {
				return nil, e
			}
		}
	}
	if len(need) != 0 || old == nil {
		return nil, fmt.Errorf("checkpoint belum memenuhi syarat Tier 4")
	}
	return old, nil
}

// Preserve the original 16 MiB floor and reserve at least 4 MiB beyond staged data.
func updatePreflight121(hash string, clientBytes, releaseBytes int) string {
	limit := (clientBytes+1023)/1024 + (releaseBytes+1023)/1024 + 4096
	if limit < 16384 {
		limit = 16384
	}
	return fmt.Sprintf(mount121, limit, limit, hash)
}

const mount121 = `
set -e
fail(){ echo "UPDATE-$1 $2" >&2; exit 1; }
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
ubiattach -m 1 || fail ATTACH "Gagal menghubungkan UBI mtd1"
mkdir -p /mnt/sys || fail DIR "Tidak dapat membuat titik mount"
mount -t ubifs /dev/ubi0_0 /mnt/sys || fail MOUNT "Gagal memasang UBIFS"
cd /mnt/sys || fail CD "Tidak dapat masuk ke volume"
for p in usr usr/local usr/local/bin etc usr/local/bin/clova-xiaozhi-v2 etc/clova-release; do
 test ! -L "$p" || fail LINK "Tautan tidak diizinkan: $p"
done
for p in etc/clova-release usr/local/bin/clova-xiaozhi-v2; do
 test -f "$p" || fail FILE "Berkas hilang atau bukan berkas biasa: $p"
done
report=$(df -k .) || fail DF "Gagal membaca kapasitas UBIFS"
free=$(echo "$report" | awk 'END {if (NF>=5 && $(NF-1) ~ /^[0-9]+%%$/) print $(NF-2)}') || fail DF "Gagal membaca hasil df"
case "$free" in ''|*[!0-9]*) fail DF "Format kapasitas UBIFS tidak dikenali";; esac
test "$free" -gt %d || fail SPACE "Tersedia $free KiB pada mtd1. Perlu lebih dari %d KiB. Update dihentikan sebelum penggantian berkas."
echo "UPDATE-CAPACITY tersedia=$free KiB"
echo '%s  usr/local/bin/clova-xiaozhi-v2' | sha256sum -c - || fail HASH "Klien aktif berbeda dari checkpoint"
if test -e .update121 || test -L .update121; then fail STALE "Direktori .update121 sudah ada. Pertahankan checkpoint dan periksa sesi sebelumnya."; fi
mkdir -m 700 .update121 || fail STAGE "Gagal membuat direktori kerja"
`
const commit121 = `
set -e
cd /mnt/sys
echo '%s  .update121/client' | sha256sum -c -
echo '%s  .update121/release' | sha256sum -c -
sync
ln usr/local/bin/clova-xiaozhi-v2 .update121/old
mv -f .update121/client usr/local/bin/clova-xiaozhi-v2
if ! mv -f .update121/release etc/clova-release; then
 mv -f .update121/old usr/local/bin/clova-xiaozhi-v2
 exit 1
fi
rm .update121/old
sync
`

func (c *Client) UpdateFirmware(path string, cp *BackupReceipt, vendor bool, prog ProgressFunc, logFn LogFunc) error {
	if !vendor || filepath.Base(path) != "client-v1.2.1.delta" {
		return fmt.Errorf("wajib Tier 4")
	}
	if e := VerifyBackupReceipt(cp, true); e != nil {
		return e
	}
	old, e := checkpoint121(cp.Dir)
	if e != nil {
		return e
	}
	d, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	b, e := assemble121(old, d)
	if e != nil {
		return e
	}
	r, e := os.ReadFile(filepath.Join(filepath.Dir(path), "clova-release"))
	if e != nil || digest121(r) != releaseSHA {
		return fmt.Errorf("metadata tidak valid")
	}
	if prog != nil {
		prog("Tier 4", 25, "Klien terverifikasi. Menyiapkan pembaruan.")
	}
	mounted := true
	defer func() {
		if mounted {
			_, _ = c.Run("sync; umount /mnt/sys && ubidetach -m 1")
		}
	}()
	out, err := c.Run(updatePreflight121(digest121(old), len(b), len(r)))
	if err != nil {
		return fmt.Errorf("pemeriksaan awal Update Firmware: %w", err)
	}
	if logFn != nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "UPDATE-CAPACITY ") {
				logFn(line)
			}
		}
	}
	cleanup := func() error {
		_, err := c.Run("cd /mnt/sys/.update121 && rm -f client release && cd .. && rmdir .update121")
		return err
	}
	if e = c.writeRemoteFile("/mnt/sys/.update121/client", b, "0755"); e == nil {
		e = c.writeRemoteFile("/mnt/sys/.update121/release", r, "0644")
	}
	if e == nil {
		_, e = c.Run(fmt.Sprintf(commit121, targetSHA, releaseSHA))
	}
	if e != nil {
		_ = cleanup()
		return e
	}
	if e = cleanup(); e != nil {
		return e
	}
	_, e = c.Run("sync && umount /mnt/sys && ubidetach -m 1 || exit 1; (sleep 1; reboot -f) >/dev/null 2>&1 &")
	mounted = false
	return e
}
