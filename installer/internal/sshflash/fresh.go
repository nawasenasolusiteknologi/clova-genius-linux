package sshflash

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed fresh121.json
var freshProfile []byte

type record121 struct {
	H, S string
	M    int64
}
type profile121 struct {
	F                   map[string]record121
	L                   map[string]string
	Pack, Welcome, Tone string
	// Rev holds one complete digest profile per factory firmware revision,
	// keyed by device path. A unit must satisfy exactly one of them.
	Rev map[string]map[string]string
}
type image121 struct {
	files map[string][]byte
	modes map[string]int64
	links map[string]string
	rev   string
	meta  *universalMeta
}

const bootSound = "var/lib/clova/assets/sound/system/b_bootUp.mp3"
const system121 = "mtd1-system-backup.tar.gz"

func profile() (profile121, error) {
	var p profile121
	err := json.Unmarshal(freshProfile, &p)
	return p, err
}

func tarTypeLabel121(flag byte) string {
	switch flag {
	case tar.TypeReg, tar.TypeRegA:
		return "reg"
	case tar.TypeLink:
		return "hardlink"
	case tar.TypeSymlink:
		return "symlink"
	case tar.TypeChar:
		return "char"
	case tar.TypeBlock:
		return "block"
	case tar.TypeDir:
		return "dir"
	case tar.TypeFifo:
		return "fifo"
	default:
		return "tipe-lain"
	}
}

// classifyLayoutMismatch121 returns a fixed diagnostic category for an entry in
// {"bin", "lib", "sbin"} without ever echoing arbitrary symlink targets.
func classifyLayoutMismatch121(h *tar.Header, expectedTarget string) string {
	if h.Typeflag == tar.TypeSymlink {
		switch h.Linkname {
		case "/" + expectedTarget:
			return "symlink absolut (bukan relatif)"
		case expectedTarget + "/":
			return "symlink berslash akhir"
		default:
			return "symlink ke target lain"
		}
	}
	return tarTypeLabel121(h.Typeflag)
}

func formatLayoutMismatch121(mismatches map[string]string, markers map[string]bool, legacy bool) error {
	keys := make([]string, 0, len(mismatches))
	for k := range mismatches {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	isSplitUsr := len(mismatches) == 3 &&
		mismatches["bin"] == "dir" &&
		mismatches["lib"] == "dir" &&
		mismatches["sbin"] == "dir"

	var msg string
	if isSplitUsr && len(markers) == 0 {
		msg = "struktur pabrik tidak cocok: tata letak split-usr terdeteksi (bin, lib, sbin berupa direktori, diharapkan symlink merged-usr ke usr/<nama>); komponen varian ini belum didukung dan tidak ada data yang dihapus. Simpan backup."
	} else {
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%s", k, mismatches[k]))
		}
		msg = fmt.Sprintf("struktur pabrik tidak cocok: %s (diharapkan symlink merged-usr ke usr/<nama>)", strings.Join(parts, ", "))
		if len(keys) > 0 && len(keys) < 3 && mismatches[keys[0]] == "dir" {
			msg += " Tata letak campuran."
		}
	}

	if isSplitUsr && legacy {
		msg += " Struktur system/workdir dengan runtime 2.23 terdeteksi. Versi firmware belum terverifikasi."
	}
	if len(markers) > 0 {
		names := make([]string, 0, len(markers))
		for m := range markers {
			names = append(names, m)
		}
		sort.Strings(names)
		msg += fmt.Sprintf("; penanda Xiaozhi juga ditemukan: %s", strings.Join(names, ", "))
	}
	if isSplitUsr && len(markers) == 0 {
		return &splitDetected{fmt.Errorf("%s", msg)}
	}
	return fmt.Errorf("%s", msg)
}

// scan121 enforces the archive rules and buffers the members named in want. A
// factory archive is additionally checked for the factory layout and for Xiaozhi
// markers; an unlisted member is ignored there, but refused in the replacement
// pack, which must carry exactly the files the profile names.
//
// Only regular, explicitly named members are copied into memory. No archived
// path, ownership, link or permission is used for writes to the PC or target.
func scan121(r io.Reader, want map[string]bool, stock bool) (map[string][]byte, error) {
	return scanLayout(r, want, stock, false)
}
func scanLayout(r io.Reader, want map[string]bool, stock, split bool) (map[string][]byte, error) {
	gz, e := gzip.NewReader(r)
	if e != nil {
		return nil, e
	}
	defer gz.Close()
	raw := &io.LimitedReader{R: gz, N: 160 << 20}
	t := tar.NewReader(raw)
	got := map[string][]byte{}
	seen := map[string]bool{}
	layout := map[string]string{"lib": "usr/lib", "bin": "usr/bin", "sbin": "usr/sbin"}
	layoutMismatches := map[string]string{}
	markersSeen := map[string]bool{}
	legacyFiles := map[string]bool{
		"system/workdir/bin/amixer": false, "system/workdir/lib/alsa/alsa.conf": false,
		"system/workdir/misc/Voice-prompt/kr/b_bootUp.mp3": false,
		"lib/libc-2.23.so": false, "lib/ld-2.23.so": false,
	}
	for i := 0; ; i++ {
		h, e := t.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		n := strings.TrimPrefix(h.Name, "./")
		n = strings.TrimSuffix(n, "/")
		if n == "" || n == "." {
			continue
		}
		if i > 20000 || path.Clean(n) != n || strings.HasPrefix(n, "/") || strings.HasPrefix(n, "../") || n == ".." || strings.ContainsAny(n, "\\\r\n") || seen[n] {
			return nil, fmt.Errorf("arsip tidak aman atau ganda")
		}
		seen[n] = true
		if _, ok := legacyFiles[n]; stock && ok {
			legacyFiles[n] = h.Typeflag == tar.TypeReg && h.Size > 0 && h.Size <= 32<<20
		}
		if target, ok := layout[n]; stock && ok && !validRoot(h, target, split) {
			layoutMismatches[n] = classifyLayoutMismatch121(h, target)
			continue
		}
		if stock && (n == "etc/clova-release" || n == "usr/local/bin/clova-xiaozhi-v2" || n == "etc/xiaozhi" || n == "etc/init.d/S99xiaozhi") {
			markersSeen[n] = true
			continue
		}
		if len(layoutMismatches) > 0 || len(markersSeen) > 0 {
			continue
		}
		if !want[n] {
			if stock {
				continue
			}
			return nil, fmt.Errorf("aset tidak terdaftar")
		}
		if h.Typeflag != tar.TypeReg || h.Size > 32<<20 {
			return nil, fmt.Errorf("tipe/ukuran komponen salah")
		}
		v, e := io.ReadAll(t)
		if e != nil {
			return nil, e
		}
		got[n] = v
	}
	if _, e := io.Copy(io.Discard, raw); e != nil {
		return nil, e
	}
	if raw.N == 0 {
		return nil, fmt.Errorf("arsip terlalu besar")
	}
	if len(layoutMismatches) > 0 {
		legacy := true
		for _, ok := range legacyFiles {
			legacy = legacy && ok
		}
		return nil, formatLayoutMismatch121(layoutMismatches, markersSeen, legacy)
	}
	if len(markersSeen) > 0 {
		return nil, fmt.Errorf("Xiaozhi sudah terpasang. Gunakan Update Firmware")
	}
	if len(got) != len(want) {
		return nil, fmt.Errorf("arsip terlalu besar atau profil tidak lengkap (%d/%d)", len(got), len(want))
	}
	if stock {
		var missing []string
		for n := range layout {
			if !seen[n] {
				missing = append(missing, n)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			return nil, fmt.Errorf("struktur pabrik tidak dikenal: tidak ditemukan %s", strings.Join(missing, ", "))
		}
	}
	return got, nil
}

func select121(r io.Reader, want map[string]string, stock bool) (map[string][]byte, error) {
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	got, e := scan121(r, set, stock)
	if e != nil {
		return nil, e
	}
	for _, n := range names {
		if digest121(got[n]) != want[n] {
			return nil, fmt.Errorf("profil tidak cocok: %s", n)
		}
	}
	return got, nil
}

// readStock121 buffers the files the new system takes from the unit itself and
// applies the factory archive rules. Their digests are checked afterwards,
// against the revision profile, because which digest is correct depends on the
// unit's factory revision.
func readStock121(r io.Reader, want map[string]bool) (map[string][]byte, error) {
	return scan121(r, want, true)
}

// sourcedPaths is the set of files the new system takes from the unit itself:
// every profile entry with an S path, plus the boot sound that is decoded into
// the client.
func (p profile121) sourcedPaths() map[string]bool {
	paths := map[string]bool{bootSound: true}
	for _, t := range p.F {
		if t.S != "" {
			paths[t.S] = true
		}
	}
	return paths
}

func sample121(paths []string) string {
	n := len(paths)
	if n > 3 {
		n = 3
	}
	s := strings.Join(paths[:n], ", ")
	if len(paths) > n {
		s += fmt.Sprintf(", +%d lagi", len(paths)-n)
	}
	return s
}

// detectRevision121 returns the factory revision whose complete digest profile
// the unit's own files satisfy.
//
// Every device-sourced file is checked against one revision as a whole. Picking
// a per-file best match instead would let an archive that mixes two revisions,
// or one with a single damaged file, pass as a known unit — which is what a
// half-finished install or a partly overwritten partition looks like.
func detectRevision121(p profile121, got map[string][]byte) (string, error) {
	revs := make([]string, 0, len(p.Rev))
	for r := range p.Rev {
		revs = append(revs, r)
	}
	sort.Strings(revs)
	if len(revs) == 0 {
		return "", fmt.Errorf("profil revisi firmware tidak tersedia")
	}
	type candidate struct {
		rev string
		bad []string
	}
	var all []candidate
	for _, rev := range revs {
		var bad []string
		for path, h := range p.Rev[rev] {
			if digest121(got[path]) != h {
				bad = append(bad, path)
			}
		}
		if len(bad) == 0 {
			return rev, nil
		}
		sort.Strings(bad)
		all = append(all, candidate{rev, bad})
	}
	best := all[0]
	for _, c := range all[1:] {
		if len(c.bad) < len(best.bad) {
			best = c
		}
	}
	total := len(p.Rev[best.rev])
	matched := total - len(best.bad)
	foreign := 0
	for _, path := range best.bad {
		h := digest121(got[path])
		known := false
		for _, other := range revs {
			if other != best.rev && p.Rev[other][path] == h {
				known = true
				break
			}
		}
		if !known {
			foreign++
		}
	}
	switch {
	case matched*2 < total:
		return "", fmt.Errorf("revisi firmware tidak dikenali: tidak ada profil pabrik yang cocok (revisi terdekat %s, hanya %d dari %d berkas cocok)", best.rev, matched, total)
	case foreign == 0:
		return "", fmt.Errorf("profil firmware campuran: berkas berasal dari lebih dari satu revisi pabrik (%d berkas: %s)", len(best.bad), sample121(best.bad))
	default:
		return "", fmt.Errorf("firmware tidak cocok dengan profil revisi pabrik mana pun: revisi terdekat %s, %d berkas tidak dikenali (%s)", best.rev, len(best.bad), sample121(best.bad))
	}
}

// processPCM121 applies the boot-sound gain and truncation shared by every
// platform decoder: input is 48 kHz stereo PCM16, output is exactly
// 708936 bytes with a sanity peak check.
func processPCM121(v []byte) ([]byte, error) {
	le := binary.LittleEndian
	if len(v) < 708936 || len(v) > 760000 || len(v)%4 != 0 {
		return nil, fmt.Errorf("hasil audio tidak sesuai 48 kHz stereo PCM 16-bit")
	}
	out := make([]byte, 708936)
	peak := 0
	for j := 0; j < len(out); j += 2 {
		x := int(float64(int16(le.Uint16(v[j:]))) * 1.412537545)
		if x > 32767 {
			x = 32767
		}
		if x < -32768 {
			x = -32768
		}
		if x > peak {
			peak = x
		}
		le.PutUint16(out[j:], uint16(int16(x)))
	}
	if peak <= 1000 {
		return nil, fmt.Errorf("hasil audio tidak sesuai 48 kHz stereo PCM 16-bit")
	}
	return out, nil
}

func wav121(b []byte) ([]byte, error) {
	le := binary.LittleEndian
	if len(b) < 44 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return nil, fmt.Errorf("format audio salah")
	}
	valid := false
	for i := 12; i+8 <= len(b); {
		typ := string(b[i : i+4])
		n := int(le.Uint32(b[i+4 : i+8]))
		i += 8
		if n < 0 || n > len(b)-i {
			break
		}
		v := b[i : i+n]
		if typ == "fmt " && n >= 16 {
			valid = le.Uint16(v) == 1 && le.Uint16(v[2:]) == 2 && le.Uint32(v[4:]) == 48000 && le.Uint16(v[14:]) == 16
		}
		if typ == "data" && valid {
			return processPCM121(v)
		}
		i += n + n%2
	}
	return nil, fmt.Errorf("hasil audio tidak sesuai 48 kHz stereo PCM 16-bit")
}

func (m *image121) add(n string, v []byte, mode int64) { m.files[n] = v; m.modes[n] = mode }

// payload is what stream() will write: every regular file, the generated
// checksum list, and the tar header and padding each member costs. The client
// binary is already in files, so the space gate covers the whole image, not
// just the assets that travel in fresh121.gz.
func (m *image121) payload() int64 {
	var n int64
	for name, b := range m.files {
		n += int64(len(b)) + 1024  // tar header, data padding, and the dir entry above it
		n += int64(len(name)) + 67 // its line in the generated .hashes
	}
	return n
}
func ValidateFresh(cfg UserConfig) error {
	s := strings.TrimSpace(cfg.WiFiSSID)
	if len(s) == 0 || len(s) > 32 || strings.ContainsAny(s+cfg.WiFiPassword, "\n\r\x00") || len(cfg.WiFiPassword) > 63 || (len(cfg.WiFiPassword) > 0 && len(cfg.WiFiPassword) < 8) {
		return fmt.Errorf("periksa SSID dan kata sandi Wi-Fi")
	}
	if e := ValidateKey121(cfg); e != nil {
		return e
	}
	_, e := BuildWakeWordJSON(cfg.WakeWord)
	return e
}
func ValidateKey121(cfg UserConfig) error {
	if cfg.EnableSSH {
		k, _, opts, rest, e := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(cfg.SSHPublicKey)))
		if e != nil || len(opts) != 0 || len(rest) != 0 || k.Type() != ssh.KeyAlgoED25519 || strings.ContainsAny(strings.TrimSpace(cfg.SSHPublicKey), "\r\n") {
			return fmt.Errorf("pilih satu public key Ed25519 (.pub)")
		}
	}
	return nil
}
func make121(fw, dir string, cfg UserConfig, decode func([]byte) ([]byte, error)) (*image121, error) {
	if e := ValidateFresh(cfg); e != nil {
		return nil, e
	}
	p, e := profile()
	if e != nil {
		return nil, e
	}
	assets := map[string]string{".welcome": p.Welcome}
	for n, t := range p.F {
		if t.S == "" {
			assets[n] = t.H
		}
	}
	f, e := os.Open(filepath.Join(dir, system121))
	if e != nil {
		return nil, e
	}
	defer f.Close()
	p, origin, rev, meta, e := loadFactory(f, p)
	if e != nil {
		return nil, e
	}
	g, e := os.ReadFile(filepath.Join(fw, "fresh121.gz"))
	if e != nil || digest121(g) != p.Pack {
		return nil, fmt.Errorf("SHA256 fresh121.gz salah")
	}
	local, e := select121(bytes.NewReader(g), assets, false)
	if e != nil {
		return nil, e
	}
	m := &image121{files: map[string][]byte{}, modes: map[string]int64{}, links: p.L, rev: rev, meta: meta}
	for n, t := range p.F {
		v := local[n]
		if t.S != "" {
			v = origin[t.S]
		}
		m.add(n, v, t.M)
	}
	d, e := os.ReadFile(filepath.Join(fw, "client-v1.2.1.delta"))
	if e != nil || digest121(d) != "a18c08073bba4d2c8cb2ed7691ecf58ea3daa96c676cf3219e182e15d3538bca" {
		return nil, fmt.Errorf("SHA256 delta salah")
	}
	pcm, e := decode(origin[bootSound])
	if e != nil {
		return nil, e
	}
	if len(pcm) != 708936 || len(local[".welcome"]) != 608372 {
		return nil, fmt.Errorf("panjang audio salah")
	}
	client := append(d[:9537216:9537216], pcm...)
	client = append(client, local[".welcome"]...)
	client = append(client, d[9537216:]...)
	m.add("usr/local/bin/clova-xiaozhi-v2", client, 0755)
	m.add("etc/xiaozhi/client-id", []byte(GenerateUUIDv4()+"\n"), 0600)
	ssid := strings.TrimSpace(cfg.WiFiSSID)
	m.add("etc/xiaozhi/wpa_clova.conf", []byte(BuildWPAConf(ssid, cfg.WiFiPassword)), 0600)
	wifiProfiles, e := BuildWiFiProfilesJSON(ssid, cfg.WiFiPassword)
	if e != nil {
		return nil, e
	}
	m.add(strings.TrimPrefix(WiFiProfilesPath, "/"), wifiProfiles, 0600)
	j, e := BuildConfigJSON(cfg)
	if e != nil {
		return nil, e
	}
	m.add("etc/xiaozhi/config.json", j, 0600)
	w, e := BuildWakeWordJSON(cfg.WakeWord)
	if e != nil {
		return nil, e
	}
	if w != nil {
		m.add(strings.TrimPrefix(WakeWordConfigPath, "/"), w, 0600)
	}
	if cfg.EnableSSH {
		key, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(cfg.SSHPublicKey)))
		m.add("root/.ssh/authorized_keys", ssh.MarshalAuthorizedKey(key), 0600)
		m.add("etc/xiaozhi/enable_ssh", []byte("1\n"), 0600)
		if cfg.SSHAllowedIPs != "" {
			m.add("etc/xiaozhi/ssh_allowed_ips", []byte(strings.ReplaceAll(cfg.SSHAllowedIPs, ",", "\n")+"\n"), 0600)
		}
	}
	if m.meta != nil {
		if m.meta.needWorkdirALSA {
			if e := prepareAudio6(m); e != nil {
				return nil, e
			}
		}
		if e := verifyAssembledImageABI(m, m.meta); e != nil {
			return nil, e
		}
	}
	return m, nil
}

// Only locally generated directories and regular files travel in this stream.
// Links come from the build-time profile, never from a backup or user input.
func (m *image121) stream(w io.Writer) error {
	tw := tar.NewWriter(w)
	var names []string
	dirs := map[string]bool{"root": true, "var/lib/bluetooth": true, "etc/dropbear": true, "root/.ssh": true}
	for n := range m.files {
		names = append(names, n)
		dirs[path.Dir(n)] = true
	}
	for n := range m.links {
		dirs[path.Dir(n)] = true
	}
	var dn []string
	all := map[string]bool{}
	for d := range dirs {
		for ; d != "."; d = path.Dir(d) {
			if !all[d] {
				all[d] = true
				dn = append(dn, d)
			}
		}
	}
	sort.Strings(dn)
	sort.Strings(names)
	for _, n := range dn {
		mode := int64(0755)
		if strings.HasPrefix(n, "root") || n == "etc/xiaozhi" || n == "etc/dropbear" {
			mode = 0700
		}
		if e := tw.WriteHeader(&tar.Header{Name: n + "/", Typeflag: tar.TypeDir, Mode: mode}); e != nil {
			return e
		}
	}
	var checks bytes.Buffer
	for _, n := range names {
		fmt.Fprintf(&checks, "%s  %s\n", digest121(m.files[n]), n)
	}
	for _, n := range append(names, ".hashes") {
		b, mode := m.files[n], m.modes[n]
		if n == ".hashes" {
			b = checks.Bytes()
			mode = 0600
		}
		if e := tw.WriteHeader(&tar.Header{Name: n, Size: int64(len(b)), Mode: mode}); e != nil {
			return e
		}
		if _, e := tw.Write(b); e != nil {
			return e
		}
	}
	return tw.Close()
}
func (m *image121) linkScript() string {
	var s strings.Builder
	var a []string
	for n := range m.links {
		a = append(a, n)
	}
	sort.Strings(a)
	for _, n := range a {
		fmt.Fprintf(&s, "ln -s '%s' '%s'\n", m.links[n], n)
	}
	return s.String()
}

// prepareFreshScript mounts mtd1, validates the intact factory layout and
// volume capacity before deleting anything, then selectively clears only the
// five system directories replaced by image121 (root, var, opt, etc, usr) plus
// any leftover RC4 staging directories. Root symlinks (bin, lib, lib32, sbin,
// linuxrc, vendor) and mountpoints (dev, proc, sys, tmp, run, ...) are kept
// intact because fresh121.gz only supplies the five system trees.
//
// The space gate is derived from the whole payload (including the client and
// .hashes) with a 40960 KB floor. Checking total capacity ($2) before the wipe
// and available space ($4) after the wipe avoids emptying an undersized volume
// while freeing the full UBIFS space (matching v1.0/v1.1) before extraction.
func prepareFreshScript(payload int64) string {
	need := payload/1024*3/4 + 8192
	if need < 40960 {
		need = 40960
	}
	return fmt.Sprintf(`
set -e
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
ubiattach -m 1
mkdir -p /mnt/sys
mount -t ubifs /dev/ubi0_0 /mnt/sys
cd /mnt/sys
for p in etc usr opt var root; do test -d "$p"; test ! -L "$p"; done
for p in bin lib sbin; do test "$(readlink "$p")" = "usr/$p"; done
for p in dev proc sys tmp run; do test -d "$p"; test ! -L "$p"; done
test ! -e etc/clova-release
test ! -e usr/local/bin/clova-xiaozhi-v2
test "$(df -k . | tail -1 | awk '{print $2}')" -gt %d
rm -rf /mnt/sys/root /mnt/sys/var /mnt/sys/opt /mnt/sys/etc /mnt/sys/usr /mnt/sys/.cg-new /mnt/sys/.cg-old /mnt/sys/.hashes
sync
for p in bin lib sbin; do test "$(readlink "$p")" = "usr/$p"; done
for p in dev proc sys tmp run; do test -d "$p"; test ! -L "$p"; done
test "$(df -k . | tail -1 | awk '{print $4}')" -gt %d
`, need, need)
}

// verifyFresh checks every extracted file's SHA-256 against .hashes, confirms
// the core binaries, symlinks, root links and boot mountpoints are intact,
// removes .hashes and syncs UBIFS to NAND.
const verifyFresh = `
set -e
cd /mnt/sys
sha256sum -c .hashes >/dev/null
test -x usr/bin/busybox
test -x etc/init.d/S99xiaozhi
test -x usr/local/bin/clova-xiaozhi-v2
test -L usr/sbin/init
test -L usr/bin/sh
for p in bin lib sbin; do test "$(readlink "$p")" = "usr/$p"; done
for p in dev proc sys tmp run; do test -d "$p"; test ! -L "$p"; done
test "$(df -k . | tail -1 | awk '{print $4}')" -gt 6144
rm -f .hashes
sync
`

// nvIdentityEvidence reports whether a dump carries evidence that it is the
// unit's identity partition (mtd2 / nv_ro).
//
// The window that is read is set by the partition table in use, not by the data:
// the RAM-boot table starts nv_ro one erase block before the vendor table, so the
// dump begins with a UBI erase-counter block on one read and with the identity
// record itself on another — both dumped from the same unit. Requiring the
// literal `UBI#` magic therefore refused a verified backup of the unit's own
// identity partition. What must hold is that the dump carries the identity
// fields themselves or a *validated* UBI header; an erased, truncated or foreign
// dump carries neither. Whether the dump is *this* unit's stays with
// partitionIdentityMatches below.
func nvIdentityEvidence(dump []byte) bool {
	for _, marker := range []string{"dev_serial_num=", "dev_ruid=", "hobot_id="} {
		if bytes.Contains(dump, []byte(marker)) {
			return true
		}
	}
	for i := 0; i+ubiECHeaderSize <= len(dump); i++ {
		if !bytes.Equal(dump[i:i+4], ubiECHeaderMagic) || dump[i+4] != 1 {
			continue
		}
		if binary.BigEndian.Uint32(dump[i+60:i+64]) == ubiHeaderCRC(dump[i:i+60]) {
			return true
		}
	}
	return false
}

func (c *Client) matchFresh(dir string) error {
	f := filepath.Join(dir, "mtd2-ecc.bin")
	b, e := os.ReadFile(f)
	if e != nil {
		return fmt.Errorf("dump partisi identitas tidak terbaca (%s): %w", filepath.Base(f), e)
	}
	if len(b) != 1048576 {
		return fmt.Errorf("ukuran dump partisi identitas tidak sesuai: %d B (harus %d B)", len(b), 1048576)
	}
	if !nvIdentityEvidence(b) {
		return fmt.Errorf("partisi identitas tidak sah")
	}
	ok, _, e := c.partitionIdentityMatches("/dev/mtd2ro", f)
	if e != nil || !ok {
		return fmt.Errorf("identitas mtd2 tidak cocok. Dilarang memakai backup unit lain")
	}
	return nil
}
func full121(r *BackupReceipt) error {
	if e := VerifyBackupReceipt(r, true); e != nil {
		return e
	}
	if !r.HasRawRO || len(r.FilesSHA256) != 10 {
		return fmt.Errorf("wajib backup penuh")
	}
	for _, p := range clovaFullMTDSpecs {
		for name, size := range map[string]int64{p.ECCFile: p.ECCSize, p.RawOOBFile: p.RawOOBSize} {
			f := filepath.Join(r.Dir, name)
			st, e := os.Lstat(f)
			if e != nil || !st.Mode().IsRegular() || st.Size() != size {
				return fmt.Errorf("ukuran backup salah: %s", name)
			}
		}
	}
	for _, n := range []string{"mtd0-ecc.bin", "mtd1-ecc.bin", "mtd2-ecc.bin", "mtd3-ecc.bin", "mtd0-raw-oob.bin", "mtd1-raw-oob.bin", "mtd2-raw-oob.bin", "mtd3-raw-oob.bin", system121, "user-config-checkpoint.tar.gz"} {
		if len(r.FilesSHA256[n]) != 64 || (n == system121 || n == "mtd2-ecc.bin") && VerifyFileSHA256(filepath.Join(r.Dir, n), r.FilesSHA256[n]) != nil {
			return fmt.Errorf("manifest tidak lengkap")
		}
	}
	return nil
}

// step runs one named remote stage and reports how it ended and how long it
// took. The label is fixed text, never the command, so no credential and no
// command output can leak through it. It exists so a future failure can say
// whether it died during the transfer, while linking, or during the swap.
func (c *Client) step(label, cmd string, logFn LogFunc) (string, error) {
	if logFn != nil {
		logFn("[STEP] " + label + ": mulai")
	}
	start := time.Now()
	out, err := c.Run(cmd)
	d := time.Since(start)
	if err != nil {
		if logFn != nil {
			logFn(fmt.Sprintf("[STEP] %s: GAGAL setelah %.1f s: %v", label, d.Seconds(), err))
		}
		return out, err
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[STEP] %s: selesai (%.1f s)", label, d.Seconds()))
	}
	return out, nil
}

// stepWithStdin mirrors step() while piping a large script (such as the 263-line
// symlink script) through stdin so the SSH exec string stays tiny (27 bytes),
// never tripping Dropbear's 9000-byte MAX_CMD_LEN limit.
func (c *Client) stepWithStdin(label, cmd string, stdin io.Reader, logFn LogFunc) (string, error) {
	if logFn != nil {
		logFn("[STEP] " + label + ": mulai")
	}
	start := time.Now()
	out, err := c.RunWithStdin(cmd, stdin)
	d := time.Since(start)
	if err != nil {
		if logFn != nil {
			logFn(fmt.Sprintf("[STEP] %s: GAGAL setelah %.1f s: %v", label, d.Seconds(), err))
		}
		return out, err
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[STEP] %s: selesai (%.1f s)", label, d.Seconds()))
	}
	return out, nil
}

const (
	extractFreshExec  = "set -e; cd /mnt/sys; tar -xf -"
	linkFreshExec     = "set -e; cd /mnt/sys; sh -se"
	finalizeFreshExec = "sync && umount /mnt/sys && ubidetach -m 1 || exit 1; (sleep 1; reboot -f) >/dev/null 2>&1 &"
)

// streamFreshToMountedSys streams the assembled tar directly to /mnt/sys using
// the same explicit Start -> stream -> stdin.Close -> Wait -> sess.Close
// lifecycle proven in streamTarGzToMountedSys (Restore Original), capturing
// remote stdout/stderr and guaranteeing that completion reflects tar's real
// exit code rather than merely finishing the PC-side write.
func (c *Client) streamFreshToMountedSys(m *image121, payload int64, logFn LogFunc) error {
	if c == nil || c.sshClient == nil {
		return fmt.Errorf("koneksi SSH belum terbuka")
	}
	sess, err := c.sshClient.NewSession()
	if err != nil {
		return fmt.Errorf("gagal membuka sesi transfer setelah pengosongan mtd1 - JANGAN ulangi Fresh Install, gunakan Restore Original Firmware dari backup terverifikasi di PC: %w", err)
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		return fmt.Errorf("gagal membuka pipa stdin transfer: %w", err)
	}
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	if logFn != nil {
		logFn(fmt.Sprintf("[STEP] transfer & ekstrak: mulai (%.1f MiB langsung ke /mnt/sys)", float64(payload)/1048576))
	}
	transferStart := time.Now()
	if err := sess.Start(extractFreshExec); err != nil {
		return fmt.Errorf("gagal memulai ekstraksi tar di mtd1: %w", err)
	}

	streamErr := m.stream(stdin)
	closeErr := stdin.Close()
	waitErr := sess.Wait()
	transferDur := time.Since(transferStart)

	if streamErr != nil || closeErr != nil || waitErr != nil {
		outStr := strings.TrimSpace(stdout.String())
		errStr := strings.TrimSpace(stderr.String())
		if logFn != nil {
			logFn(fmt.Sprintf("[STEP] transfer & ekstrak: GAGAL setelah %.1f s (wait=%v, stream=%v, close=%v, stderr=%q)",
				transferDur.Seconds(), waitErr, streamErr, closeErr, errStr))
		}
		return fmt.Errorf("transfer dan ekstraksi gagal setelah %.1f s (wait=%v, stream=%v, close=%v, stdout=%q, stderr=%q) - partisi mtd1 sudah dikosongkan; JANGAN ulangi Fresh Install, gunakan Restore Original Firmware dengan backup terverifikasi di PC",
			transferDur.Seconds(), waitErr, streamErr, closeErr, outStr, errStr)
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[STEP] transfer & ekstrak: selesai (%.1f s)", transferDur.Seconds()))
	}
	return nil
}

func fullBackupCandidateDirs(backupRoot string) []string {
	backupRoot = strings.TrimSpace(backupRoot)
	if backupRoot == "" {
		return nil
	}
	candidates := []string{backupRoot}
	if entries, err := os.ReadDir(backupRoot); err == nil {
		var subdirs []string
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "clova-full-backup-") {
				subdirs = append(subdirs, e.Name())
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(subdirs)))
		for _, sd := range subdirs {
			candidates = append(candidates, filepath.Join(backupRoot, sd))
		}
	}
	return candidates
}

// isVerifiedStockArchive reports whether tarPath is an unmodified factory
// archive matching one of the supported Naver factory revisions (1.2040.70 or
// 1.2019.62). Separates Fresh Install firmware reuse from historical ECC reuse.
func isVerifiedStockArchive(tarPath string) bool {
	p, err := profile()
	if err != nil {
		return false
	}
	f, err := os.Open(tarPath)
	if err != nil {
		return false
	}
	defer f.Close()
	_, _, _, _, err = loadFactory(f, p)
	return err == nil
}

// HasReusableStockBackupCandidate reports offline whether backupRoot holds a
// complete 10-file SHA-256 verified factory stock backup with nand-audit.txt.
func HasReusableStockBackupCandidate(backupRoot string) bool {
	for _, dir := range fullBackupCandidateDirs(backupRoot) {
		if !isRegularFile(filepath.Join(dir, auditReportName)) {
			continue
		}
		sums, err := VerifySHA256SumsFile(dir, backupManifestName)
		if err != nil {
			continue
		}
		_, hasCfg := sums["user-config-checkpoint.tar.gz"]
		rec := &BackupReceipt{Dir: dir, Verified: true, HasRawRO: true, HasConfigCheckpoint: hasCfg, FilesSHA256: sums}
		if full121(rec) != nil {
			continue
		}
		if isVerifiedStockArchive(filepath.Join(dir, system121)) {
			return true
		}
	}
	return false
}

// FindReusableFullBackup locates an already-saved, complete 10-file SHA-256
// verified *factory stock* backup belonging to *this* connected USB unit
// (proven live against /dev/mtd2ro). Xiaozhi backups are skipped here even
// though they remain valid for historical ECC verification.
func (c *Client) FindReusableFullBackup(backupRoot string, logFn LogFunc) (*BackupReceipt, error) {
	if c == nil {
		return nil, fmt.Errorf("koneksi SSH belum terbuka")
	}
	for _, dir := range fullBackupCandidateDirs(backupRoot) {
		if !isRegularFile(filepath.Join(dir, auditReportName)) {
			continue
		}
		sums, err := VerifySHA256SumsFile(dir, backupManifestName)
		if err != nil {
			continue
		}
		_, hasCfg := sums["user-config-checkpoint.tar.gz"]
		rec := &BackupReceipt{owner: c, Dir: dir, Verified: true, HasRawRO: true, HasConfigCheckpoint: hasCfg, FilesSHA256: sums}
		if full121(rec) != nil {
			continue
		}
		if err := c.matchFresh(dir); err != nil {
			if logFn != nil {
				logFn(fmt.Sprintf("[BACKUP] Kandidat %s dilewati untuk reuse Fresh Install: %v", dir, err))
			}
			continue
		}
		if !isVerifiedStockArchive(filepath.Join(dir, system121)) {
			if logFn != nil {
				logFn(fmt.Sprintf("[BACKUP] Kandidat %s valid sebagai pembanding ECC unit ini, tetapi bukan firmware pabrik asli ? tidak dipakai ulang sebagai sumber Fresh Install.", dir))
			}
			continue
		}
		return rec, nil
	}
	return nil, os.ErrNotExist
}

func (c *Client) FreshInstall(pkg string, r *BackupReceipt, cfg UserConfig, prog ProgressFunc, logFn LogFunc) error {
	if e := full121(r); e != nil {
		return e
	}
	if r.owner != c || c == nil || c.sshClient == nil || filepath.Base(pkg) != "fresh121.gz" {
		return fmt.Errorf("backup harus baru dari sesi ini")
	}
	if prog != nil {
		prog("Fresh", 10, "Memeriksa komponen firmware pabrik")
	}
	if e := c.matchFresh(r.Dir); e != nil {
		return e
	}
	m, e := make121(filepath.Dir(pkg), r.Dir, cfg, decode121)
	if e != nil {
		return e
	}
	if logFn != nil {
		logFn(fmt.Sprintf("[FRESH] Kompatibilitas sistem: %s", m.rev))
	}
	if e = c.CheckNANDWriteHealth(logFn, r.Dir); e != nil {
		return e
	}
	if e = c.matchFresh(r.Dir); e != nil {
		return e
	}
	payload := m.payload()
	if logFn != nil {
		logFn(fmt.Sprintf("[FRESH] Sistem baru siap dipasang (wipe-first selektif): %d berkas, %.1f MiB tak terkompresi termasuk klien. Backup penuh terverifikasi tersimpan di PC.",
			len(m.files), float64(payload)/1048576))
	}
	if prog != nil {
		prog("Fresh", 45, "Menyiapkan dan mengosongkan direktori sistem mtd1")
	}
	defer func() {
		if e != nil {
			_, _ = c.Run("sync; umount /mnt/sys 2>/dev/null || true; ubidetach -m 1 2>/dev/null || true")
		}
	}()
	if _, e = c.step("siapkan & kosongkan mtd1", m.preparation(), logFn); e != nil {
		return fmt.Errorf("persiapan atau pengosongan mtd1 gagal (periksa struktur/ruang; bila terputus setelah wipe gunakan Restore Original Firmware dari backup PC): %w", e)
	}
	if prog != nil {
		prog("Fresh", 60, "Mengirim dan mengekstrak firmware langsung ke mtd1")
	}
	if e = c.streamFreshToMountedSys(m, payload, logFn); e != nil {
		return e
	}
	if _, e = c.stepWithStdin("tautkan symlink", linkFreshExec, strings.NewReader(m.linkScript()), logFn); e != nil {
		return fmt.Errorf("gagal menautkan symlink di mtd1 - gunakan Restore Original Firmware dengan backup terverifikasi di PC: %w", e)
	}
	if prog != nil {
		prog("Fresh", 85, "Memverifikasi SHA-256 berkas dan struktur boot di mtd1")
	}
	if _, e = c.step("verifikasi sistem", m.verification(), logFn); e != nil {
		return fmt.Errorf("verifikasi sistem di mtd1 gagal - gunakan Restore Original Firmware dengan backup terverifikasi di PC: %w", e)
	}
	_, e = c.step("finalisasi & reboot", finalizeFreshExec, logFn)
	return e
}
