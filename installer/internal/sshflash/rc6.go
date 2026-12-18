package sshflash

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	legacyTone       = "system/workdir/misc/Voice-prompt/kr/b_bootUp.mp3"
	splitFamily      = "split-usr / workdir / armhf 2.23"
	kernelRelDir     = "4.9.68"
	maxArchiveBytes  = 160 << 20
	maxArchiveFiles  = 20000
	maxCandidateSize = 32 << 20
)

var (
	glibcFileRe = regexp.MustCompile(`^(?:usr/)?lib/(ld|libc|libdl|libm|libnsl|libnss_dns|libnss_files|libpthread|libresolv|librt)-(2\.\d+)\.so$`)
	glibcBases  = []string{
		"ld", "libc", "libdl", "libm", "libnsl",
		"libnss_dns", "libnss_files", "libpthread", "libresolv", "librt",
	}
	optionalDeviceLibs = map[string]bool{
		"usr/lib/libclova_wifi_storage.so": true,
		"usr/lib/libjson-c.so.4.0.0":       true,
		"usr/lib/libmbedcrypto.so.2.7.5":   true,
		"usr/lib/libuv.so.1.0.0":           true,
	}
	optionalLibSymlinks = map[string]string{
		"usr/lib/libjson-c.so.4":     "usr/lib/libjson-c.so.4.0.0",
		"usr/lib/libmbedcrypto.so.2": "usr/lib/libmbedcrypto.so.2.7.5",
		"usr/lib/libuv.so.1":         "usr/lib/libuv.so.1.0.0",
	}
	expectedSONAME = map[string]string{
		"usr/lib/libasound.so.2.0.0":       "libasound.so.2",
		"usr/lib/libcrypto.so.1.1":         "libcrypto.so.1.1",
		"usr/lib/libssl.so.1.1":            "libssl.so.1.1",
		"usr/lib/libnl-3.so.200.22.0":      "libnl-3.so.200",
		"usr/lib/libnl-genl-3.so.200.22.0": "libnl-genl-3.so.200",
		"usr/lib/libusb-1.0.so.0.1.0":      "libusb-1.0.so.0",
		"usr/lib/libjson-c.so.4.0.0":       "libjson-c.so.4",
		"usr/lib/libmbedcrypto.so.2.7.5":   "libmbedcrypto.so.2",
		"usr/lib/libuv.so.1.0.0":           "libuv.so.1",
		"usr/lib/ld-musl-armhf.so.1":       "libc.musl-armv7.so.1",
	}
	glibcSONAME = map[string]string{
		"ld":           "ld-linux-armhf.so.3",
		"libc":         "libc.so.6",
		"libdl":        "libdl.so.2",
		"libm":         "libm.so.6",
		"libnsl":       "libnsl.so.1",
		"libnss_dns":   "libnss_dns.so.2",
		"libnss_files": "libnss_files.so.2",
		"libpthread":   "libpthread.so.0",
		"libresolv":    "libresolv.so.2",
		"librt":        "librt.so.1",
	}
	xiaozhiMarkers = map[string]bool{
		"etc/clova-release":              true,
		"usr/local/bin/clova-xiaozhi-v2": true,
		"etc/xiaozhi":                    true,
		"etc/init.d/S99xiaozhi":          true,
	}
	// Per-component SHA-256 allowlist for executable scripts, hotplug rules, and
	// opaque Wi-Fi/BT firmware blobs from fresh121.json (1.2040.70 / 1.2019.62)
	// and the verified rc6-fixture baseline (not a single revision snapshot).
	pinnedComponentDigests = map[string]map[string]bool{
		"etc/init.d/S10mdev": {
			"1c992f3ebcee54bbe06f1e191188a0af7d38fcd5188f045472b1047c24d8e9c1": true,
		},
		"etc/mdev.conf": {
			"f420a5049c85378bdb1751e805bfbf61cb46ee614eb7f4b8f208c772398470bb": true,
		},
		"usr/share/udhcpc/default.script": {
			"f9c7f03032e4451f49825c012b1a6f762158b20ce5ecbca07e9699bf0174b560": true,
			"9ca06311023f009d3addd578a3e33c3c336469ca2737bf4af2083e02c2e29b66": true,
		},
		"etc/bluetooth/BCM4345C0.hcd": {
			"d657de90cbc6e39589688881bbbc39599c4c1d0dac064cbfb1390fa0da6f3fb7": true,
		},
		"etc/wifi/6355sd/fw_bcm43455c0_ag.bin": {
			"f5a1d12002dbfeb2869ad918b783ed733a987bb4caca3e16a1adf41ce7ac34ec": true,
		},
		"etc/wifi/6355sd/fw_bcm43455c0_ag_apsta.bin": {
			"f5a1d12002dbfeb2869ad918b783ed733a987bb4caca3e16a1adf41ce7ac34ec": true,
		},
		"etc/wifi/6355sd/fw_bcm43455c0_ag_p2p.bin": {
			"df6f3550903dbc0de35072060cee43ef3a9cda4f891fc63a6916729b9bb472a4": true,
		},
	}
)

type splitDetected struct{ error }

type universalMeta struct {
	splitRoot       bool
	hasWorkdir      bool
	needWorkdirALSA bool
	glibcVer        string
	ldSource        string
	libcSource      string
	alsaConfSource  string
	label           string
}

func candidatePathsForDest(dest string) []string {
	switch {
	case dest == bootSound:
		return []string{bootSound, legacyTone}
	case strings.HasPrefix(dest, "usr/bin/"):
		base := strings.TrimPrefix(dest, "usr/bin/")
		return []string{dest, "bin/" + base, "system/workdir/bin/" + base}
	case strings.HasPrefix(dest, "usr/sbin/"):
		base := strings.TrimPrefix(dest, "usr/sbin/")
		return []string{dest, "sbin/" + base, "system/workdir/sbin/" + base}
	case strings.HasPrefix(dest, "usr/lib/alsa/"):
		rel := strings.TrimPrefix(dest, "usr/lib/alsa/")
		return []string{dest, "lib/alsa/" + rel, "system/workdir/lib/alsa/" + rel}
	case strings.HasPrefix(dest, "usr/lib/modules/"+kernelRelDir+"/"):
		rel := strings.TrimPrefix(dest, "usr/lib/modules/"+kernelRelDir+"/")
		return []string{dest, "lib/modules/" + kernelRelDir + "/" + rel}
	case strings.HasPrefix(dest, "usr/lib/"):
		base := strings.TrimPrefix(dest, "usr/lib/")
		return []string{dest, "lib/" + base, "system/workdir/lib/" + base}
	case strings.HasPrefix(dest, "etc/wifi/"), strings.HasPrefix(dest, "etc/bluetooth/"),
		dest == "etc/init.d/S10mdev", dest == "etc/mdev.conf":
		return []string{dest, "usr/" + dest}
	case dest == "usr/share/udhcpc/default.script":
		return []string{dest, strings.TrimPrefix(dest, "usr/")}
	default:
		return []string{dest}
	}
}

func validRoot(h *tar.Header, target string, split bool) bool {
	if split {
		return h.Typeflag == tar.TypeDir && h.Size == 0
	}
	return h.Typeflag == tar.TypeSymlink && h.Linkname == target
}

func isFatalFactoryErr(e error) bool {
	if e == nil {
		return false
	}
	msg := e.Error()
	return strings.Contains(msg, "arsip tidak aman atau ganda") ||
		strings.Contains(msg, "Xiaozhi sudah terpasang") ||
		strings.Contains(msg, "penanda Xiaozhi") ||
		strings.Contains(msg, "profil firmware campuran") ||
		strings.Contains(msg, "tipe/ukuran komponen salah")
}

func loadFactory(f *os.File, base profile121) (profile121, map[string][]byte, string, *universalMeta, error) {
	got, e := readStock121(bufio.NewReaderSize(f, 1<<20), base.sourcedPaths())
	if e == nil {
		if digest121(got[bootSound]) != base.Tone {
			return base, nil, "", nil, fmt.Errorf("profil tidak cocok: %s", bootSound)
		}
		rev, derr := detectRevision121(base, got)
		if derr == nil {
			return base, got, rev, nil, nil
		}
		if isFatalFactoryErr(derr) {
			return base, nil, "", nil, derr
		}
		e = derr
	} else {
		_, isSplit := e.(*splitDetected)
		if !isSplit && isFatalFactoryErr(e) {
			return base, nil, "", nil, e
		}
		msg := e.Error()
		if !isSplit && (strings.Contains(msg, "gzip:") ||
			strings.Contains(msg, "unexpected EOF") ||
			strings.Contains(msg, "tar:") ||
			strings.Contains(msg, "struktur pabrik tidak dikenal") ||
			(strings.Contains(msg, "struktur pabrik tidak cocok") && !strings.Contains(msg, "split-usr"))) {
			return base, nil, "", nil, e
		}
	}

	first := e
	if _, serr := f.Seek(0, io.SeekStart); serr != nil {
		return base, nil, "", nil, serr
	}
	p, origin, rev, meta, uerr := loadUniversalFactory(bufio.NewReaderSize(f, 1<<20), base)
	if uerr != nil {
		if _, isSplit := first.(*splitDetected); isSplit {
			return base, nil, "", nil, fmt.Errorf("%v Pemeriksaan universal: %w", first, uerr)
		}
		return base, nil, "", nil, uerr
	}
	return p, origin, rev, meta, nil
}

type resolvedCandidate struct {
	src  string
	data []byte
	hash string
}

func loadUniversalFactory(r io.Reader, base profile121) (profile121, map[string][]byte, string, *universalMeta, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return base, nil, "", nil, err
	}
	defer gz.Close()

	aliasToLogical := map[string]string{}
	logicalRequired := map[string]bool{bootSound: true}
	for dest, rec := range base.F {
		if rec.S == "" || glibcFileRe.MatchString(rec.S) {
			continue
		}
		logicalRequired[rec.S] = !optionalDeviceLibs[dest]
		for _, cand := range candidatePathsForDest(rec.S) {
			aliasToLogical[cand] = rec.S
		}
	}
	aliasToLogical[bootSound] = bootSound
	aliasToLogical[legacyTone] = bootSound

	raw := &io.LimitedReader{R: gz, N: maxArchiveBytes}
	tr := tar.NewReader(raw)
	seen := map[string]bool{}
	layoutExpected := map[string]string{"bin": "usr/bin", "lib": "usr/lib", "sbin": "usr/sbin"}
	rootEntries := map[string]struct {
		flag byte
		link string
		size int64
	}{}
	markers := map[string]bool{}
	resolved := map[string]resolvedCandidate{}
	privateTLS := map[string]resolvedCandidate{}
	glibcFound := map[string]map[string]resolvedCandidate{}
	hasWorkdir := false
	var scanErr error

	for i := 0; ; i++ {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			scanErr = e
			break
		}
		n := strings.TrimPrefix(h.Name, "./")
		n = strings.TrimSuffix(n, "/")
		if n == "" || n == "." {
			continue
		}
		if i > maxArchiveFiles || path.Clean(n) != n || strings.HasPrefix(n, "/") || strings.HasPrefix(n, "../") || n == ".." || strings.ContainsAny(n, "\\\r\n") || seen[n] {
			return base, nil, "", nil, fmt.Errorf("arsip tidak aman atau ganda")
		}
		seen[n] = true
		if strings.HasPrefix(n, "system/workdir/") || n == "system/workdir" {
			hasWorkdir = true
		}
		if _, isRoot := layoutExpected[n]; isRoot {
			rootEntries[n] = struct {
				flag byte
				link string
				size int64
			}{h.Typeflag, h.Linkname, h.Size}
		}
		if xiaozhiMarkers[n] {
			markers[n] = true
			continue
		}

		if m := glibcFileRe.FindStringSubmatch(n); m != nil {
			if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > maxCandidateSize {
				return base, nil, "", nil, fmt.Errorf("sumber komponen bukan berkas reguler valid: %s", n)
			}
			body, rerr := io.ReadAll(tr)
			if rerr != nil {
				return base, nil, "", nil, rerr
			}
			baseName, ver := m[1], m[2]
			hash := digest121(body)
			if glibcFound[ver] == nil {
				glibcFound[ver] = map[string]resolvedCandidate{}
			}
			if prev, exists := glibcFound[ver][baseName]; exists {
				if prev.hash != hash {
					return base, nil, "", nil, fmt.Errorf("konflik sumber komponen glibc %s-%s.so: %s berbeda isi dengan %s", baseName, ver, prev.src, n)
				}
				continue
			}
			glibcFound[ver][baseName] = resolvedCandidate{src: n, data: body, hash: hash}
			continue
		}

		logical, wanted := aliasToLogical[n]
		if !wanted {
			continue
		}
		allowEmpty := strings.HasSuffix(logical, "/modules.devname")
		if h.Typeflag != tar.TypeReg || h.Size > maxCandidateSize || (!allowEmpty && h.Size == 0) {
			return base, nil, "", nil, fmt.Errorf("sumber komponen bukan berkas reguler valid: %s (%s)", logical, tarTypeLabel121(h.Typeflag))
		}
		body, rerr := io.ReadAll(tr)
		if rerr != nil {
			return base, nil, "", nil, rerr
		}
		hash := digest121(body)
		// Private OpenSSL copies in the vendor application tree are not
		// system aliases. Resolve the pair after scanning, independent of TAR order.
		if n == "system/workdir/lib/libssl.so.1.1" || n == "system/workdir/lib/libcrypto.so.1.1" {
			privateTLS[logical] = resolvedCandidate{src: n, data: body, hash: hash}
			continue
		}
		if prev, exists := resolved[logical]; exists {
			if prev.hash != hash {
				return base, nil, "", nil, fmt.Errorf("konflik sumber komponen: %s memiliki isi berbeda antara %s dan %s", logical, prev.src, n)
			}
			continue
		}
		resolved[logical] = resolvedCandidate{src: n, data: body, hash: hash}
	}

	if scanErr != nil {
		return base, nil, "", nil, scanErr
	}
	if _, err := io.Copy(io.Discard, raw); err != nil {
		return base, nil, "", nil, err
	}
	if raw.N == 0 {
		return base, nil, "", nil, fmt.Errorf("arsip terlalu besar (melebihi batas %d MiB)", maxArchiveBytes>>20)
	}

	var missingRoot []string
	mergedCount, splitCount := 0, 0
	badRoot := map[string]string{}
	for _, name := range []string{"bin", "lib", "sbin"} {
		re, ok := rootEntries[name]
		if !ok {
			missingRoot = append(missingRoot, name)
			continue
		}
		switch {
		case re.flag == tar.TypeSymlink && re.link == layoutExpected[name]:
			mergedCount++
		case re.flag == tar.TypeDir && re.size == 0:
			splitCount++
		default:
			badRoot[name] = classifyLayoutMismatch121(&tar.Header{Name: name, Typeflag: re.flag, Linkname: re.link}, layoutExpected[name])
		}
	}
	if len(badRoot) > 0 {
		return base, nil, "", nil, formatLayoutMismatch121(badRoot, markers, hasWorkdir)
	}
	if len(missingRoot) > 0 {
		if len(markers) > 0 {
			return base, nil, "", nil, fmt.Errorf("Xiaozhi sudah terpasang. Gunakan Update Firmware (penanda: %s)", strings.Join(sortedBoolKeys(markers), ", "))
		}
		return base, nil, "", nil, fmt.Errorf("struktur pabrik tidak dikenal: tidak ditemukan %s", strings.Join(missingRoot, ", "))
	}
	if mergedCount != 3 && splitCount != 3 {
		msg := "struktur pabrik tidak cocok: tata letak campuran (bin/lib/sbin tidak seragam antara symlink dan direktori)"
		if len(markers) > 0 {
			msg += "; penanda Xiaozhi juga ditemukan: " + strings.Join(sortedBoolKeys(markers), ", ")
		}
		return base, nil, "", nil, fmt.Errorf("%s", msg)
	}
	splitRoot := splitCount == 3
	if len(markers) > 0 {
		if splitRoot {
			return base, nil, "", nil, fmt.Errorf("struktur pabrik tidak cocok: bin=dir, lib=dir, sbin=dir (diharapkan symlink merged-usr ke usr/<nama>); penanda Xiaozhi juga ditemukan: %s", strings.Join(sortedBoolKeys(markers), ", "))
		}
		return base, nil, "", nil, fmt.Errorf("Xiaozhi sudah terpasang. Gunakan Update Firmware")
	}

	if len(privateTLS) > 0 {
		const ssl = "usr/lib/libssl.so.1.1"
		const crypto = "usr/lib/libcrypto.so.1.1"
		a, b := resolved[ssl], resolved[crypto]
		switch {
		case a.src == "" && b.src == "" && len(privateTLS) == 2:
			resolved[ssl], resolved[crypto] = privateTLS[ssl], privateTLS[crypto]
		case a.src == ssl && b.src == crypto && resolved["usr/sbin/wpa_supplicant"].src == "usr/sbin/wpa_supplicant" && resolved["usr/sbin/wpa_cli"].src == "usr/sbin/wpa_cli":
		// Only the system pair goes into the image. Both still undergo ELF validation.
		default:
			return base, nil, "", nil, fmt.Errorf("konflik sumber komponen OpenSSL: pasangan sistem tidak lengkap atau ambigu")
		}
	}
	toneCand, ok := resolved[bootSound]
	if !ok {
		return base, nil, "", nil, fmt.Errorf("audio boot tidak ditemukan (%s atau %s)", bootSound, legacyTone)
	}
	if toneCand.hash != base.Tone {
		return base, nil, "", nil, fmt.Errorf("audio boot tidak sesuai")
	}

	if len(glibcFound) == 0 {
		return base, nil, "", nil, fmt.Errorf("pustaka glibc ARM32 tidak ditemukan di lib/ maupun usr/lib/")
	}
	if len(glibcFound) > 1 {
		vers := make([]string, 0, len(glibcFound))
		for v := range glibcFound {
			vers = append(vers, v)
		}
		sort.Strings(vers)
		return base, nil, "", nil, fmt.Errorf("konflik versi glibc: ditemukan lebih dari satu versi (%s)", strings.Join(vers, ", "))
	}
	var glibcVer string
	for v := range glibcFound {
		glibcVer = v
	}
	if err := checkSupportedGlibcVer(glibcVer); err != nil {
		return base, nil, "", nil, err
	}
	var missingGlibc []string
	for _, b := range glibcBases {
		if _, exists := glibcFound[glibcVer][b]; !exists {
			missingGlibc = append(missingGlibc, fmt.Sprintf("%s-%s.so", b, glibcVer))
		}
	}
	if len(missingGlibc) > 0 {
		return base, nil, "", nil, fmt.Errorf("komponen glibc %s tidak lengkap: %s", glibcVer, strings.Join(missingGlibc, ", "))
	}

	var missing []string
	for logical, req := range logicalRequired {
		if req {
			if _, exists := resolved[logical]; !exists {
				missing = append(missing, logical)
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return base, nil, "", nil, fmt.Errorf("komponen sistem perangkat tidak lengkap (%d hilang: %s)", len(missing), sample121(missing))
	}

	p := profile121{
		Pack:    base.Pack,
		Welcome: base.Welcome,
		Tone:    base.Tone,
		F:       make(map[string]record121, len(base.F)),
		L:       make(map[string]string, len(base.L)),
		Rev:     map[string]map[string]string{},
	}
	origin := map[string][]byte{bootSound: toneCand.data}
	revMap := map[string]string{bootSound: toneCand.hash}
	usedWorkdir := strings.HasPrefix(toneCand.src, "system/workdir/")
	usedWorkdirALSA := false
	presentOptional := map[string]bool{}

	for dest, rec := range base.F {
		if rec.S == "" {
			p.F[dest] = rec
			continue
		}
		if gm := glibcFileRe.FindStringSubmatch(rec.S); gm != nil {
			baseName := gm[1]
			cand := glibcFound[glibcVer][baseName]
			newDest := fmt.Sprintf("usr/lib/%s-%s.so", baseName, glibcVer)
			p.F[newDest] = record121{H: cand.hash, S: cand.src, M: rec.M}
			origin[cand.src] = cand.data
			revMap[cand.src] = cand.hash
			continue
		}
		cand, exists := resolved[rec.S]
		if !exists {
			if optionalDeviceLibs[dest] {
				continue
			}
			return base, nil, "", nil, fmt.Errorf("komponen wajib tidak tersedia: %s", rec.S)
		}
		if optionalDeviceLibs[dest] {
			presentOptional[dest] = true
		}
		if strings.HasPrefix(cand.src, "system/workdir/") {
			usedWorkdir = true
			if strings.HasPrefix(cand.src, "system/workdir/lib/alsa/") {
				usedWorkdirALSA = true
			}
		}
		p.F[dest] = record121{H: cand.hash, S: cand.src, M: rec.M}
		origin[cand.src] = cand.data
		revMap[cand.src] = cand.hash
	}

	for lName, lTarget := range base.L {
		if owner, isOpt := optionalLibSymlinks[lName]; isOpt && !presentOptional[owner] {
			continue
		}
		p.L[lName] = strings.ReplaceAll(lTarget, "-2.25.so", "-"+glibcVer+".so")
	}

	if err := validateCriticalNonELF(p, origin); err != nil {
		return base, nil, "", nil, err
	}
	if err := validateDeviceELFsAndModules(p, origin, glibcVer, presentOptional); err != nil {
		return base, nil, "", nil, err
	}

	layoutTag := "merged-usr"
	if splitRoot {
		layoutTag = "split-usr"
	}
	label := fmt.Sprintf("%s / armhf %s", layoutTag, glibcVer)
	if splitRoot && usedWorkdir {
		label = fmt.Sprintf("split-usr / workdir / armhf %s", glibcVer)
	}
	p.Rev[label] = revMap
	libasoundData := origin[p.F["usr/lib/libasound.so.2.0.0"].S]
	needWorkdirALSA := usedWorkdirALSA || bytes.Contains(libasoundData, []byte("/system/workdir/lib/alsa"))
	meta := &universalMeta{
		splitRoot:       splitRoot,
		hasWorkdir:      hasWorkdir || usedWorkdir,
		needWorkdirALSA: needWorkdirALSA,
		glibcVer:        glibcVer,
		ldSource:        glibcFound[glibcVer]["ld"].src,
		libcSource:      glibcFound[glibcVer]["libc"].src,
		alsaConfSource:  resolved["usr/lib/alsa/alsa.conf"].src,
		label:           label,
	}
	return p, origin, label, meta, nil
}

func checkSupportedGlibcVer(ver string) error {
	parts := strings.Split(ver, ".")
	if len(parts) != 2 || parts[0] != "2" {
		return fmt.Errorf("versi glibc tidak dikenali: %s", ver)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 17 || minor > 99 {
		return fmt.Errorf("versi glibc tidak didukung: %s", ver)
	}
	return nil
}

func sortedBoolKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func validateCriticalNonELF(p profile121, origin map[string][]byte) error {
	get := func(dest string) ([]byte, bool) {
		rec, ok := p.F[dest]
		if !ok {
			return nil, false
		}
		b, ok := origin[rec.S]
		return b, ok
	}
	if b, ok := get("etc/bluetooth/BCM4345C0.hcd"); !ok || len(b) < 16384 {
		return fmt.Errorf("firmware Bluetooth BCM4345C0.hcd tidak valid atau terpotong")
	}
	for _, fwName := range []string{
		"etc/wifi/6355sd/fw_bcm43455c0_ag.bin",
		"etc/wifi/6355sd/fw_bcm43455c0_ag_apsta.bin",
		"etc/wifi/6355sd/fw_bcm43455c0_ag_p2p.bin",
	} {
		if b, ok := get(fwName); !ok || len(b) < 100000 {
			return fmt.Errorf("firmware Wi-Fi tidak valid atau terpotong: %s", fwName)
		}
	}
	for _, txt := range []string{"etc/wifi/6355sd/nvram.txt", "etc/wifi/6355sd/config.txt", "etc/fstab"} {
		b, ok := get(txt)
		if !ok || len(bytes.TrimSpace(b)) == 0 || bytes.IndexByte(b, 0) >= 0 {
			return fmt.Errorf("berkas konfigurasi sistem tidak valid: %s", txt)
		}
	}
	if certs, ok := get("etc/ssl/certs/ca-certificates.crt"); !ok || bytes.Count(certs, []byte("-----BEGIN CERTIFICATE-----")) < 10 || bytes.Contains(certs, []byte("PRIVATE KEY-----")) {
		return fmt.Errorf("bundel sertifikat CA (ca-certificates.crt) tidak valid")
	}
	var pinnedNames []string
	for name := range pinnedComponentDigests {
		pinnedNames = append(pinnedNames, name)
	}
	sort.Strings(pinnedNames)
	for _, name := range pinnedNames {
		b, ok := get(name)
		if !ok {
			return fmt.Errorf("komponen kritis tidak ditemukan: %s", name)
		}
		h := digest121(b)
		if !pinnedComponentDigests[name][h] {
			return fmt.Errorf("digest komponen kritis tidak dikenal atau termodifikasi: %s (sha256=%s...)", name, h[:16])
		}
	}
	if mdev, ok := get("etc/init.d/S10mdev"); !ok || !bytes.HasPrefix(mdev, []byte("#!/bin/sh")) || !bytes.Contains(mdev, []byte("mdev")) {
		return fmt.Errorf("skrip inisialisasi S10mdev tidak valid")
	}
	if udhcpc, ok := get("usr/share/udhcpc/default.script"); !ok || (!bytes.HasPrefix(udhcpc, []byte("#!/bin/sh")) && !bytes.HasPrefix(udhcpc, []byte("#!/bin/ash"))) {
		return fmt.Errorf("skrip udhcpc default.script tidak valid")
	}
	for _, alsa := range []string{"usr/lib/alsa/alsa.conf", "usr/lib/alsa/asoundrc", "usr/lib/alsa/dmicarray.conf", "usr/lib/alsa/dmixer.conf"} {
		if b, ok := get(alsa); !ok || len(bytes.TrimSpace(b)) == 0 {
			return fmt.Errorf("konfigurasi ALSA wajib tidak valid: %s", alsa)
		}
	}
	return nil
}

func validateDeviceELFsAndModules(p profile121, origin map[string][]byte, glibcVer string, presentOptional map[string]bool) error {
	files := make(map[string][]byte, len(p.F))
	for dest, rec := range p.F {
		if rec.S != "" {
			files[dest] = origin[rec.S]
		}
	}
	if err := verifyKernelModules(files); err != nil {
		return err
	}
	return verifyARM32ELFs(files, p.L, glibcVer, presentOptional, false)
}

func verifyAssembledImageABI(m *image121, meta *universalMeta) error {
	presentOpt := map[string]bool{}
	for opt := range optionalDeviceLibs {
		if len(m.files[opt]) > 0 {
			presentOpt[opt] = true
		}
	}
	if err := verifyKernelModules(m.files); err != nil {
		return err
	}
	return verifyARM32ELFs(m.files, m.links, meta.glibcVer, presentOpt, true)
}

func verifyKernelModules(files map[string][]byte) error {
	prefix := "usr/lib/modules/" + kernelRelDir + "/"
	var modNames []string
	for name := range files {
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".ko") {
			modNames = append(modNames, name)
		}
	}
	if len(modNames) == 0 {
		return fmt.Errorf("modul kernel tidak ditemukan di %s", prefix)
	}
	sort.Strings(modNames)
	if len(files[prefix+"kernel/broadcom/wifi/dhd.ko"]) < 65536 {
		return fmt.Errorf("modul Wi-Fi dhd.ko hilang atau terlalu kecil")
	}
	var refVermagic string
	var refHasVersions bool
	for idx, name := range modNames {
		obj, err := elf.NewFile(bytes.NewReader(files[name]))
		if err != nil {
			return fmt.Errorf("modul kernel tidak valid (%s): %w", name, err)
		}
		if obj.Class != elf.ELFCLASS64 || obj.Data != elf.ELFDATA2LSB || obj.Machine != elf.EM_AARCH64 || obj.Type != elf.ET_REL {
			return fmt.Errorf("arsitektur modul kernel tidak sesuai AArch64 ET_REL: %s", name)
		}
		sec := obj.Section(".modinfo")
		if sec == nil {
			return fmt.Errorf("modul kernel tidak memiliki .modinfo: %s", name)
		}
		mi, err := sec.Data()
		if err != nil {
			return fmt.Errorf("gagal membaca .modinfo %s: %w", name, err)
		}
		vm := extractModinfoKey(mi, "vermagic")
		if vm == "" {
			return fmt.Errorf("modul kernel tidak memiliki vermagic: %s", name)
		}
		if !strings.HasPrefix(vm, "4.9.") || !strings.Contains(vm, "SMP") || !strings.Contains(vm, "mod_unload") || !strings.Contains(vm, "aarch64") {
			return fmt.Errorf("vermagic modul kernel tidak cocok dengan Clova ON+ A113X (%s: %s)", name, vm)
		}
		hasVersions := obj.Section("__versions") != nil
		if idx == 0 {
			refVermagic = vm
			refHasVersions = hasVersions
		} else {
			if vm != refVermagic {
				return fmt.Errorf("vermagic modul kernel tidak konsisten: %s (%s) vs %s (%s)", modNames[0], refVermagic, name, vm)
			}
			if hasVersions != refHasVersions {
				return fmt.Errorf("status modversions (__versions) modul kernel tidak konsisten: %s", name)
			}
		}
	}
	return nil
}

func extractModinfoKey(modinfo []byte, key string) string {
	prefix := key + "="
	for _, tok := range bytes.Split(modinfo, []byte{0}) {
		if strings.HasPrefix(string(tok), prefix) {
			return strings.TrimPrefix(string(tok), prefix)
		}
	}
	return ""
}

func verifyARM32ELFs(files map[string][]byte, links map[string]string, glibcVer string, presentOpt map[string]bool, includeBundled bool) error {
	expectedLibSONAME := make(map[string]string, len(expectedSONAME)+len(glibcSONAME))
	for k, v := range expectedSONAME {
		expectedLibSONAME[k] = v
	}
	for b, so := range glibcSONAME {
		expectedLibSONAME[fmt.Sprintf("usr/lib/%s-%s.so", b, glibcVer)] = so
	}
	requiredExecs := []string{
		"usr/bin/amixer", "usr/bin/multi_wifi_load_driver",
		"usr/bin/wifi_power", "usr/sbin/wpa_supplicant", "usr/sbin/wpa_cli",
	}
	bundledExecs := []string{"usr/bin/busybox", "usr/sbin/iw", "opt/xiaozhi/bin/aplay"}

	parsed := map[string]*elf.File{}
	sonameOwner := map[string]string{}
	verDefs := map[string]map[string]bool{}

	parseAndIndex := func(key string) (*elf.File, error) {
		if f, ok := parsed[key]; ok {
			return f, nil
		}
		data := files[key]
		if len(data) == 0 {
			return nil, fmt.Errorf("berkas ELF kosong atau hilang: %s", key)
		}
		obj, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("berkas bukan ELF valid (%s): %w", key, err)
		}
		if obj.Class != elf.ELFCLASS32 || obj.Data != elf.ELFDATA2LSB || obj.Machine != elf.EM_ARM {
			return nil, fmt.Errorf("arsitektur ELF tidak sesuai ARM32 little-endian: %s", key)
		}
		parsed[key] = obj
		return obj, nil
	}

	libKeys := make([]string, 0, len(expectedLibSONAME)+1)
	for k := range expectedLibSONAME {
		if optionalDeviceLibs[k] && !presentOpt[k] {
			continue
		}
		if k == "usr/lib/ld-musl-armhf.so.1" && !includeBundled {
			continue
		}
		libKeys = append(libKeys, k)
	}
	sort.Strings(libKeys)

	for _, key := range libKeys {
		obj, err := parseAndIndex(key)
		if err != nil {
			return err
		}
		if obj.Type != elf.ET_DYN {
			return fmt.Errorf("pustaka bersama bukan ET_DYN: %s", key)
		}
		sonames, err := obj.DynString(elf.DT_SONAME)
		if err != nil || len(sonames) != 1 || sonames[0] != expectedLibSONAME[key] {
			return fmt.Errorf("DT_SONAME tidak cocok pada %s (diharapkan %s, ditemukan %v)", key, expectedLibSONAME[key], sonames)
		}
		so := sonames[0]
		sonameOwner[so] = key
		defs, err := readELFVerDefs(obj)
		if err != nil {
			return fmt.Errorf("gagal membaca .gnu.version_d %s: %w", key, err)
		}
		verDefs[so] = defs
	}
	if presentOpt["usr/lib/libclova_wifi_storage.so"] {
		if _, err := parseAndIndex("usr/lib/libclova_wifi_storage.so"); err != nil {
			return err
		}
	}

	resolveLib := func(needed, caller string) (string, bool) {
		for _, dir := range []string{"usr/lib/", "opt/xiaozhi/lib/"} {
			if caller != "opt/xiaozhi/bin/aplay" && dir == "opt/xiaozhi/lib/" {
				continue
			}
			cand := dir + needed
			if lt, isLink := links[cand]; isLink {
				if strings.HasPrefix(lt, "/") {
					cand = strings.TrimPrefix(lt, "/")
				} else {
					cand = path.Clean(path.Join(dir, lt))
				}
			}
			if owner, ok := parsed[cand]; ok {
				if sns, _ := owner.DynString(elf.DT_SONAME); len(sns) == 1 && sns[0] == needed {
					return cand, true
				}
			}
		}
		if ownerKey, ok := sonameOwner[needed]; ok {
			return ownerKey, true
		}
		return "", false
	}

	toCheck := append([]string{}, libKeys...)
	if presentOpt["usr/lib/libclova_wifi_storage.so"] {
		toCheck = append(toCheck, "usr/lib/libclova_wifi_storage.so")
	}
	execList := append([]string{}, requiredExecs...)
	if includeBundled {
		execList = append(execList, bundledExecs...)
	}
	for _, key := range execList {
		obj, err := parseAndIndex(key)
		if err != nil {
			return err
		}
		if obj.Type != elf.ET_EXEC && obj.Type != elf.ET_DYN {
			return fmt.Errorf("biner tidak dapat dieksekusi: %s", key)
		}
		wantInterp := "/lib/ld-linux-armhf.so.3"
		if key == "opt/xiaozhi/bin/aplay" {
			wantInterp = "/lib/ld-musl-armhf.so.1"
		}
		if interp := readELFInterp(obj); interp != wantInterp {
			return fmt.Errorf("PT_INTERP tidak cocok pada %s (diharapkan %s, ditemukan %q)", key, wantInterp, interp)
		}
		toCheck = append(toCheck, key)
	}

	for _, key := range toCheck {
		obj := parsed[key]
		needed, err := obj.ImportedLibraries()
		if err != nil {
			return fmt.Errorf("gagal membaca DT_NEEDED %s: %w", key, err)
		}
		for _, lib := range needed {
			if lib == "libc.musl-armv7.so.1" && !includeBundled {
				continue
			}
			if _, ok := resolveLib(lib, key); !ok {
				return fmt.Errorf("DT_NEEDED tidak terpenuhi: %s membutuhkan %s", key, lib)
			}
		}
		needs, err := readELFVerNeeds(obj)
		if err != nil {
			return fmt.Errorf("gagal membaca .gnu.version_r %s: %w", key, err)
		}
		for libName, vers := range needs {
			defs, hasDefs := verDefs[libName]
			if !hasDefs {
				continue
			}
			for _, v := range vers {
				if !defs[v] {
					return fmt.Errorf("ketidakcocokan ABI/GLIBC: %s membutuhkan %s (%s) yang tidak tersedia pada pustaka perangkat (glibc %s)", key, v, libName, glibcVer)
				}
			}
		}
	}
	return nil
}

func readELFInterp(f *elf.File) string {
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			b, err := io.ReadAll(p.Open())
			if err != nil {
				return ""
			}
			return strings.TrimRight(string(b), "\x00")
		}
	}
	return ""
}

func readELFVerDefs(f *elf.File) (map[string]bool, error) {
	defs := map[string]bool{}
	var sec *elf.Section
	for _, s := range f.Sections {
		if s.Type == elf.SHT_GNU_VERDEF {
			sec = s
			break
		}
	}
	if sec == nil {
		return defs, nil
	}
	if int(sec.Link) >= len(f.Sections) {
		return nil, fmt.Errorf("invalid verdef strtab link")
	}
	strtab, err := f.Sections[sec.Link].Data()
	if err != nil {
		return nil, err
	}
	raw, err := sec.Data()
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	for off := 0; off+20 <= len(raw); {
		auxOff := off + int(le.Uint32(raw[off+12:off+16]))
		next := int(le.Uint32(raw[off+16 : off+20]))
		cnt := int(le.Uint16(raw[off+4 : off+6]))
		if cnt > 0 && auxOff+8 <= len(raw) {
			nameOff := int(le.Uint32(raw[auxOff : auxOff+4]))
			if nameOff >= 0 && nameOff < len(strtab) {
				if end := bytes.IndexByte(strtab[nameOff:], 0); end > 0 {
					defs[string(strtab[nameOff:nameOff+end])] = true
				}
			}
		}
		if next == 0 {
			break
		}
		off += next
	}
	return defs, nil
}

func readELFVerNeeds(f *elf.File) (map[string][]string, error) {
	needs := map[string][]string{}
	var sec *elf.Section
	for _, s := range f.Sections {
		if s.Type == elf.SHT_GNU_VERNEED {
			sec = s
			break
		}
	}
	if sec == nil {
		return needs, nil
	}
	if int(sec.Link) >= len(f.Sections) {
		return nil, fmt.Errorf("invalid verneed strtab link")
	}
	strtab, err := f.Sections[sec.Link].Data()
	if err != nil {
		return nil, err
	}
	raw, err := sec.Data()
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	for off := 0; off+16 <= len(raw); {
		cnt := int(le.Uint16(raw[off+2 : off+4]))
		fileOff := int(le.Uint32(raw[off+4 : off+8]))
		auxOff := off + int(le.Uint32(raw[off+8:off+12]))
		next := int(le.Uint32(raw[off+12 : off+16]))
		libName := ""
		if fileOff >= 0 && fileOff < len(strtab) {
			if end := bytes.IndexByte(strtab[fileOff:], 0); end > 0 {
				libName = string(strtab[fileOff : fileOff+end])
			}
		}
		a := auxOff
		for j := 0; j < cnt && a+16 <= len(raw); j++ {
			nameOff := int(le.Uint32(raw[a+8 : a+12]))
			anext := int(le.Uint32(raw[a+12 : a+16]))
			if nameOff >= 0 && nameOff < len(strtab) {
				if end := bytes.IndexByte(strtab[nameOff:], 0); end > 0 {
					v := string(strtab[nameOff : nameOff+end])
					if libName != "" && v != "" {
						needs[libName] = append(needs[libName], v)
					}
				}
			}
			if anext == 0 {
				break
			}
			a += anext
		}
		if next == 0 {
			break
		}
		off += next
	}
	return needs, nil
}

func prepareAudio6(m *image121) error {
	for _, n := range []string{"alsa.conf", "asoundrc", "dmicarray.conf", "dmixer.conf"} {
		if len(m.files["usr/lib/alsa/"+n]) == 0 {
			return fmt.Errorf("ALSA tidak lengkap: %s", n)
		}
	}
	const key = "etc/init.d/rcS"
	const before = "/etc/init.d/S10mdev start"
	script := string(m.files[key])
	if strings.Count(script, before) != 1 {
		return fmt.Errorf("hook audio ALSA pada rcS tidak cocok")
	}
	script = strings.Replace(script, before, `ln -sfn /usr/lib/alsa /tmp/alsa
export ALSA_CONFIG_PATH=/usr/lib/alsa/alsa.conf
`+before, 1)
	m.files[key] = []byte(script)
	m.links["system/workdir/lib/alsa"] = "../../../usr/lib/alsa"
	return nil
}

func (m *image121) preparation() string {
	if m.meta == nil {
		return prepareFreshScript(m.payload())
	}
	need := m.payload()/1024*3/4 + 8192
	if need < 40960 {
		need = 40960
	}
	rootPre := `for p in bin lib sbin; do test "$(readlink "$p")" = "usr/$p"; done`
	convertSplit := ""
	if m.meta.splitRoot {
		rootPre = `for p in bin lib sbin; do test -d "$p"; test ! -L "$p"; done`
		convertSplit = "\nfor p in bin lib sbin; do rm -rf \"/mnt/sys/$p\"; ln -s \"usr/$p\" \"$p\"; done"
	}
	extraDirs, extraWipe := "", ""
	if m.meta.hasWorkdir {
		extraDirs = "\nfor p in system system/workdir; do test -d \"$p\"; test ! -L \"$p\"; done"
		extraWipe = " /mnt/sys/system/workdir"
	}
	checkFiles := []string{m.meta.ldSource, m.meta.libcSource, m.meta.alsaConfSource}
	sort.Strings(checkFiles)
	extraFiles := fmt.Sprintf("\nfor p in %s; do test -f \"$p\"; test ! -L \"$p\"; done", strings.Join(checkFiles, " "))
	return fmt.Sprintf(`set -e
umount /mnt/sys 2>/dev/null || true
ubidetach -m 1 2>/dev/null || true
ubiattach -m 1
mkdir -p /mnt/sys
mount -t ubifs /dev/ubi0_0 /mnt/sys
cd /mnt/sys
for p in etc usr opt var root dev proc sys tmp run; do test -d "$p"; test ! -L "$p"; done
%s%s%s
for p in etc/clova-release etc/xiaozhi etc/init.d/S99xiaozhi usr/local/bin/clova-xiaozhi-v2; do test ! -e "$p"; test ! -L "$p"; done
test "$(df -k . | tail -1 | awk '{print $2}')" -gt %d
rm -rf /mnt/sys/root /mnt/sys/var /mnt/sys/opt /mnt/sys/etc /mnt/sys/usr%s /mnt/sys/.cg-new /mnt/sys/.cg-old /mnt/sys/.hashes%s
sync
for p in bin lib sbin; do test "$(readlink "$p")" = "usr/$p"; done
for p in dev proc sys tmp run; do test -d "$p"; test ! -L "$p"; done
test "$(df -k . | tail -1 | awk '{print $4}')" -gt %d
`, rootPre, extraDirs, extraFiles, need, extraWipe, convertSplit, need)
}

func (m *image121) verification() string {
	if m.meta == nil {
		return verifyFresh
	}
	extra := fmt.Sprintf(`test "$(readlink usr/lib/ld-linux-armhf.so.3)" = ld-%s.so
test "$(readlink usr/lib/libc.so.6)" = libc-%s.so
test -x lib/ld-linux-armhf.so.3
test -f lib/libc.so.6
test -x usr/bin/amixer
test -x bin/sh
test -x sbin/init
`, m.meta.glibcVer, m.meta.glibcVer)
	if m.meta.needWorkdirALSA {
		extra += "test -r system/workdir/lib/alsa/alsa.conf\n"
	}
	return strings.Replace(verifyFresh, "rm -f .hashes", extra+"rm -f .hashes", 1)
}
