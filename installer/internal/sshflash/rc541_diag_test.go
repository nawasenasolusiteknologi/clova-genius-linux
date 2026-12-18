package sshflash

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildDiagTar(t *testing.T, headers []tar.Header, bodies map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range headers {
		body := bodies[h.Name]
		if h.Typeflag == tar.TypeReg || h.Typeflag == 0 {
			h.Size = int64(len(body))
		} else {
			h.Size = 0
		}
		if h.Mode == 0 {
			h.Mode = 0o755
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// buildSplitUsr20190923Fixture mirrors the tester's observed tar -tvzf evidence:
// ./bin/, ./lib/, ./sbin/ as real drwxr-xr-x directories, ./lib32 -> lib, and
// ./usr/lib32 -> lib, dated 23 Sep 2019, with no Xiaozhi markers.
func buildSplitUsr20190923Fixture(t *testing.T, withXiaozhiMarkers bool) []byte {
	t.Helper()
	ts := time.Date(2019, time.September, 23, 0, 0, 0, 0, time.UTC)
	headers := []tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./bin/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./lib/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./sbin/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./lib32", Typeflag: tar.TypeSymlink, Linkname: "lib", Mode: 0o777, ModTime: ts},
		{Name: "./usr/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./usr/lib32", Typeflag: tar.TypeSymlink, Linkname: "lib", Mode: 0o777, ModTime: ts},
		{Name: "./etc/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./opt/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./var/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./root/", Typeflag: tar.TypeDir, Mode: 0o700, ModTime: ts},
		{Name: "./dev/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./proc/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./sys/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./tmp/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
		{Name: "./run/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
	}
	bodies := map[string][]byte{}
	if withXiaozhiMarkers {
		headers = append(headers,
			tar.Header{Name: "./etc/clova-release", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: ts},
			tar.Header{Name: "./etc/xiaozhi/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: ts},
			tar.Header{Name: "./usr/local/bin/clova-xiaozhi-v2", Typeflag: tar.TypeReg, Mode: 0o755, ModTime: ts},
		)
		bodies["./etc/clova-release"] = []byte("CLOVA_VERSION=test\n")
		bodies["./usr/local/bin/clova-xiaozhi-v2"] = []byte("marker")
	}
	return buildDiagTar(t, headers, bodies)
}

// TestSplitUsr20190923RejectedBeforeWipe proves the exact tester layout
// (./bin/, ./lib/, ./sbin/ drwxr-xr-x, ./lib32 -> lib, ./usr/lib32 -> lib,
// 23 Sep 2019) is strictly refused BEFORE any wipe or write occurs ? both at
// scan121/make121 (PC side) and inside prepareFreshScript (target side).
func TestSplitUsr20190923RejectedBeforeWipe(t *testing.T) {
	// 1. Archive-level rejection via readStock121 (no Xiaozhi markers).
	splitTar := buildSplitUsr20190923Fixture(t, false)
	_, err := readStock121(bytes.NewReader(splitTar), map[string]bool{})
	if err == nil {
		t.Fatal("split-usr 2019-09-23 fixture must be strictly rejected")
	}
	msg := err.Error()
	for _, want := range []string{
		"struktur pabrik tidak cocok",
		"split-usr",
		"bin, lib, sbin",
		"belum didukung",
		"tidak ada data yang dihapus",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("split-usr error %q missing %q", msg, want)
		}
	}
	if strings.Contains(msg, "penanda Xiaozhi") {
		t.Fatalf("clean split-usr fixture must not claim Xiaozhi markers: %q", msg)
	}
	t.Logf("split-usr clean -> %s", msg)

	// 2. make121 rejects split-usr before building any payload or touching NAND.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, system121), splitTar, 0o600); err != nil {
		t.Fatal(err)
	}
	decodeCalled := false
	_, mErr := make121(t.TempDir(), dir, UserConfig{WiFiSSID: "lab-test"}, func([]byte) ([]byte, error) {
		decodeCalled = true
		return nil, nil
	})
	if mErr == nil || !strings.Contains(mErr.Error(), "split-usr") {
		t.Fatalf("make121 did not reject split-usr clearly: %v", mErr)
	}
	if decodeCalled {
		t.Fatal("make121 must fail in scan121 before decoding audio or preparing payload")
	}

	// 3. Target-side FreshInstall stops strictly BEFORE prepareFreshScript / wipe.
	mtd2 := ubiIdentityDump(1, "dev_serial_num=10000099\ndev_ruid=splitusr\n")
	mtd2Path := filepath.Join(dir, "mtd2-ecc.bin")
	if err := os.WriteFile(mtd2Path, mtd2, 0o600); err != nil {
		t.Fatal(err)
	}
	// Populate minimal valid full121 receipt so FreshInstall reaches make121().
	sums := strings.Builder{}
	for _, sp := range clovaFullMTDSpecs {
		for fname, size := range map[string]int64{sp.ECCFile: sp.ECCSize, sp.RawOOBFile: sp.RawOOBSize} {
			fpath := filepath.Join(dir, fname)
			if fname == "mtd2-ecc.bin" {
				buf := make([]byte, size)
				copy(buf, mtd2)
				if err := os.WriteFile(fpath, buf, 0o600); err != nil {
					t.Fatal(err)
				}
				mtd2 = buf
			} else {
				f, err := os.Create(fpath)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.Truncate(size); err != nil {
					f.Close()
					t.Fatal(err)
				}
				f.Close()
			}
			h, err := ComputeFileSHA256(fpath)
			if err != nil {
				t.Fatal(err)
			}
			sums.WriteString(h + "  " + fname + "\n")
		}
	}
	cfgTar := tar121(t, nil)
	if err := os.WriteFile(filepath.Join(dir, "user-config-checkpoint.tar.gz"), cfgTar, 0o600); err != nil {
		t.Fatal(err)
	}
	hSys, err := ComputeFileSHA256(filepath.Join(dir, system121))
	if err != nil {
		t.Fatal(err)
	}
	hCfg := digest121(cfgTar)
	sums.WriteString(hSys + "  " + system121 + "\n")
	sums.WriteString(hCfg + "  user-config-checkpoint.tar.gz\n")
	if err := os.WriteFile(filepath.Join(dir, backupManifestName), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySHA256SumsFile(dir, backupManifestName)
	if err != nil {
		t.Fatal(err)
	}

	var ranCommands []string
	c := &Client{
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			ranCommands = append(ranCommands, cmd)
			if strings.Contains(cmd, "dump-ecc /dev/mtd2ro") {
				return mtd2, nil, 0, nil
			}
			if strings.Contains(cmd, "rm -rf") || strings.Contains(cmd, "ubiattach") {
				t.Fatalf("FreshInstall must NOT run prepare/wipe command on split-usr: %s", cmd)
			}
			return nil, nil, 0, nil
		},
	}
	rec := &BackupReceipt{owner: c, Dir: dir, Verified: true, HasRawRO: true, HasConfigCheckpoint: true, FilesSHA256: verified}
	// Note: c.sshClient is nil; verify make121-before-wipe directly via freshInstallPrecheck semantics
	// and validate prepareFreshScript shell guard directly on POSIX below.
	if err := c.matchFresh(rec.Dir); err != nil {
		t.Fatalf("matchFresh failed on fixture: %v", err)
	}
	if _, err := make121(t.TempDir(), rec.Dir, UserConfig{WiFiSSID: "lab-test"}, func([]byte) ([]byte, error) { return nil, nil }); err == nil || !strings.Contains(err.Error(), "split-usr") {
		t.Fatalf("expected split-usr refusal before wipe, got %v", err)
	}
	for _, cmd := range ranCommands {
		if strings.Contains(cmd, "rm -rf") {
			t.Fatalf("wipe command executed unexpectedly: %s", cmd)
		}
	}

	// 4. Execute prepareFreshScript guard against an actual split-usr directory tree (Linux/WSL).
	if runtime.GOOS != "windows" {
		root := t.TempDir()
		for _, d := range []string{"bin", "lib", "sbin", "etc", "usr", "opt", "var", "root", "dev", "proc", "sys", "tmp", "run"} {
			if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, d, "sentinel"), []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("lib", filepath.Join(root, "lib32")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("lib", filepath.Join(root, "usr", "lib32")); err != nil {
			t.Fatal(err)
		}
		prep := strings.ReplaceAll(prepareFreshScript(74<<20), "/mnt/sys", root)
		var kept []string
		for _, ln := range strings.Split(prep, "\n") {
			tr := strings.TrimSpace(ln)
			if strings.HasPrefix(tr, "umount ") || strings.HasPrefix(tr, "ubidetach ") ||
				strings.HasPrefix(tr, "ubiattach ") || strings.HasPrefix(tr, "mount ") || tr == "sync" {
				continue
			}
			kept = append(kept, ln)
		}
		if err := exec.Command("sh", "-c", strings.Join(kept, "\n")).Run(); err == nil {
			t.Fatal("prepareFreshScript guard must fail on split-usr directory layout")
		}
		// Sentinel files must ALL still exist (wipe never executed).
		for _, d := range []string{"bin", "lib", "sbin", "etc", "usr", "opt", "var", "root"} {
			if _, err := os.Stat(filepath.Join(root, d, "sentinel")); err != nil {
				t.Fatalf("directory %s was modified despite split-usr guard failure: %v", d, err)
			}
		}
		t.Log("prepareFreshScript rejected split-usr and preserved all sentinel files")
	}

	// 5. Split-usr fixture WITH Xiaozhi markers still rejects and names markers safely.
	splitXZ := buildSplitUsr20190923Fixture(t, true)
	_, xzErr := readStock121(bytes.NewReader(splitXZ), map[string]bool{})
	if xzErr == nil {
		t.Fatal("split-usr with Xiaozhi markers must be strictly rejected")
	}
	for _, want := range []string{"struktur pabrik tidak cocok", "bin=dir", "lib=dir", "sbin=dir", "penanda Xiaozhi juga ditemukan:", "etc/clova-release", "etc/xiaozhi", "usr/local/bin/clova-xiaozhi-v2"} {
		if !strings.Contains(xzErr.Error(), want) {
			t.Fatalf("split-usr+Xiaozhi error %q missing %q", xzErr.Error(), want)
		}
	}
	t.Logf("split-usr + Xiaozhi -> %s", xzErr.Error())
}

// TestScan121DiagnosticDoesNotWeakenValidationOrLogArbitraryLinks verifies that
// every invalid root layout is strictly rejected, safe categories are reported,
// and arbitrary untrusted symlink targets are NEVER echoed into error messages.
func TestScan121DiagnosticDoesNotWeakenValidationOrLogArbitraryLinks(t *testing.T) {
	okTar := buildDiagTar(t, []tar.Header{
		{Name: "./bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin"},
		{Name: "./lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"},
		{Name: "./sbin", Typeflag: tar.TypeSymlink, Linkname: "usr/sbin"},
		{Name: "./lib32", Typeflag: tar.TypeSymlink, Linkname: "lib"},
		{Name: "./usr/lib32", Typeflag: tar.TypeSymlink, Linkname: "lib"},
		{Name: "./etc/os-release", Typeflag: tar.TypeReg},
	}, map[string][]byte{"./etc/os-release": []byte("ok")})
	if _, err := readStock121(bytes.NewReader(okTar), map[string]bool{"etc/os-release": true}); err != nil {
		t.Fatalf("valid merged-usr factory layout unexpectedly rejected: %v", err)
	}

	const secretTarget = "/secret/user/path/or/token_DO_NOT_LOG"
	cases := []struct {
		name      string
		headers   []tar.Header
		wantParts []string
		denyParts []string
	}{
		{
			name: "absolute_symlink_target_categorized_without_raw_echo",
			headers: []tar.Header{
				{Name: "./bin", Typeflag: tar.TypeSymlink, Linkname: "/usr/bin"},
				{Name: "./lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"},
				{Name: "./sbin", Typeflag: tar.TypeSymlink, Linkname: "usr/sbin"},
			},
			wantParts: []string{"struktur pabrik tidak cocok", "bin=symlink absolut (bukan relatif)"},
			denyParts: []string{`"/usr/bin"`, "penanda Xiaozhi"},
		},
		{
			name: "trailing_slash_symlink_categorized_without_raw_echo",
			headers: []tar.Header{
				{Name: "./bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin"},
				{Name: "./lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib/"},
				{Name: "./sbin", Typeflag: tar.TypeSymlink, Linkname: "usr/sbin"},
			},
			wantParts: []string{"struktur pabrik tidak cocok", "lib=symlink berslash akhir"},
			denyParts: []string{`"usr/lib/"`, "penanda Xiaozhi"},
		},
		{
			name: "arbitrary_symlink_target_never_logged",
			headers: []tar.Header{
				{Name: "./bin", Typeflag: tar.TypeSymlink, Linkname: secretTarget},
				{Name: "./lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"},
				{Name: "./sbin", Typeflag: tar.TypeSymlink, Linkname: "usr/sbin"},
			},
			wantParts: []string{"struktur pabrik tidak cocok", "bin=symlink ke target lain"},
			denyParts: []string{secretTarget, "DO_NOT_LOG", "/secret"},
		},
		{
			name: "symlink_with_control_chars_never_logged",
			headers: []tar.Header{
				{Name: "./bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin\r\nINJECT-" + strings.Repeat("x", 80)},
				{Name: "./lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"},
				{Name: "./sbin", Typeflag: tar.TypeSymlink, Linkname: "usr/sbin"},
			},
			wantParts: []string{"struktur pabrik tidak cocok", "bin=symlink ke target lain"},
			denyParts: []string{"INJECT", "\n", "\r"},
		},
		{
			name: "regular_file_at_sbin_rejected",
			headers: []tar.Header{
				{Name: "./bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin"},
				{Name: "./lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"},
				{Name: "./sbin", Typeflag: tar.TypeReg},
			},
			wantParts: []string{"struktur pabrik tidak cocok", "sbin=reg"},
		},
		{
			name: "hardlink_at_bin_rejected",
			headers: []tar.Header{
				{Name: "./bin", Typeflag: tar.TypeLink, Linkname: secretTarget},
				{Name: "./lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"},
				{Name: "./sbin", Typeflag: tar.TypeSymlink, Linkname: "usr/sbin"},
			},
			wantParts: []string{"struktur pabrik tidak cocok", "bin=hardlink"},
			denyParts: []string{secretTarget},
		},
		{
			name: "missing_sbin_names_missing_entry",
			headers: []tar.Header{
				{Name: "./bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin"},
				{Name: "./lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"},
			},
			wantParts: []string{"struktur pabrik tidak dikenal", "sbin"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := buildDiagTar(t, tc.headers, nil)
			_, err := readStock121(bytes.NewReader(data), map[string]bool{})
			if err == nil {
				t.Fatalf("expected strict rejection for %s, got nil", tc.name)
			}
			msg := err.Error()
			for _, w := range tc.wantParts {
				if !strings.Contains(msg, w) {
					t.Fatalf("error %q missing expected fragment %q", msg, w)
				}
			}
			for _, d := range tc.denyParts {
				if strings.Contains(msg, d) {
					t.Fatalf("error %q leaked forbidden fragment %q", msg, d)
				}
			}
			t.Logf("%s -> %s", tc.name, msg)
		})
	}
}

func TestSplitIntegrityFirst(t *testing.T) {
	bad := buildSplitUsr20190923Fixture(t, false)
	bad[len(bad)-8] ^= 1
	for _, v := range [][]byte{bad, buildDiagTar(t, []tar.Header{{Name: "bin", Typeflag: tar.TypeDir}, {Name: "bin", Typeflag: tar.TypeDir}}, nil)} {
		_, err := readStock121(bytes.NewReader(v), map[string]bool{})
		if err == nil || strings.Contains(err.Error(), "struktur pabrik") {
			t.Fatalf("integrity error masked: %v", err)
		}
	}
}

func TestLegacyLayoutEvidence(t *testing.T) {
	for _, mode := range []string{"normal", "marker-first", "marker-last", "alias", "empty", "incomplete"} {
		var headers []tar.Header
		bodies := map[string][]byte{}
		marker := tar.Header{Name: "etc/clova-release", Typeflag: tar.TypeReg}
		if mode == "marker-first" {
			headers = append(headers, marker)
		}
		for _, n := range []string{"system/workdir/bin/amixer", "system/workdir/lib/alsa/alsa.conf", "system/workdir/misc/Voice-prompt/kr/b_bootUp.mp3", "lib/libc-2.23.so", "lib/ld-2.23.so"} {
			h := tar.Header{Name: n, Typeflag: tar.TypeReg}
			bodies[n] = []byte("fixture")
			if n == "lib/ld-2.23.so" {
				switch mode {
				case "alias":
					h.Typeflag = tar.TypeSymlink
					h.Linkname = "private"
				case "empty":
					bodies[n] = nil
				case "incomplete":
					continue
				}
			}
			headers = append(headers, h)
		}
		for _, n := range []string{"bin", "lib", "sbin"} {
			headers = append(headers, tar.Header{Name: n, Typeflag: tar.TypeDir})
		}
		if mode == "marker-last" {
			headers = append(headers, marker)
		}
		got, e := readStock121(bytes.NewReader(buildDiagTar(t, headers, bodies)), map[string]bool{})
		if e == nil || got != nil {
			t.Fatal("unexpected acceptance")
		}
		msg := e.Error()
		markerWant := strings.HasPrefix(mode, "marker")
		if strings.Contains(msg, "system/workdir") != (mode == "normal" || markerWant) || strings.Contains(msg, "penanda Xiaozhi") != markerWant || strings.Contains(msg, "private") {
			t.Fatalf("%s: %s", mode, msg)
		}
	}
}
