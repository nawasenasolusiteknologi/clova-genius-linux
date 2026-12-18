package sshflash

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRC6PlanAndBudgets(t *testing.T) {
	if cands := candidatePathsForDest("usr/bin/amixer"); len(cands) != 3 || cands[2] != "system/workdir/bin/amixer" {
		t.Fatalf("unexpected candidates: %v", cands)
	}
	if cands := candidatePathsForDest(bootSound); len(cands) != 2 || cands[1] != legacyTone {
		t.Fatalf("unexpected tone candidates: %v", cands)
	}
	if err := checkSupportedGlibcVer("2.23"); err != nil {
		t.Fatal(err)
	}
	if err := checkSupportedGlibcVer("2.25"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"1.0", "2.16", "3.1", "2.x", "2.100"} {
		if err := checkSupportedGlibcVer(bad); err == nil {
			t.Fatalf("expected bad glibc version %q rejected", bad)
		}
	}

	splitMeta := &universalMeta{
		splitRoot:       true,
		hasWorkdir:      true,
		needWorkdirALSA: true,
		glibcVer:        "2.23",
		ldSource:        "lib/ld-2.23.so",
		libcSource:      "lib/libc-2.23.so",
		alsaConfSource:  "system/workdir/lib/alsa/alsa.conf",
	}
	m := image121{rev: splitFamily, meta: splitMeta}
	prep, ver := m.preparation(), m.verification()
	if len(prep) > MaxSSHExecBytes || len(ver) > MaxSSHExecBytes {
		t.Fatalf("SSH budget exceeded: prep=%d ver=%d", len(prep), len(ver))
	}
	preWipe := strings.Split(prep, "rm -rf")[0]
	for _, s := range []string{"system system/workdir", "etc/clova-release", "df -k", "lib/ld-2.23.so", "lib/libc-2.23.so", "system/workdir/lib/alsa/alsa.conf"} {
		if !strings.Contains(preWipe, s) {
			t.Fatalf("missing pre-wipe guard %q in:\n%s", s, preWipe)
		}
	}
	if !strings.Contains(ver, "ld-2.23.so") || !strings.Contains(ver, "system/workdir/lib/alsa/alsa.conf") {
		t.Fatalf("verification missing dynamic checks:\n%s", ver)
	}

	mergedMeta := &universalMeta{
		splitRoot:      false,
		hasWorkdir:     false,
		glibcVer:       "2.27",
		ldSource:       "usr/lib/ld-2.27.so",
		libcSource:     "usr/lib/libc-2.27.so",
		alsaConfSource: "usr/lib/alsa/alsa.conf",
	}
	mm := image121{rev: "merged-usr / armhf 2.27", meta: mergedMeta}
	mPrep, mVer := mm.preparation(), mm.verification()
	if strings.Contains(mPrep, "system/workdir") || strings.Contains(mPrep, `ln -s "usr/$p"`) {
		t.Fatalf("merged-usr prep should not wipe workdir or convert symlinks:\n%s", mPrep)
	}
	if !strings.Contains(mVer, "ld-2.27.so") || strings.Contains(mVer, "system/workdir/lib/alsa/alsa.conf") {
		t.Fatalf("merged-usr verify mismatch:\n%s", mVer)
	}
}

func rewriteTarGz(t *testing.T, srcPath string, edit func(name string, h *tar.Header, body []byte) (keep bool, newName string, newH *tar.Header, newBody []byte), extra []tarEntrySpec) []byte {
	t.Helper()
	f, err := os.Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gzr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)

	var out bytes.Buffer
	gzw := gzip.NewWriter(&out)
	tw := tar.NewWriter(gzw)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		var body []byte
		if h.Typeflag == tar.TypeReg {
			body, e = io.ReadAll(tr)
			if e != nil {
				t.Fatal(e)
			}
		}
		nh := *h
		clean := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
		keep, nn, mh, nb := true, h.Name, &nh, body
		if edit != nil {
			keep, nn, mh, nb = edit(clean, &nh, body)
		}
		if !keep {
			continue
		}
		mh.Name = nn
		if mh.Typeflag == tar.TypeReg {
			mh.Size = int64(len(nb))
		} else {
			mh.Size = 0
		}
		if err := tw.WriteHeader(mh); err != nil {
			t.Fatal(err)
		}
		if mh.Typeflag == tar.TypeReg && len(nb) > 0 {
			if _, err := tw.Write(nb); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, ex := range extra {
		h := ex.hdr
		h.Size = int64(len(ex.body))
		if h.Mode == 0 {
			h.Mode = 0o755
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg && len(ex.body) > 0 {
			if _, err := tw.Write(ex.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type tarEntrySpec struct {
	hdr  tar.Header
	body []byte
}

func testMakeFromBytes(t *testing.T, tarGz []byte) (*image121, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, system121), tarGz, 0o600); err != nil {
		t.Fatal(err)
	}
	decode := func([]byte) ([]byte, error) {
		w, e := os.ReadFile(os.Getenv("CG_WAV"))
		if e != nil {
			return nil, e
		}
		return wav121(w)
	}
	return make121(os.Getenv("CG_FW"), dir, UserConfig{WiFiSSID: "offline-test"}, decode)
}

func TestRC6Offline(t *testing.T) {
	dir := os.Getenv("CG_SPLIT")
	if dir == "" || runtime.GOOS == "windows" {
		t.Skip("private lab fixture")
	}
	decode := func([]byte) ([]byte, error) {
		w, e := os.ReadFile(os.Getenv("CG_WAV"))
		if e != nil {
			return nil, e
		}
		return wav121(w)
	}
	m, e := make121(os.Getenv("CG_FW"), dir, UserConfig{WiFiSSID: "offline-test"}, decode)
	if e != nil {
		t.Fatal(e)
	}
	if m.rev != splitFamily || m.meta == nil || !m.meta.splitRoot || m.meta.glibcVer != "2.23" {
		t.Fatalf("unexpected route: rev=%q meta=%+v", m.rev, m.meta)
	}
	if err := verifyAssembledImageABI(m, m.meta); err != nil {
		t.Fatalf("assembled ABI check failed: %v", err)
	}
	// Run full preparation + extraction + link + verification simulation on temp dir.
	for _, mode := range []string{"success", "corrupt", "bad-root", "no-loader", "existing"} {
		t.Run(mode, func(t *testing.T) {
			d := t.TempDir()
			for _, p := range strings.Fields("etc usr var opt root bin lib sbin tmp dev run proc sys system/workdir/lib/alsa bkupgrade") {
				if err := os.MkdirAll(filepath.Join(d, p), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range strings.Fields("etc/sentinel bkupgrade/sentinel lib/libc-2.23.so lib/ld-2.23.so system/workdir/lib/alsa/alsa.conf") {
				if err := os.WriteFile(filepath.Join(d, p), []byte("old"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "bad-root":
				os.Remove(filepath.Join(d, "bin"))
				os.Symlink("usr/bin", filepath.Join(d, "bin"))
			case "no-loader":
				os.Remove(filepath.Join(d, "lib/ld-2.23.so"))
			case "existing":
				os.Mkdir(filepath.Join(d, "etc/xiaozhi"), 0o700)
			}
			var kept []string
			for _, ln := range strings.Split(m.preparation(), "\n") {
				if strings.HasPrefix(ln, "umount ") || strings.HasPrefix(ln, "ubi") || strings.HasPrefix(ln, "mount ") || ln == "sync" {
					continue
				}
				kept = append(kept, strings.ReplaceAll(ln, "/mnt/sys", d))
			}
			script := strings.Join(kept, "\n")
			out, err := exec.Command("sh", "-c", script).CombinedOutput()
			if mode != "success" && mode != "corrupt" {
				if _, stat := os.Stat(filepath.Join(d, "etc/sentinel")); err == nil || stat != nil {
					t.Fatalf("failed preflight guard for %s: err=%v out=%s", mode, err, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("prep %v %s", err, out)
			}
			cmd := exec.Command("tar", "-xf", "-", "-C", d)
			w, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if err = m.stream(w); err != nil {
				t.Fatal(err)
			}
			w.Close()
			if err = cmd.Wait(); err != nil {
				t.Fatal(err)
			}
			if mode == "corrupt" {
				if err = os.WriteFile(filepath.Join(d, "etc/clova-release"), []byte("bad"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			verify := strings.ReplaceAll(strings.ReplaceAll(m.verification(), "/mnt/sys", d), "\nsync\n", "\n")
			c := exec.Command("sh", "-c", "set -e\n"+m.linkScript()+verify)
			c.Dir = d
			out, err = c.CombinedOutput()
			if (err == nil) != (mode == "success") {
				t.Fatalf("verify %v %s", err, out)
			}
			if _, err := os.Stat(filepath.Join(d, "bkupgrade/sentinel")); err != nil {
				t.Fatal("recovery lost")
			}
		})
	}
}

func TestRC6VariationsAndNegativeGates(t *testing.T) {
	splitDir := os.Getenv("CG_SPLIT")
	if splitDir == "" || runtime.GOOS == "windows" {
		t.Skip("private lab fixture")
	}
	splitTar := filepath.Join(splitDir, system121)

	// 1. Positive: safe config variations (fstab, config.txt, nvram.txt, extra CA cert)
	// MUST be accepted without rigid per-revision hashes!
	varied := rewriteTarGz(t, splitTar, func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
		switch name {
		case "etc/fstab":
			return true, h.Name, h, append(append([]byte{}, body...), []byte("\n# revision-note\n")...)
		case "etc/wifi/6355sd/config.txt":
			return true, h.Name, h, append(append([]byte{}, body...), []byte("\n# rev\n")...)
		case "etc/wifi/6355sd/nvram.txt":
			return true, h.Name, h, append(append([]byte{}, body...), []byte("\n# rev\n")...)
		case "etc/ssl/certs/ca-certificates.crt":
			return true, h.Name, h, append(append([]byte{}, body...), []byte("\n# updated-ca\n")...)
		}
		return true, h.Name, h, body
	}, nil)
	if m, err := testMakeFromBytes(t, varied); err != nil {
		t.Fatalf("safe revision variation must be accepted without hardcoded hashes: %v", err)
	} else {
		t.Logf("safe revision variation accepted as %q (%d files)", m.rev, len(m.files))
	}

	// 2. Positive: synthetic split-usr built from stock 1.2040.70 (no system/workdir, glibc 2.25 moved to lib/).
	if base := os.Getenv("CG_BASE"); base != "" {
		stockTar := filepath.Join(base, system121)
		synthSplit := rewriteTarGz(t, stockTar, func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
			switch name {
			case "bin", "lib", "sbin":
				h.Typeflag = tar.TypeDir
				h.Linkname = ""
				h.Size = 0
				return true, "./" + name + "/", h, nil
			}
			if strings.HasPrefix(name, "usr/lib/modules/") || glibcFileRe.MatchString(name) {
				return true, "./" + strings.TrimPrefix(name, "usr/"), h, body
			}
			return true, h.Name, h, body
		}, nil)
		if m, err := testMakeFromBytes(t, synthSplit); err != nil {
			t.Fatalf("synthetic split-usr 2.25 failed: %v", err)
		} else if !m.meta.splitRoot || m.meta.glibcVer != "2.25" || m.meta.hasWorkdir {
			t.Fatalf("unexpected synthetic split-usr meta: %+v", m.meta)
		} else {
			t.Logf("synthetic split-usr 2.25 accepted as %q (%d files)", m.rev, len(m.files))
		}
	}

	// 3. Negative cases: every single one MUST fail closed!
	negatives := []struct {
		name      string
		edit      func(string, *tar.Header, []byte) (bool, string, *tar.Header, []byte)
		extra     []tarEntrySpec
		wantInErr string
	}{
		{
			name:      "path_traversal",
			extra:     []tarEntrySpec{{tar.Header{Name: "../evil", Typeflag: tar.TypeReg}, []byte("x")}},
			wantInErr: "tidak aman",
		},
		{
			name: "alias_conflict_amixer",
			extra: []tarEntrySpec{{
				hdr:  tar.Header{Name: "./usr/bin/amixer", Typeflag: tar.TypeReg},
				body: []byte("conflicting-binary"),
			}},
			wantInErr: "konflik sumber komponen",
		},
		{
			name: "symlink_at_candidate_slot",
			edit: func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
				if name == "system/workdir/bin/amixer" {
					h.Typeflag = tar.TypeSymlink
					h.Linkname = "../../usr/bin/amixer"
					return true, h.Name, h, nil
				}
				return true, h.Name, h, body
			},
			wantInErr: "bukan berkas reguler",
		},
		{
			name: "mixed_root_layout",
			edit: func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
				if name == "bin" {
					h.Typeflag = tar.TypeSymlink
					h.Linkname = "usr/bin"
					return true, h.Name, h, nil
				}
				return true, h.Name, h, body
			},
			wantInErr: "campuran",
		},
		{
			name: "mixed_glibc_versions",
			extra: []tarEntrySpec{{
				hdr:  tar.Header{Name: "./usr/lib/libc-2.25.so", Typeflag: tar.TypeReg},
				body: []byte("fake-2.25"),
			}},
			wantInErr: "konflik versi glibc",
		},
		{
			name:      "xiaozhi_marker_S99xiaozhi",
			extra:     []tarEntrySpec{{tar.Header{Name: "./etc/init.d/S99xiaozhi", Typeflag: tar.TypeReg}, []byte("#!/bin/sh\n")}},
			wantInErr: "penanda Xiaozhi",
		},
		{
			name: "wrong_tone_digest",
			edit: func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
				if name == legacyTone {
					return true, h.Name, h, []byte("wrong-mp3")
				}
				return true, h.Name, h, body
			},
			wantInErr: "audio boot tidak sesuai",
		},
		{
			name: "non_arm_elf_amixer",
			edit: func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
				if name == "system/workdir/bin/amixer" {
					return true, h.Name, h, []byte("not-an-elf")
				}
				return true, h.Name, h, body
			},
			wantInErr: "bukan ELF valid",
		},
		{
			name: "corrupted_dhd_vermagic",
			edit: func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
				if name == "lib/modules/4.9.68/kernel/broadcom/wifi/dhd.ko" {
					mut := bytes.Replace(body, []byte("vermagic=4.9.y"), []byte("vermagic=6.12."), 1)
					return true, h.Name, h, mut
				}
				return true, h.Name, h, body
			},
			wantInErr: "vermagic",
		},
		{
			name: "ca_certs_private_key_rejected",
			edit: func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
				if name == "etc/ssl/certs/ca-certificates.crt" {
					return true, h.Name, h, append(append([]byte{}, body...), []byte("\n-----BEGIN PRIVATE KEY-----\n")...)
				}
				return true, h.Name, h, body
			},
			wantInErr: "ca-certificates.crt",
		},
		{
			name: "truncated_wifi_firmware_rejected",
			edit: func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
				if name == "etc/wifi/6355sd/fw_bcm43455c0_ag.bin" {
					return true, h.Name, h, []byte("tiny")
				}
				return true, h.Name, h, body
			},
			wantInErr: "fw_bcm43455c0_ag.bin",
		},
		{
			name: "corrupted_S10mdev_shebang_rejected",
			edit: func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
				if name == "etc/init.d/S10mdev" {
					return true, h.Name, h, []byte("invalid")
				}
				return true, h.Name, h, body
			},
			wantInErr: "S10mdev",
		},
	}

	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			data := rewriteTarGz(t, splitTar, tc.edit, tc.extra)
			if _, err := testMakeFromBytes(t, data); err == nil {
				t.Fatalf("expected rejection for %s, got nil", tc.name)
			} else if !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("negative %s: error %q missing %q", tc.name, err.Error(), tc.wantInErr)
			} else {
				t.Logf("%s -> %v", tc.name, err)
			}
		})
	}

	// 4. Negative: real GNU symbol version incompatibility (.gnu.version_r requires GLIBC_2.99 > libc-2.23.so).
	t.Run("unsatisfied_glibc_symbol_version", func(t *testing.T) {
		m, err := testMakeFromBytes(t, rewriteTarGz(t, splitTar, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		orig := append([]byte{}, m.files["usr/bin/amixer"]...)
		mut := bytes.Replace(orig, []byte("GLIBC_2.4\x00"), []byte("GLIBC_2.9\x00"), 1)
		if bytes.Equal(orig, mut) {
			t.Fatal("could not mutate GLIBC_2.4 string in amixer")
		}
		if obj, e := elf.NewFile(bytes.NewReader(mut)); e != nil {
			t.Fatalf("mutated ELF invalid: %v", e)
		} else if needs, _ := readELFVerNeeds(obj); len(needs["libc.so.6"]) == 0 {
			t.Fatal("verneed parsing returned empty")
		}
		m.files["usr/bin/amixer"] = mut
		if err := verifyAssembledImageABI(m, m.meta); err == nil || !strings.Contains(err.Error(), "GLIBC_2.9") {
			t.Fatalf("expected ABI/GLIBC mismatch rejection, got %v", err)
		} else {
			t.Logf("unsatisfied_glibc_symbol_version -> %v", err)
		}
	})
}

func TestRC6PinnedDigestsAliasesAndMergedFallback(t *testing.T) {
	splitDir := os.Getenv("CG_SPLIT")
	baseDir := os.Getenv("CG_BASE")
	if splitDir == "" || baseDir == "" || runtime.GOOS == "windows" {
		t.Skip("private lab fixture")
	}
	splitTar := filepath.Join(splitDir, system121)
	stockTar := filepath.Join(baseDir, system121)

	// 1. Verify alias table covers Wi-Fi/BT/S10mdev/mdev.conf/udhcpc X <-> usr/X.
	for _, tc := range []struct {
		dest string
		alt  string
	}{
		{"etc/wifi/6355sd/fw_bcm43455c0_ag.bin", "usr/etc/wifi/6355sd/fw_bcm43455c0_ag.bin"},
		{"etc/bluetooth/BCM4345C0.hcd", "usr/etc/bluetooth/BCM4345C0.hcd"},
		{"etc/init.d/S10mdev", "usr/etc/init.d/S10mdev"},
		{"etc/mdev.conf", "usr/etc/mdev.conf"},
		{"usr/share/udhcpc/default.script", "share/udhcpc/default.script"},
	} {
		cands := candidatePathsForDest(tc.dest)
		found := false
		for _, c := range cands {
			if c == tc.alt {
				found = true
			}
		}
		if !found {
			t.Fatalf("candidatePathsForDest(%q) = %v missing %q", tc.dest, cands, tc.alt)
		}
	}

	// 2. Positive: merged-usr with comment-only etc/fstab change falls back to universal and succeeds.
	cfgMerged := rewriteTarGz(t, stockTar, func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
		if name == "etc/fstab" {
			return true, h.Name, h, append(append([]byte{}, body...), []byte("\n# QA only\n")...)
		}
		return true, h.Name, h, body
	}, nil)
	if m, err := testMakeFromBytes(t, cfgMerged); err != nil {
		t.Fatalf("merged-usr etc/fstab comment variation rejected: %v", err)
	} else if m.meta == nil || m.meta.splitRoot || m.meta.glibcVer != "2.25" {
		t.Fatalf("unexpected meta for cfgmerged: %+v", m.meta)
	}

	// 3. Positive: valid Wi-Fi/BT blobs moved from etc/ to usr/etc/ resolve cleanly via X <-> usr/X.
	relocWifiBT := rewriteTarGz(t, splitTar, func(name string, h *tar.Header, body []byte) (bool, string, *tar.Header, []byte) {
		if name == "etc/wifi/6355sd/fw_bcm43455c0_ag.bin" || name == "etc/bluetooth/BCM4345C0.hcd" {
			return true, "./usr/" + name, h, body
		}
		return true, h.Name, h, body
	}, nil)
	if _, err := testMakeFromBytes(t, relocWifiBT); err != nil {
		t.Fatalf("relocated valid Wi-Fi/BT under usr/etc/ rejected: %v", err)
	}

	// 4. Negative: pinned opaque/script tampering, zeroed blobs, alias conflicts, symlink aliases, mixed rev.
	negs := []struct {
		name      string
		src       string
		edit      func(string, *tar.Header, []byte) (bool, string, *tar.Header, []byte)
		extra     []tarEntrySpec
		wantInErr string
	}{
		{
			name: "split_modified_S10mdev",
			src:  splitTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "etc/init.d/S10mdev" {
					return true, h.Name, h, append(append([]byte{}, b...), []byte("\n# extra\n")...)
				}
				return true, h.Name, h, b
			},
			wantInErr: "etc/init.d/S10mdev",
		},
		{
			name: "split_modified_mdev_conf",
			src:  splitTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "etc/mdev.conf" {
					return true, h.Name, h, append(append([]byte{}, b...), []byte("\nfoo root:root 666 @evil\n")...)
				}
				return true, h.Name, h, b
			},
			wantInErr: "etc/mdev.conf",
		},
		{
			name: "split_modified_udhcpc_script",
			src:  splitTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "usr/share/udhcpc/default.script" {
					return true, h.Name, h, append(append([]byte{}, b...), []byte("\n# extra\n")...)
				}
				return true, h.Name, h, b
			},
			wantInErr: "usr/share/udhcpc/default.script",
		},
		{
			name: "split_zeroed_wifi_ag_bin_same_size",
			src:  splitTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "etc/wifi/6355sd/fw_bcm43455c0_ag.bin" {
					return true, h.Name, h, make([]byte, len(b))
				}
				return true, h.Name, h, b
			},
			wantInErr: "fw_bcm43455c0_ag.bin",
		},
		{
			name: "split_zeroed_wifi_apsta_bin_same_size",
			src:  splitTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "etc/wifi/6355sd/fw_bcm43455c0_ag_apsta.bin" {
					return true, h.Name, h, make([]byte, len(b))
				}
				return true, h.Name, h, b
			},
			wantInErr: "fw_bcm43455c0_ag_apsta.bin",
		},
		{
			name: "split_zeroed_wifi_p2p_bin_same_size",
			src:  splitTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "etc/wifi/6355sd/fw_bcm43455c0_ag_p2p.bin" {
					return true, h.Name, h, make([]byte, len(b))
				}
				return true, h.Name, h, b
			},
			wantInErr: "fw_bcm43455c0_ag_p2p.bin",
		},
		{
			name: "split_zeroed_bt_hcd_same_size",
			src:  splitTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "etc/bluetooth/BCM4345C0.hcd" {
					return true, h.Name, h, make([]byte, len(b))
				}
				return true, h.Name, h, b
			},
			wantInErr: "BCM4345C0.hcd",
		},
		{
			name: "merged_modified_S10mdev_rejected",
			src:  stockTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "etc/init.d/S10mdev" {
					return true, h.Name, h, append(append([]byte{}, b...), []byte("\n# evil\n")...)
				}
				return true, h.Name, h, b
			},
			wantInErr: "etc/init.d/S10mdev",
		},
		{
			name: "merged_zeroed_wifi_ag_bin_rejected",
			src:  stockTar,
			edit: func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
				if n == "etc/wifi/6355sd/fw_bcm43455c0_ag.bin" {
					return true, h.Name, h, make([]byte, len(b))
				}
				return true, h.Name, h, b
			},
			wantInErr: "fw_bcm43455c0_ag.bin",
		},
		{
			name: "wifi_alias_conflict_etc_vs_usr_etc",
			src:  splitTar,
			extra: []tarEntrySpec{{
				hdr:  tar.Header{Name: "./usr/etc/wifi/6355sd/fw_bcm43455c0_ag.bin", Typeflag: tar.TypeReg},
				body: []byte("conflicting-wifi-blob"),
			}},
			wantInErr: "konflik sumber komponen",
		},
		{
			name: "bt_alias_conflict_etc_vs_usr_etc",
			src:  splitTar,
			extra: []tarEntrySpec{{
				hdr:  tar.Header{Name: "./usr/etc/bluetooth/BCM4345C0.hcd", Typeflag: tar.TypeReg},
				body: []byte("conflicting-bt-blob"),
			}},
			wantInErr: "konflik sumber komponen",
		},
		{
			name: "wifi_symlink_at_usr_etc_alias",
			src:  splitTar,
			extra: []tarEntrySpec{{
				hdr: tar.Header{Name: "./usr/etc/wifi/6355sd/fw_bcm43455c0_ag.bin", Typeflag: tar.TypeSymlink, Linkname: "/etc/wifi/6355sd/fw_bcm43455c0_ag.bin"},
			}},
			wantInErr: "bukan berkas reguler",
		},
		{
			name: "duplicate_entry_rejected",
			src:  splitTar,
			extra: []tarEntrySpec{{
				hdr:  tar.Header{Name: "./etc/fstab", Typeflag: tar.TypeReg},
				body: []byte("dup"),
			}},
			wantInErr: "tidak aman atau ganda",
		},
	}

	for _, tc := range negs {
		t.Run(tc.name, func(t *testing.T) {
			data := rewriteTarGz(t, tc.src, tc.edit, tc.extra)
			if _, err := testMakeFromBytes(t, data); err == nil {
				t.Fatalf("expected rejection for %s, got nil", tc.name)
			} else if !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("%s: error %q missing %q", tc.name, err.Error(), tc.wantInErr)
			} else {
				t.Logf("%s -> %v", tc.name, err)
			}
		})
	}

	// 5. Negative: mixed known merged-usr revision (1.2040.70 with wpa_cli from 1.2019.62) STILL rejected!
	t.Run("mixed_known_merged_revision_rejected", func(t *testing.T) {
		rev19 := os.Getenv("CG_STOCK_2019_TAR")
		var wpa19 []byte
		rewriteTarGz(t, rev19, func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
			if n == "usr/sbin/wpa_cli" {
				wpa19 = append([]byte{}, b...)
			}
			return false, n, h, nil
		}, nil)
		if len(wpa19) == 0 {
			t.Fatal("failed to extract wpa_cli from 1.2019.62")
		}
		mixed := rewriteTarGz(t, stockTar, func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
			if n == "usr/sbin/wpa_cli" {
				return true, h.Name, h, wpa19
			}
			return true, h.Name, h, b
		}, nil)
		if _, err := testMakeFromBytes(t, mixed); err == nil || !strings.Contains(err.Error(), "profil firmware campuran") {
			t.Fatalf("expected mixed known revision rejection, got %v", err)
		} else {
			t.Logf("mixed_known_merged_revision_rejected -> %v", err)
		}
	})
}

func TestSeparateOpenSSLNamespaces(t *testing.T) {
	dir := os.Getenv("CG_SPLIT")
	if dir == "" || runtime.GOOS == "windows" {
		t.Skip("private lab fixture")
	}
	src := filepath.Join(dir, system121)
	var extras []tarEntrySpec
	for _, n := range []string{"libssl.so.1.1", "libcrypto.so.1.1"} {
		extras = append(extras, tarEntrySpec{hdr: tar.Header{Name: "./system/workdir/lib/" + n, Typeflag: tar.TypeReg}, body: []byte("private-not-for-system")})
	}
	if _, err := testMakeFromBytes(t, rewriteTarGz(t, src, func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) { return true, h.Name, h, b }, extras)); err != nil {
		t.Fatal(err)
	}
	if _, err := testMakeFromBytes(t, rewriteTarGz(t, src, func(n string, h *tar.Header, b []byte) (bool, string, *tar.Header, []byte) {
		return n != "usr/lib/libcrypto.so.1.1", h.Name, h, b
	}, extras)); err == nil || !strings.Contains(err.Error(), "OpenSSL") {
		t.Fatalf("mixed TLS accepted or wrong failure: %v", err)
	}
}
