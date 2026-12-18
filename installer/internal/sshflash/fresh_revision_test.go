package sshflash

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// twoRevisions is a miniature profile with two factory revisions. The real one
// has 129 device-sourced files; the rule under test does not depend on the size.
func twoRevisions() profile121 {
	return profile121{Rev: map[string]map[string]string{
		"1.2040.70": {
			"etc/one":       digest121([]byte("one-old")),
			"etc/two":       digest121([]byte("two-old")),
			"usr/bin/three": digest121([]byte("three-old")),
		},
		"1.2019.62": {
			"etc/one":       digest121([]byte("one-new")),
			"etc/two":       digest121([]byte("two-new")),
			"usr/bin/three": digest121([]byte("three-new")),
		},
	}}
}

func body(rev, name string) []byte {
	switch rev {
	case "1.2040.70":
		if name == "etc/one" {
			return []byte("one-old")
		}
		if name == "etc/two" {
			return []byte("two-old")
		}
		return []byte("three-old")
	default:
		if name == "etc/one" {
			return []byte("one-new")
		}
		if name == "etc/two" {
			return []byte("two-new")
		}
		return []byte("three-new")
	}
}

func files(rev string, names ...string) map[string][]byte {
	got := map[string][]byte{}
	for _, n := range names {
		got[n] = body(rev, n)
	}
	return got
}

// TestRevisionDetection121 pins the four answers the gate must give. A unit that
// matches one complete profile is accepted as that revision; a unit that mixes
// two revisions, carries a damaged file, or matches no profile at all is
// refused, each with its own message. Accepting the closest profile per file
// would let a half-overwritten partition pass as a genuine factory unit.
func TestRevisionDetection121(t *testing.T) {
	p := twoRevisions()
	all := []string{"etc/one", "etc/two", "usr/bin/three"}

	for _, want := range []string{"1.2040.70", "1.2019.62"} {
		rev, e := detectRevision121(p, files(want, all...))
		if e != nil || rev != want {
			t.Fatalf("complete %s profile: rev=%q err=%v", want, rev, e)
		}
		t.Logf("complete %-10s -> accepted as %s", want, rev)
	}

	mixed := files("1.2019.62", all...)
	mixed["etc/one"] = body("1.2040.70", "etc/one")
	if _, e := detectRevision121(p, mixed); e == nil || !strings.Contains(e.Error(), "campuran") {
		t.Fatalf("mixed revision accepted: %v", e)
	} else {
		t.Logf("mixed revisions    -> %v", e)
	}

	damaged := files("1.2019.62", all...)
	damaged["etc/two"] = []byte("corrupt")
	if _, e := detectRevision121(p, damaged); e == nil || !strings.Contains(e.Error(), "tidak cocok") {
		t.Fatalf("damaged file accepted: %v", e)
	} else {
		t.Logf("damaged file       -> %v", e)
	}

	unknown := map[string][]byte{"etc/one": []byte("x"), "etc/two": []byte("y"), "usr/bin/three": []byte("z")}
	if _, e := detectRevision121(p, unknown); e == nil || !strings.Contains(e.Error(), "tidak dikenali") {
		t.Fatalf("unknown revision accepted: %v", e)
	} else {
		t.Logf("unknown revision   -> %v", e)
	}
}

// TestStockRevisionGate121 drives the same rule through the archive reader, so a
// change to the tar handling cannot silently drop the per-revision check.
func TestStockRevisionGate121(t *testing.T) {
	p := twoRevisions()
	layout := []tarMember{{"bin", nil, "usr/bin"}, {"lib", nil, "usr/lib"}, {"sbin", nil, "usr/sbin"}}
	sourced := []string{"etc/one", "etc/two", "usr/bin/three"}
	want := map[string]bool{}
	for _, n := range sourced {
		want[n] = true
	}
	build := func(pick func(string) []byte) []byte {
		ms := append([]tarMember{}, layout...)
		for _, n := range sourced {
			ms = append(ms, tarMember{n, pick(n), ""})
		}
		return tar121(t, ms)
	}
	got, e := readStock121(bytes.NewReader(build(func(n string) []byte { return body("1.2019.62", n) })), want)
	if e != nil {
		t.Fatal(e)
	}
	if rev, e := detectRevision121(p, got); e != nil || rev != "1.2019.62" {
		t.Fatalf("rev=%q err=%v", rev, e)
	}
	got, e = readStock121(bytes.NewReader(build(func(n string) []byte {
		if n == "etc/two" {
			return body("1.2040.70", n)
		}
		return body("1.2019.62", n)
	})), want)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := detectRevision121(p, got); e == nil || !strings.Contains(e.Error(), "campuran") {
		t.Fatalf("mixed archive accepted: %v", e)
	}
	// A Xiaozhi marker still wins over the revision check.
	ms := append([]tarMember{}, layout...)
	ms = append(ms, tarMember{"etc/one", body("1.2019.62", "etc/one"), ""}, tarMember{"etc/xiaozhi", []byte("m"), ""})
	if _, e := readStock121(bytes.NewReader(tar121(t, ms)), want); e == nil || e.Error() != "Xiaozhi sudah terpasang. Gunakan Update Firmware" {
		t.Fatalf("marker archive: %v", e)
	}
}

// TestRevisionProfilesCoverSourced121 keeps the embedded revision profiles in
// step with the profile itself: each revision must list exactly the files the
// profile takes from the device, no more and no fewer. A revision that covered
// only a subset would let a unit match it by accident.
func TestRevisionProfilesCoverSourced121(t *testing.T) {
	p, e := profile()
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Rev) < 2 {
		t.Fatalf("expected at least two factory revisions, got %d", len(p.Rev))
	}
	sourced := map[string]bool{}
	for _, t := range p.F {
		if t.S != "" {
			sourced[t.S] = true
		}
	}
	for rev, digests := range p.Rev {
		for n := range sourced {
			if _, ok := digests[n]; !ok {
				t.Fatalf("revision %s does not cover %s", rev, n)
			}
		}
		if len(digests) != len(sourced) {
			t.Fatalf("revision %s lists %d digests for %d sourced files", rev, len(digests), len(sourced))
		}
		for n, h := range digests {
			if len(h) != 64 {
				t.Fatalf("revision %s: %s has a malformed digest", rev, n)
			}
		}
		// Every digest that the profile pins per device path must belong to the
		// revision it is listed under, so the two cannot drift apart.
		for _, rec := range p.F {
			if rec.S == "" || rec.H == "" {
				continue
			}
			if rev == "1.2040.70" && rec.H != digests[rec.S] {
				t.Fatalf("profile digest for %s is not the 1.2040.70 digest", rec.S)
			}
		}
		t.Logf("revision %-10s covers %d sourced files", rev, len(digests))
	}
}

// TestFreshInstallBackups121 runs the whole offline Fresh Install build against
// every factory backup the lab holds, one per revision, and reports which
// revision each one was accepted as. CG_REV_TARS holds "revision=path" entries
// separated by ":", so the same test covers the two 1.2040.70 units and the
// 1.2019.62 unit without naming any of them in the repository.
func TestFreshInstallBackups121(t *testing.T) {
	spec := os.Getenv("CG_REV_TARS")
	if spec == "" {
		t.Skip("set CG_REV_TARS=revision=path[:revision=path...]")
	}
	fw := os.Getenv("CG_FW")
	decode := func(b []byte) ([]byte, error) {
		v, e := os.ReadFile(os.Getenv("CG_WAV"))
		if e != nil {
			return nil, e
		}
		return wav121(v)
	}
	seen := map[string]bool{}
	for _, entry := range strings.Split(spec, ":") {
		want, path, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("bad CG_REV_TARS entry %q", entry)
		}
		dir := t.TempDir()
		src, e := os.Open(path)
		if e != nil {
			t.Fatal(e)
		}
		dst, e := os.Create(dir + "/" + system121)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = dst.ReadFrom(src); e != nil {
			t.Fatal(e)
		}
		dst.Close()
		src.Close()
		m, e := make121(fw, dir, UserConfig{WiFiSSID: "lab-offline"}, decode)
		if e != nil {
			t.Errorf("%s (%s): Fresh Install refused: %v", want, path, e)
			continue
		}
		seen[want] = true
		t.Logf("%-10s accepted, detected revision %s, %d files, client %s",
			want, m.rev, len(m.files), digest121(m.files["usr/local/bin/clova-xiaozhi-v2"]))
		if m.rev != want {
			t.Errorf("%s: detected %s", path, m.rev)
		}
	}
	for _, rev := range []string{"1.2040.70", "1.2019.62"} {
		if !seen[rev] {
			t.Errorf("no backup accepted as revision %s", rev)
		}
	}
}
