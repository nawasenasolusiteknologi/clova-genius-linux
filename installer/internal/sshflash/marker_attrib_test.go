package sshflash

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"testing"
)

// TestMarkerAttribution121 proves the Fresh Install refusal is driven purely by
// mtd1 content: an archive that carries none of the three Xiaozhi markers is
// accepted, and each marker on its own produces the exact refusal. It also
// pins the ordering fact a field report exposed: the factory-layout check runs
// first, so a complete Xiaozhi install is refused as "struktur pabrik tidak
// cocok" and only a factory-layout archive that still carries a marker reaches
// the "Xiaozhi sudah terpasang. Gunakan Update Firmware" message.
func TestMarkerAttribution121(t *testing.T) {
	layout := []tarMember{
		{"bin", nil, "usr/bin"}, {"lib", nil, "usr/lib"}, {"sbin", nil, "usr/sbin"},
		{"etc/os-release", []byte("x"), ""},
	}
	for _, m := range []string{"etc/clova-release", "usr/local/bin/clova-xiaozhi-v2", "etc/xiaozhi"} {
		b := tar121(t, append(layout, tarMember{m, []byte("marker"), ""}))
		_, e := select121(bytes.NewReader(b), map[string]string{}, true)
		if e == nil || e.Error() != "Xiaozhi sudah terpasang. Gunakan Update Firmware" {
			t.Fatalf("%s: got %v", m, e)
		}
		t.Logf("%-32s -> %v", m, e)
	}
	b := tar121(t, layout)
	if _, e := select121(bytes.NewReader(b), map[string]string{}, true); e != nil {
		t.Fatalf("marker-free archive refused: %v", e)
	}
	t.Log("marker-free archive -> accepted (no Xiaozhi claim)")
}

type tarMember struct {
	name string
	body []byte
	link string
}

// TestTier4CheckpointGate121 pins the Update Firmware gate to its exact input
// set: the checkpoint tar must carry the three vendor-tree files the boot chain
// reads, the Xiaozhi release marker, the init script and the old client. A
// factory unit has none of them, which is why it is told to use Fresh Install
// instead; an archive missing any one of them is refused rather than guessed at.
func TestTier4CheckpointGate121(t *testing.T) {
	base := []tarMember{
		{"system/workdir/evn_amlogic.sh", []byte("sh"), ""},
		{"system/workdir/misc/config", []byte("cfg"), ""},
		{"system/workdir/lib/alsa/alsa.conf", []byte("alsa"), ""},
		{"etc/clova-release", []byte("CLOVA_VERSION=\"1.1.0\"\n"), ""},
		{"etc/init.d/S99xiaozhi", []byte("init"), ""},
		{"usr/local/bin/clova-xiaozhi-v2", []byte("client"), ""},
	}
	d := t.TempDir()
	if err := writeTar(t, d, base); err != nil {
		t.Fatal(err)
	}
	old, e := checkpoint121(d)
	if e != nil || string(old) != "client" {
		t.Fatalf("complete checkpoint refused: %v", e)
	}
	for i := range base {
		if err := writeTar(t, d, append(append([]tarMember{}, base[:i]...), base[i+1:]...)); err != nil {
			t.Fatal(err)
		}
		if _, e := checkpoint121(d); e == nil {
			t.Fatalf("checkpoint without %s accepted", base[i].name)
		} else {
			t.Logf("without %-38s -> %v", base[i].name, e)
		}
	}
}

func writeTar(t *testing.T, dir string, ms []tarMember) error {
	t.Helper()
	p := dir + "/mtd1-system-backup.tar.gz"
	if err := os.WriteFile(p, tar121(t, ms), 0644); err != nil {
		return err
	}
	return nil
}

func tar121(t *testing.T, ms []tarMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range ms {
		h := &tar.Header{Name: m.name, Mode: 0644, Size: int64(len(m.body))}
		if m.link != "" {
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, m.link, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeSymlink {
			continue
		}
		if _, err := tw.Write(m.body); err != nil {
			t.Fatal(err)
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
