package sshflash

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReject121(t *testing.T) {
	if _, e := assemble121([]byte("unknown"), nil); e == nil {
		t.Fatal("unknown client accepted")
	}
	if _, e := checkpoint121(t.TempDir()); e == nil {
		t.Fatal("missing checkpoint accepted")
	}
}
func TestLocalTier4(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("CLOVA_FIXTURES") == "" {
		t.Skip("requires local offline fixtures")
	}
	read := func(n string) []byte {
		b, e := os.ReadFile(filepath.Join(os.Getenv("CLOVA_FIXTURES"), n))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	d := read("client-v1.2.1.delta")
	r := read("clova-release")
	for _, name := range []string{"v11", "v12"} {
		old := read(name)
		b, e := assemble121(old, d)
		if e != nil {
			t.Fatal(name, e)
		}
		d[17] ^= 1
		if _, e = assemble121(old, d); e == nil {
			t.Fatal("corruption accepted")
		}
		d[17] ^= 1
		for _, mode := range []string{"ok", "bad", "rollback"} {
			root := t.TempDir()
			for _, p := range []string{"usr/local/bin", "etc", ".update121"} {
				if e := os.MkdirAll(filepath.Join(root, p), 0700); e != nil {
					t.Fatal(e)
				}
			}
			write := func(p string, v []byte) {
				if e := os.WriteFile(filepath.Join(root, p), v, 0600); e != nil {
					t.Fatal(e)
				}
			}
			live := "usr/local/bin/clova-xiaozhi-v2"
			write(live, old)
			write("etc/clova-release", []byte("old"))
			write(".update121/client", b)
			write(".update121/release", r)
			script := strings.ReplaceAll(fmt.Sprintf(commit121, targetSHA, releaseSHA), "/mnt/sys", root)
			script = strings.ReplaceAll(script, "\nsync\n", "\n")
			if mode == "bad" {
				write(".update121/client", []byte("broken"))
			}
			if mode == "rollback" {
				script = strings.Replace(script, "if ! mv -f .update121/release etc/clova-release", "if ! false", 1)
			}
			out, err := exec.Command("sh", "-c", script).CombinedOutput()
			if (err == nil) != (mode == "ok") {
				t.Fatal(mode, err, string(out))
			}
			result, _ := os.ReadFile(filepath.Join(root, live))
			meta, _ := os.ReadFile(filepath.Join(root, "etc/clova-release"))
			if mode == "ok" {
				if digest121(result) != targetSHA || digest121(meta) != releaseSHA {
					t.Fatal("target mismatch")
				}
			} else if digest121(result) != digest121(old) || string(meta) != "old" {
				t.Fatal("rollback failed")
			}
			t.Log(name, mode, "PASS")
		}
	}
}
