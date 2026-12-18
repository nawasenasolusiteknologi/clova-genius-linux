package sshflash

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUpdatePreflight121(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("offline shell simulation")
	}
	for _, tc := range []struct{ name, code string }{
		{"normal", ""}, {"wrapped", ""}, {"limit", "SPACE"}, {"missing", "FILE"}, {"link", "LINK"}, {"stale", "STALE"}, {"bad-hash", "HASH"}, {"invalid", "DF"}, {"df", "DF"}, {"attach", "ATTACH"}, {"mount", "MOUNT"}, {"larger", "SPACE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			must := func(e error) {
				if e != nil {
					t.Fatal(e)
				}
			}
			for _, p := range []string{"usr/local/bin", "etc"} {
				must(os.MkdirAll(filepath.Join(root, p), 0700))
			}
			old := []byte("client")
			live := filepath.Join(root, "usr/local/bin/clova-xiaozhi-v2")
			must(os.WriteFile(live, old, 0600))
			rel := filepath.Join(root, "etc/clova-release")
			hash := digest121(old)
			size := 10944664
			df := "echo 'vol 30000 13615 16385 45% /mnt/sys'"
			switch tc.name {
			case "limit":
				df = "echo 'vol 30000 13616 16384 45% /mnt/sys'"
			case "larger":
				size = 15 << 20
			case "wrapped":
				df = "echo vol; echo '30000 13615 16385 45% /mnt/sys'"
			case "df":
				df = "return 1"
			case "invalid":
				df = "echo 'vol 30000 10000 xx 45% /mnt/sys'"
			case "bad-hash":
				hash = digest121(nil)
			case "link":
				must(os.Symlink("other", rel))
			case "stale":
				must(os.Mkdir(filepath.Join(root, ".update121"), 0700))
			}
			if tc.name != "missing" && tc.name != "link" {
				must(os.WriteFile(rel, old, 0600))
			}
			script := updatePreflight121(hash, size, 256)
			if len(script) > MaxSSHExecBytes {
				t.Fatal("exec budget")
			}
			prefix := `umount(){ :; }; ubidetach(){ :; }
ubiattach(){ echo 'available 0 LEBs'; test "$MODE" != attach; }
mount(){ test "$MODE" != mount; }
df(){ ` + df + `; }
`
			cmd := exec.Command("sh", "-c", prefix+strings.ReplaceAll(script, "/mnt/sys", "."))
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "MODE="+tc.name)
			out, e := cmd.CombinedOutput()
			if (e == nil) != (tc.code == "") || (tc.code != "" && !strings.Contains(string(out), "UPDATE-"+tc.code+" ")) {
				t.Fatalf("%v %s", e, out)
			}
			_, err := os.Stat(filepath.Join(root, ".update121"))
			if (err == nil) != (tc.code == "" || tc.name == "stale") {
				t.Fatal("unexpected staging state")
			}
			b, err := os.ReadFile(live)
			must(err)
			if digest121(b) != digest121(old) {
				t.Fatal("changed live client")
			}
		})
	}
}
