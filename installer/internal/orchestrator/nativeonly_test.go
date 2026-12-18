package orchestrator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The v1.2.1 requirement is a native installer: SSH runs in-process via
// golang.org/x/crypto/ssh, with no external ssh.exe/scp.exe/plink dependency.
// This test fails if anyone reintroduces one.
func TestInstallerDoesNotShellOutToExternalSSHOrSCP(t *testing.T) {
	banned := []string{"ssh.exe", "scp.exe", "plink", "pscp", "sshpass", "winscp"}
	err := filepath.WalkDir("..", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(src))
		for _, b := range banned {
			if strings.Contains(lower, b) {
				t.Errorf("%s references banned external tool %q; SSH must stay native", path, b)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking installer sources: %v", err)
	}
}
