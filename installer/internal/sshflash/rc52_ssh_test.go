package sshflash

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestFreshExecCommandsStayBelowDropbearLimit proves using the actual embedded
// fresh121.json (263 symlinks) why sending linkScript as an SSH exec argument
// killed Dropbear 2024.86 (>9000 B MAX_CMD_LEN) and verifies every Fresh Install
// exec command in RC5.2 stays safely below MaxSSHExecBytes (4096 B).
func TestFreshExecCommandsStayBelowDropbearLimit(t *testing.T) {
	p, err := profile()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.L) != 263 {
		t.Fatalf("expected 263 symlinks in fresh121.json, got %d", len(p.L))
	}
	m := &image121{links: p.L}
	script := m.linkScript()
	if len(script) <= 9000 {
		t.Fatalf("expected actual 263-symlink script to exceed Dropbear 9000 B limit, got %d B", len(script))
	}

	execCmds := map[string]string{
		"prepareFreshScript": prepareFreshScript(74 << 20),
		"extractFreshExec":   extractFreshExec,
		"linkFreshExec":      linkFreshExec,
		"verifyFresh":        verifyFresh,
		"finalizeFreshExec":  finalizeFreshExec,
	}
	for name, cmd := range execCmds {
		if len(cmd) > MaxSSHExecBytes {
			t.Fatalf("%s length = %d B exceeds MaxSSHExecBytes (%d B)", name, len(cmd), MaxSSHExecBytes)
		}
		t.Logf("%-20s exec length = %d B (<= %d B)", name, len(cmd), MaxSSHExecBytes)
	}
	if !strings.Contains(linkFreshExec, "sh -se") {
		t.Fatalf("linkFreshExec must use fail-fast stdin shell (sh -se), got %q", linkFreshExec)
	}
}

// TestRunExecGuardsOversizedCommand ensures neither RunDetailed nor
// RunDetailedWithStdin ever transmits an exec string above MaxSSHExecBytes.
func TestRunExecGuardsOversizedCommand(t *testing.T) {
	c := &Client{}
	huge := strings.Repeat("a", MaxSSHExecBytes+1)
	if _, _, _, err := c.RunDetailed(huge); err == nil || !strings.Contains(err.Error(), "terlalu panjang") {
		t.Fatalf("RunDetailed did not reject oversized exec: %v", err)
	}
	if _, _, _, err := c.RunDetailedWithStdin(huge, strings.NewReader("echo hi\n")); err == nil || !strings.Contains(err.Error(), "terlalu panjang") {
		t.Fatalf("RunDetailedWithStdin did not reject oversized exec: %v", err)
	}
}

// TestStepWithStdinSends263SymlinksViaStdin verifies that stepWithStdin passes
// the tiny linkFreshExec command and pipes the full 263-symlink script on stdin,
// logging start/finish durations without leaking script content.
func TestStepWithStdinSends263SymlinksViaStdin(t *testing.T) {
	p, err := profile()
	if err != nil {
		t.Fatal(err)
	}
	m := &image121{links: p.L}
	script := m.linkScript()

	var gotCmd string
	var gotStdin string
	c := &Client{
		runStdinHook: func(cmd string, stdin []byte) ([]byte, []byte, int, error) {
			gotCmd = cmd
			gotStdin = string(stdin)
			return nil, nil, 0, nil
		},
	}
	var logs []string
	if _, err := c.stepWithStdin("tautkan symlink", linkFreshExec, strings.NewReader(script), func(msg string) {
		logs = append(logs, msg)
	}); err != nil {
		t.Fatal(err)
	}
	if gotCmd != linkFreshExec || len(gotCmd) > 64 {
		t.Fatalf("unexpected exec cmd: %q (len=%d)", gotCmd, len(gotCmd))
	}
	if gotStdin != script || strings.Count(gotStdin, "\n") != 263 {
		t.Fatalf("stdin did not carry all 263 symlink commands (lines=%d)", strings.Count(gotStdin, "\n"))
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "[STEP] tautkan symlink: mulai") || !strings.Contains(joined, "[STEP] tautkan symlink: selesai (") {
		t.Fatalf("missing stage logs: %s", joined)
	}
	if strings.Contains(joined, "ln -s") {
		t.Fatalf("stage log leaked symlink script content: %s", joined)
	}
}

// TestLinkScriptViaStdinFailFastActual263Symlinks executes the actual 263
// symlinks from fresh121.json through `sh -se` via stdin on Linux, verifying
// every symlink is created accurately and that `sh -se` fails fast on error.
func TestLinkScriptViaStdinFailFastActual263Symlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh -se symlink execution test runs on Linux/WSL")
	}
	p, err := profile()
	if err != nil {
		t.Fatal(err)
	}
	m := &image121{links: p.L}
	d := t.TempDir()
	for name := range p.L {
		dir := filepath.Join(d, filepath.FromSlash(path.Dir(name)))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command("sh", "-se")
	cmd.Dir = d
	cmd.Stdin = strings.NewReader(m.linkScript())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("actual 263-symlink stdin execution failed: %v: %s", err, string(out))
	}

	for name, wantTarget := range p.L {
		gotTarget, err := os.Readlink(filepath.Join(d, filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("missing symlink %s: %v", name, err)
		}
		if gotTarget != wantTarget {
			t.Fatalf("symlink %s -> %q, want %q", name, gotTarget, wantTarget)
		}
	}

	// Verify fail-fast: a failing line in the middle must abort immediately
	// before later lines run.
	failDir := t.TempDir()
	failCmd := exec.Command("sh", "-se")
	failCmd.Dir = failDir
	failCmd.Stdin = strings.NewReader("ln -s a first\nln -s nonexistent missing_dir/second\nln -s c third\n")
	if err := failCmd.Run(); err == nil {
		t.Fatal("sh -se did not fail on broken symlink parent directory")
	}
	if _, err := os.Lstat(filepath.Join(failDir, "third")); err == nil {
		t.Fatal("sh -se continued after failure instead of failing fast")
	}
}
