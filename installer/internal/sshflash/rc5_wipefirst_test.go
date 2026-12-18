package sshflash

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// RC5 replaces RC4's dual-tree UBIFS staging with selective wipe-first (proven
// on v1.0/v1.1) while preserving root symlinks and boot mountpoints, keeping
// the payload-derived space gate, per-stage logging, and adding SSH keepalive.

func TestPrepareFreshWipeFirstSelective(t *testing.T) {
	// Floor must stay at 40960 KB minimum.
	small := prepareFreshScript(1024)
	if !strings.Contains(small, `awk '{print $4}')" -gt 40960`) {
		t.Fatalf("space gate below floor: %s", small)
	}
	if !strings.Contains(small, `awk '{print $2}')" -gt 40960`) {
		t.Fatalf("pre-wipe capacity gate below floor: %s", small)
	}

	s := prepareFreshScript(74 << 20)
	// 74 MiB payload -> 65024 KB gate both before (total capacity) and after (free space).
	if !strings.Contains(s, `awk '{print $2}')" -gt 65024`) {
		t.Fatalf("pre-wipe capacity gate did not scale with 74 MiB payload: %s", s)
	}
	if !strings.Contains(s, `awk '{print $4}')" -gt 65024`) {
		t.Fatalf("post-wipe free-space gate did not scale with 74 MiB payload: %s", s)
	}

	// Must NEVER wipe /mnt/sys/* blindly (would destroy bin/lib/sbin/dev/proc/sys/tmp).
	if strings.Contains(s, "rm -rf /mnt/sys/*") || strings.Contains(s, "rm -rf *") {
		t.Fatalf("blind wildcard wipe found in prepareFreshScript: %s", s)
	}
	// Must NOT recreate dual-tree staging (.cg-new).
	if strings.Contains(s, "mkdir -m 700 .cg-new") {
		t.Fatalf("dual-tree staging directory still created: %s", s)
	}

	// Factory guards & total capacity check must happen BEFORE the selective rm -rf.
	wipeIdx := strings.Index(s, "rm -rf /mnt/sys/root /mnt/sys/var /mnt/sys/opt /mnt/sys/etc /mnt/sys/usr")
	if wipeIdx < 0 {
		t.Fatalf("selective wipe command missing: %s", s)
	}
	for _, guard := range []string{
		`for p in etc usr opt var root; do test -d "$p"; test ! -L "$p"; done`,
		`for p in bin lib sbin; do test "$(readlink "$p")" = "usr/$p"; done`,
		`for p in dev proc sys tmp run; do test -d "$p"; test ! -L "$p"; done`,
		`test ! -e etc/clova-release`,
		`test ! -e usr/local/bin/clova-xiaozhi-v2`,
		`awk '{print $2}')" -gt 65024`,
	} {
		i := strings.Index(s, guard)
		if i < 0 || i > wipeIdx {
			t.Fatalf("pre-wipe guard %q missing or placed after wipe", guard)
		}
	}

	// Post-wipe checks must happen AFTER the selective rm -rf.
	after := s[wipeIdx:]
	for _, post := range []string{
		`sync`,
		`for p in bin lib sbin; do test "$(readlink "$p")" = "usr/$p"; done`,
		`for p in dev proc sys tmp run; do test -d "$p"; test ! -L "$p"; done`,
		`awk '{print $4}')" -gt 65024`,
	} {
		if !strings.Contains(after, post) {
			t.Fatalf("post-wipe check %q missing", post)
		}
	}
}

func TestVerifyFreshChecksSystemAndRootLayout(t *testing.T) {
	for _, req := range []string{
		`cd /mnt/sys`,
		`sha256sum -c .hashes >/dev/null`,
		`test -x usr/bin/busybox`,
		`test -x etc/init.d/S99xiaozhi`,
		`test -x usr/local/bin/clova-xiaozhi-v2`,
		`test -L usr/sbin/init`,
		`test -L usr/bin/sh`,
		`for p in bin lib sbin; do test "$(readlink "$p")" = "usr/$p"; done`,
		`for p in dev proc sys tmp run; do test -d "$p"; test ! -L "$p"; done`,
		`rm -f .hashes`,
		`sync`,
	} {
		if !strings.Contains(verifyFresh, req) {
			t.Fatalf("verifyFresh missing %q", req)
		}
	}
	if strings.Contains(verifyFresh, ".cg-new") || strings.Contains(verifyFresh, ".cg-old") {
		t.Fatalf("verifyFresh still references dual-tree staging: %s", verifyFresh)
	}
}

func TestPayloadCountsClientAndHashes(t *testing.T) {
	m := &image121{files: map[string][]byte{}, modes: map[string]int64{}}
	var want int64
	for _, n := range []string{"usr/bin/busybox", "usr/local/bin/clova-xiaozhi-v2", "opt/mww/lib/libc.so.6"} {
		b := make([]byte, 4096)
		m.add(n, b, 0755)
		want += int64(len(b)) + 1024 + int64(len(n)) + 67
	}
	if got := m.payload(); got != want {
		t.Fatalf("payload = %d, want %d", got, want)
	}
	if m.payload() <= 3*4096 {
		t.Fatal("payload ignores per-member overhead")
	}
}

func TestStepReportsDurationAndKeepsSecretsOut(t *testing.T) {
	const secret = "wifi-password-xyz"
	c := &Client{runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
		return nil, nil, 0, nil
	}}
	var lines []string
	logFn := func(m string) { lines = append(lines, m) }

	cmd := "set -e; cat > /mnt/sys/etc/xiaozhi/wpa_clova.conf <<'EOF'\npsk=\"" + secret + "\"\nEOF"
	if _, err := c.step("siapkan & kosongkan mtd1", cmd, logFn); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "[STEP] siapkan & kosongkan mtd1: mulai") {
		t.Fatalf("no start line: %s", joined)
	}
	if !strings.Contains(joined, "selesai (") || !strings.Contains(joined, " s)") {
		t.Fatalf("no duration: %s", joined)
	}
	if strings.Contains(joined, secret) || strings.Contains(joined, "wpa_clova") {
		t.Fatalf("stage log leaked the command: %s", joined)
	}
}

func TestStepReportsFailure(t *testing.T) {
	c := &Client{runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
		return nil, nil, 1, &fakeExitError{}
	}}
	var lines []string
	_, err := c.step("verifikasi sistem", "false", func(m string) { lines = append(lines, m) })
	if err == nil {
		t.Fatal("step did not report a failure")
	}
	if !strings.Contains(strings.Join(lines, "\n"), "[STEP] verifikasi sistem: GAGAL setelah ") {
		t.Fatalf("failure not logged with a duration: %v", lines)
	}
}

func TestClientKeepaliveTicksAndStopsCleanly(t *testing.T) {
	var count int32
	c := &Client{
		keepaliveHook: func() error {
			atomic.AddInt32(&count, 1)
			return nil
		},
	}
	c.startKeepalive(10 * time.Millisecond)
	time.Sleep(45 * time.Millisecond)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// Second Close must be idempotent and never panic.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	got := atomic.LoadInt32(&count)
	if got < 2 {
		t.Fatalf("expected at least 2 keepalive ticks, got %d", got)
	}
	time.Sleep(35 * time.Millisecond)
	if after := atomic.LoadInt32(&count); after > got+1 {
		t.Fatalf("keepalive did not stop after Close: before=%d after=%d", got, after)
	}
}

type fakeExitError struct{}

func (fakeExitError) Error() string { return "exit status 1" }

func TestRestoreOriginalWorksAfterInterruptedWipe(t *testing.T) {
	// Verify RestoreOriginalFirmware never requires /mnt/sys to hold an intact
	// factory tree: it only checks local SHA256SUMS.txt and /dev/mtd2ro
	// identity, then clears /mnt/sys/* plus leftover RC4/RC5 dotfiles before
	// streaming the complete factory archive back.
	dir := t.TempDir()
	// Build a minimal valid gzipped tar and a 1 MiB identity dump with evidence.
	tarData := tar121(t, []tarMember{{"etc/os-release", []byte("ID=clova\n"), ""}})
	mtd2 := make([]byte, 1048576)
	copy(mtd2, []byte("dev_serial_num=TESTUNIT\n"))
	if err := os.WriteFile(filepath.Join(dir, system121), tarData, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mtd2-ecc.bin"), mtd2, 0600); err != nil {
		t.Fatal(err)
	}
	sums := digest121(tarData) + "  " + system121 + "\n" + digest121(mtd2) + "  mtd2-ecc.bin\n"
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.txt"), []byte(sums), 0600); err != nil {
		t.Fatal(err)
	}

	var cmds []string
	c := &Client{
		runDetailedHook: func(cmd string) ([]byte, []byte, int, error) {
			cmds = append(cmds, cmd)
			if strings.Contains(cmd, "dump-ecc /dev/mtd2ro") {
				return mtd2, nil, 0, nil
			}
			return nil, nil, 0, nil
		},
	}
	// RestoreOriginalFirmware will reach streamTarGzToMountedSys where sshClient
	// is nil, proving every pre-stream gate and the wipe script ran without
	// probing /mnt/sys contents.
	err := c.RestoreOriginalFirmware(dir, nil, nil)
	if err == nil {
		t.Fatal("expected nil sshClient error at stream step")
	}
	var wipeCmd string
	for _, cmd := range cmds {
		if strings.Contains(cmd, "mount -t ubifs /dev/ubi0_0 /mnt/sys") {
			wipeCmd = cmd
			break
		}
	}
	if wipeCmd == "" {
		t.Fatalf("restore did not reach mtd1 mount/wipe step; err=%v cmds=%d", err, len(cmds))
	}
	if !strings.Contains(wipeCmd, "rm -rf /mnt/sys/* /mnt/sys/.cg-new /mnt/sys/.cg-old /mnt/sys/.hashes") {
		t.Fatalf("restore wipe script does not clean all leftover RC4/RC5 files: %s", wipeCmd)
	}
	for _, forbidden := range []string{"test -d", "readlink", "etc/clova-release"} {
		if strings.Contains(wipeCmd, forbidden) {
			t.Fatalf("restore wipe script must not require an intact /mnt/sys (%q found): %s", forbidden, wipeCmd)
		}
	}
}
