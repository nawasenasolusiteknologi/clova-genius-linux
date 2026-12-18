//go:build windows

package sshflash

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

//go:embed decode.ps1
var decodeScript string

// decode121 decodes the unit's own boot MP3 to processed PCM via the
// Windows MediaFoundation codec, as upstream RC6.1 does.
func decode121(mp3 []byte) ([]byte, error) {
	d, e := os.MkdirTemp("", "cg121-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(d)
	for n, b := range map[string][]byte{"tone.mp3": mp3, "tone.wav": nil} {
		if e = os.WriteFile(filepath.Join(d, n), b, 0600); e != nil {
			return nil, e
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", decodeScript)
	cmd.Dir = d
	if e = cmd.Run(); e != nil {
		return nil, fmt.Errorf("codec MP3 Windows gagal. Periksa Media Feature Pack sebelum mencoba lagi")
	}
	b, e := os.ReadFile(filepath.Join(d, "tone.wav"))
	if e != nil {
		return nil, e
	}
	return wav121(b)
}
