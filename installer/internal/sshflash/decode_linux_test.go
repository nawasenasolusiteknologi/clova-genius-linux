//go:build linux

package sshflash

import (
	"os"
	"testing"
)

// Synthetic MP3 fixtures are generated at test time from the environment
// when present; the resample/process contract is tested unconditionally.
func TestResampleAndProcessPCM(t *testing.T) {
	// 3.8s of 44.1kHz stereo PCM16 with a loud constant signal.
	frames := 44100 * 38 / 10
	pcm := make([]byte, frames*4)
	for i := 0; i < frames; i++ {
		pcm[i*4] = 0x00
		pcm[i*4+1] = 0x40 // 16384
		pcm[i*4+2] = 0x00
		pcm[i*4+3] = 0x40
	}
	out, err := resampleStereo16(pcm, 44100, 48000)
	if err != nil {
		t.Fatal(err)
	}
	processed, err := processPCM121(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(processed) != 708936 {
		t.Fatalf("processed len = %d, want 708936", len(processed))
	}
}

func TestDecode121SyntheticMP3(t *testing.T) {
	for _, path := range []string{"/tmp/tone48.mp3", "/tmp/tone44.mp3"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Skipf("fixture %s tidak ada", path)
		}
		out, err := decode121(data)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(out) != 708936 {
			t.Fatalf("%s: len = %d, want 708936", path, len(out))
		}
	}
}
