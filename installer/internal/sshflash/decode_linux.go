//go:build linux

package sshflash

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"github.com/hajimehoshi/go-mp3"
)

// decode121 decodes the unit's own boot MP3 to processed PCM with a pure-Go
// MP3 decoder, replacing the Windows PowerShell/MediaFoundation path. The
// output contract is identical: 48 kHz stereo PCM16 through processPCM121.
func decode121(mp3data []byte) ([]byte, error) {
	dec, err := mp3.NewDecoder(bytes.NewReader(mp3data))
	if err != nil {
		return nil, fmt.Errorf("decode MP3 bunyi boot gagal: %w", err)
	}
	pcm, err := io.ReadAll(dec)
	if err != nil {
		return nil, fmt.Errorf("decode MP3 bunyi boot gagal: %w", err)
	}
	// go-mp3 always yields signed 16-bit little-endian stereo samples.
	pcm, err = resampleStereo16(pcm, dec.SampleRate(), 48000)
	if err != nil {
		return nil, err
	}
	return processPCM121(pcm)
}

// resampleStereo16 linearly resamples interleaved stereo PCM16. The boot
// sound is a short chime; linear interpolation is inaudibly different here
// and keeps the port dependency-free beyond the MP3 decoder itself.
func resampleStereo16(pcm []byte, fromRate, toRate int) ([]byte, error) {
	if fromRate <= 0 || toRate <= 0 {
		return nil, fmt.Errorf("sample rate audio tidak valid: %d", fromRate)
	}
	if len(pcm)%4 != 0 {
		return nil, fmt.Errorf("PCM hasil decode tidak sejajar stereo 16-bit")
	}
	if fromRate == toRate {
		return pcm, nil
	}
	le := binary.LittleEndian
	frames := len(pcm) / 4
	outFrames := int(math.Round(float64(frames) * float64(toRate) / float64(fromRate)))
	out := make([]byte, outFrames*4)
	sample := func(frame, ch int) float64 {
		if frame >= frames {
			frame = frames - 1
		}
		return float64(int16(le.Uint16(pcm[frame*4+ch*2:])))
	}
	for i := 0; i < outFrames; i++ {
		pos := float64(i) * float64(fromRate) / float64(toRate)
		base := int(pos)
		frac := pos - float64(base)
		for ch := 0; ch < 2; ch++ {
			v := sample(base, ch)*(1-frac) + sample(base+1, ch)*frac
			x := int(math.Round(v))
			if x > 32767 {
				x = 32767
			}
			if x < -32768 {
				x = -32768
			}
			le.PutUint16(out[i*4+ch*2:], uint16(int16(x)))
		}
	}
	return out, nil
}
