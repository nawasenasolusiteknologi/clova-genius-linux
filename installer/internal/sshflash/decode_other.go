//go:build !windows && !linux

package sshflash

import "fmt"

func decode121(mp3 []byte) ([]byte, error) {
	return nil, fmt.Errorf("decode MP3 bunyi boot hanya tersedia di Windows dan Linux")
}
