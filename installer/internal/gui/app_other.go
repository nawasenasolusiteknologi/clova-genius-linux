//go:build !windows

package gui

import "fmt"

func RunGUI(baseDir string) error {
	return fmt.Errorf("GUI hanya ada di Windows; di Linux gunakan mode CLI: -cli -action detect|test-ramboot|backup|fresh-dryrun")
}
