package gui

import (
	"clova-xiaozhi-installer/internal/orchestrator"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportPrivate(t *testing.T) {
	d := t.TempDir()
	r := openReport(d)
	secret := "SECRET_VALUE password=guess SSID=X key=ABC 192.0.2.1 02:00:00:00:00:01 C:\\Users\\example 123456"
	r.start(orchestrator.ModeUpdateKeepConfig)
	r.event("[USB] " + secret)
	r.progress("Backup "+secret, 77)
	r.event("[AKTIVASI] " + secret)
	r.event("ERROR: " + secret + "\n[FAKE]")
	r.done(errors.New(secret + " UPDATE-SPACE Tersedia 9216 KiB pada mtd1. Perlu lebih dari 16384 KiB."))
	r.close()
	r = openReport(d)
	r.done(context.Canceled)
	r.done(nil)
	r.close()
	b, e := os.ReadFile(filepath.Join(d, "log.txt"))
	if e != nil {
		t.Fatal(e)
	}
	s := string(b)
	for _, word := range strings.Fields(secret + " FAKE") {
		if strings.Contains(s, word) {
			t.Fatal("raw input leaked")
		}
	}
	for _, want := range []string{"Update Firmware", "Backup 77%", "UPDATE-SPACE tersedia=9216 KiB batas=16384 KiB", "BATAL", "SELESAI OK"} {
		if !strings.Contains(s, want) {
			t.Fatal(want)
		}
	}
	if strings.Count(s, "SESI ") != 2 {
		t.Fatal("lost history")
	}
}
func TestReportFallback(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	n := filepath.Join(a, "log.txt")
	if e := os.WriteFile(n, []byte("unrelated"), 0600); e != nil {
		t.Fatal(e)
	}
	r := openReport(a, b)
	defer r.close()
	if !strings.Contains(r.hint(), filepath.Join(b, "log.txt")) {
		t.Fatal("fallback missing")
	}
	if s, _ := os.ReadFile(n); string(s) != "unrelated" {
		t.Fatal("overwrote another file")
	}
	u := openReport(a)
	u.done(errors.New("x"))
	if u.f != nil {
		t.Fatal("foreign file opened")
	}
}
func TestReportRotate(t *testing.T) {
	d := t.TempDir()
	n := filepath.Join(d, "log.txt")
	if e := os.WriteFile(n, []byte(banner+strings.Repeat("x", 524288)), 0600); e != nil {
		t.Fatal(e)
	}
	r := openReport(d)
	r.close()
	m, _ := filepath.Glob(filepath.Join(d, "log-*.txt"))
	if len(m) != 1 {
		t.Fatal("rotation")
	}
}
func TestReportCodes(t *testing.T) {
	for _, c := range strings.Fields("DF FILE LINK SPACE MOUNT ATTACH DIR CD STALE HASH STAGE") {
		if reason("SSH UPDATE-"+c+" secret") != "UPDATE-"+c {
			t.Fatal(c)
		}
	}
}
