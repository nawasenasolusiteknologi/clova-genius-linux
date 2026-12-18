package sshflash

import (
	"os"
	"strings"
	"testing"
)

// The two refusals a field unit hit come from two detectors fed by the same
// artifact: the mtd1 archive a verified backup holds. select121(stock=true)
// decides whether Fresh Install may run, checkpoint121 decides whether Update
// Firmware may run. Both must read that archive and nothing else, so this test
// replays them against real archives and pins the expected verdict per unit.
//
// CG_AUDIT_TARS holds "label=path:stock,label=path:xz" entries, one per
// archive. Run it to see which unit the detectors accept, instead of trusting
// the mode names.
func TestAuditDetection121(t *testing.T) {
	spec := os.Getenv("CG_AUDIT_TARS")
	if spec == "" {
		t.Skip("set CG_AUDIT_TARS=label=path:stock,label=path:xz")
	}
	p, e := profile()
	if e != nil {
		t.Fatal(e)
	}
	want := p.sourcedPaths()
	for _, e := range strings.Split(spec, ",") {
		label, rest, _ := strings.Cut(e, "=")
		pth, kind, _ := strings.Cut(rest, ":")
		pth = strings.TrimSpace(pth)
		f, err := os.Open(pth)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		got, serr := readStock121(f, want)
		f.Close()
		rev := ""
		if serr == nil {
			rev, serr = detectRevision121(p, got)
		}
		_, cerr := checkpoint121(dirOf(pth))
		freshOK := serr == nil
		updateOK := cerr == nil
		wantFresh := kind == "stock"
		t.Logf("%-16s kind=%-5s FreshInstall=%-6v rev=%-10s UpdateFirmware=%-6v  selectErr=%q checkpointErr=%q",
			label, kind, freshOK, rev, updateOK, errStr(serr), errStr(cerr))
		if freshOK != wantFresh {
			t.Errorf("%s: Fresh Install accepted=%v, want %v (%v)", label, freshOK, wantFresh, serr)
		}
		if updateOK != (kind == "xz") {
			t.Errorf("%s: Update Firmware accepted=%v, want %v (%v)", label, updateOK, kind == "xz", cerr)
		}
	}
}

func errStr(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}

func dirOf(p string) string { return p[:strings.LastIndex(p, "/")] }
