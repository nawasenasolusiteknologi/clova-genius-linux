package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The staging folder keeps the CLI exe beside the package folder rather than
// inside it, and users often extract the ZIP into a folder and run the exe from
// the parent. Both must resolve to the directory that actually holds firmware/,
// or the flow dies with a confusing "file rootfs tidak ditemukan".
func TestPackageRootFindsFirmwareBesideOrBelow(t *testing.T) {
	root := t.TempDir()

	if got := packageRoot(root); got != "" {
		t.Fatalf("packageRoot(dir without firmware)=%q want empty", got)
	}

	pkg := filepath.Join(root, "Clova-Xiaozhi-v1.2.1-Windows-x64")
	if err := os.MkdirAll(filepath.Join(pkg, "firmware"), 0o755); err != nil {
		t.Fatal(err)
	}

	if got := packageRoot(root); got != pkg {
		t.Fatalf("packageRoot(parent)=%q want %q", got, pkg)
	}
	if got := packageRoot(pkg); got != pkg {
		t.Fatalf("packageRoot(package)=%q want %q", got, pkg)
	}
}
