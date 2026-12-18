package edition

import (
	"strings"
	"testing"
)

func TestEditionNameMatchesPackage(t *testing.T) {
	if !strings.Contains(Name, "Universal RC6.1 LAB") {
		t.Fatalf("display name does not name this release: %q", Name)
	}
	if !strings.Contains(Name, Version) {
		t.Fatalf("display name %q does not carry version %q", Name, Version)
	}
	for _, old := range []string{"RC1", "RC2", "RC3", "RC4", "RC5 ", "RC5)", "RC5.1", "RC5.2", "RC5.3", "RC5.4 ", "RC5.4)"} {
		if strings.Contains(Name, old) {
			t.Fatalf("display name still claims %q: %q", old, Name)
		}
	}
	if !strings.Contains(Name, "kandidat uji") {
		t.Fatalf("untested candidate is not labelled as one: %q", Name)
	}
}
