package trivy

import (
	"errors"
	"strings"
	"testing"
)

func TestScanErrorNamesLoadedPacks(t *testing.T) {
	base := errors.New("init Rego scanner: load checks: could not find schema")
	err := scanError(base, []checkPack{{name: "alpha"}, {name: "beta"}})

	if !errors.Is(err, base) {
		t.Fatalf("wrapped error does not unwrap to the scan error: %v", err)
	}
	msg := err.Error()
	for _, part := range []string{`"alpha"`, `"beta"`, "may be at fault", base.Error()} {
		if !strings.Contains(msg, part) {
			t.Errorf("error %q does not contain %q", msg, part)
		}
	}
}

func TestScanErrorWithoutPacks(t *testing.T) {
	base := errors.New("boom")
	err := scanError(base, nil)

	if !errors.Is(err, base) {
		t.Fatalf("wrapped error does not unwrap to the scan error: %v", err)
	}
	if strings.Contains(err.Error(), "rule pack") {
		t.Errorf("error without packs mentions rule packs: %v", err)
	}
}
