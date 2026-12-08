package trivy

import (
	"runtime/debug"
	"testing"
)

// TestVersionMatchesGoMod keeps Version in step with the Trivy module this
// binary is built against, so a dependency bump that forgets the constant
// fails here instead of mislabelling scans in `bastion doctor`.
func TestVersionMatchesGoMod(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build info in this test binary")
	}
	for _, dep := range info.Deps {
		if dep.Path != "github.com/aquasecurity/trivy" {
			continue
		}
		version := dep.Version
		if dep.Replace != nil {
			version = dep.Replace.Version
		}
		if version != "v"+Version {
			t.Fatalf("Version = %q, but go.mod pins github.com/aquasecurity/trivy %s", Version, version)
		}
		return
	}
	t.Fatal("github.com/aquasecurity/trivy is not in the build info")
}
