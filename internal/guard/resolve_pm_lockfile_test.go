package guard

import (
	"reflect"
	"strings"
	"testing"
)

// TestResolvePMEmptyLockfileIsIncomplete: a lockfile that parses but pins
// nothing cannot vouch for a manifest that names dependencies.
func TestResolvePMEmptyLockfileIsIncomplete(t *testing.T) {
	lockfiles := []struct {
		pm      string
		name    string
		content string
	}{
		{"pnpm", "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages: {}\n"},
		{"yarn", "yarn.lock", "# yarn lockfile v1\n"},
		{"bun", "bun.lock", `{"packages":{}}`},
	}
	for _, tc := range lockfiles {
		t.Run(tc.pm, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "package.json", `{"dependencies":{"direct":"2.0.0"}}`)
			writeFile(t, dir, tc.name, tc.content)

			got := Resolve(tc.pm, dir, []string{"install"})
			want := []PkgSpec{{Ecosystem: EcosystemNPM, Name: "direct", Version: "2.0.0"}}
			if !reflect.DeepEqual(got.Specs, want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, want)
			}
			if !got.Incomplete || len(got.Unresolved) != 1 {
				t.Fatalf("resolution = %+v, want incomplete with one reason", got)
			}
			if !strings.Contains(got.Unresolved[0], "pins no packages") {
				t.Fatalf("reason = %q, want it to name the empty pin set", got.Unresolved[0])
			}
		})
	}
}
