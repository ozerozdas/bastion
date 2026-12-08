package guard

import (
	"os"
	"strings"
	"testing"
)

// TestResolveManagedScriptShortcut: `pnpm dev`, `yarn tsc` and `bun dev` run a
// package.json script, and `bun <file>` runs a local file. Both are local
// commands, not an unknown subcommand that may fetch a package.
func TestResolveManagedScriptShortcut(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"scripts":{"dev":"vite","tsc":"tsc","build":"vite build"}}`)
	writeFile(t, dir, "run.ts", "console.log('hi')")
	nested := dir + "/nested"
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, nested, "package.json", `{"scripts":{"dev":"vite"}}`)

	proceed := []struct {
		pm   string
		args []string
	}{
		{"pnpm", []string{"dev"}},
		{"pnpm", []string{"tsc", "--noEmit"}},
		{"yarn", []string{"dev"}},
		{"bun", []string{"dev"}},
		{"bun", []string{"run.ts"}},
		{"bun", []string{"./run.ts"}},
		{"pnpm", []string{"--dir", nested, "dev"}},
		{"pnpm", []string{"-C", "nested", "dev"}},
		{"yarn", []string{"--cwd", "nested", "dev"}},
		{"bun", []string{"--cwd", "nested", "dev"}},
	}
	for _, tc := range proceed {
		t.Run(tc.pm+" "+strings.Join(tc.args, " "), func(t *testing.T) {
			got := Resolve(tc.pm, dir, tc.args)
			if got.Incomplete || len(got.Specs) != 0 || len(got.Unresolved) != 0 {
				t.Fatalf("Resolve(%s, %v) = %+v, want nothing to check", tc.pm, tc.args, got)
			}
		})
	}

	incomplete := []struct {
		pm   string
		args []string
	}{
		{"pnpm", []string{"frobnicate"}},
		{"yarn", []string{"frobnicate"}},
		{"bun", []string{"frobnicate"}},
		{"bun", []string{"missing.ts"}},
		{"yarn", []string{"run.ts"}}, // yarn does not execute a file token
	}
	for _, tc := range incomplete {
		got := Resolve(tc.pm, dir, tc.args)
		if !got.Incomplete || len(got.Unresolved) == 0 || len(got.Specs) != 0 {
			t.Fatalf("Resolve(%s, %v) = %+v, want an incomplete resolution", tc.pm, tc.args, got)
		}
	}
}
