package guard

import (
	"strings"
	"testing"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

func TestDecide(t *testing.T) {
	match := []malwaredb.Match{{ID: "MAL-2026-0001", Summary: "Malicious code in left-pad"}}

	tests := []struct {
		name        string
		input       PolicyInput
		wantProceed bool
		wantBlocked bool
		wantReason  string
	}{
		{
			name:        "clean",
			input:       PolicyInput{Checked: true, Checks: 1},
			wantProceed: true,
			wantReason:  "clean",
		},
		{
			name:        "match blocks",
			input:       PolicyInput{Matches: match, Checked: true, Checks: 1},
			wantBlocked: true,
			wantReason:  "match",
		},
		{
			name:        "an unpinned match blocks and says so",
			input:       PolicyInput{Matches: []malwaredb.Match{{ID: "MAL-2026-0001", Unpinned: true}}, Checked: true, Checks: 1},
			wantBlocked: true,
			wantReason:  "without a pinned version",
		},
		{
			name:        "match blocks on a stale index",
			input:       PolicyInput{Matches: match, Checked: true, Stale: true, Checks: 1},
			wantBlocked: true,
			wantReason:  "match",
		},
		{
			name:        "match blocks without a usable index",
			input:       PolicyInput{Matches: match, Checks: 1},
			wantBlocked: true,
			wantReason:  "match",
		},
		{
			name:        "no-guard overrides a match",
			input:       PolicyInput{Matches: match, Checked: true, Checks: 1, NoGuard: true},
			wantProceed: true,
			wantReason:  "no-guard",
		},
		{
			name:        "nothing to check proceeds under strict",
			input:       PolicyInput{Strict: true, CI: true},
			wantProceed: true,
			wantReason:  "nothing to check",
		},
		{
			name:        "an incomplete resolution proceeds interactively",
			input:       PolicyInput{Incomplete: true},
			wantProceed: true,
			wantReason:  "incomplete",
		},
		{
			name:        "an incomplete resolution blocks under strict",
			input:       PolicyInput{Incomplete: true, Strict: true},
			wantBlocked: true,
			wantReason:  "incomplete",
		},
		{
			name:        "an incomplete resolution blocks in CI",
			input:       PolicyInput{Incomplete: true, CI: true},
			wantBlocked: true,
			wantReason:  "incomplete",
		},
		{
			name:        "missing index proceeds interactively",
			input:       PolicyInput{Checks: 1},
			wantProceed: true,
			wantReason:  "could not check",
		},
		{
			name:        "missing index blocks under strict",
			input:       PolicyInput{Checks: 1, Strict: true},
			wantBlocked: true,
			wantReason:  "fail closed",
		},
		{
			name:        "missing index blocks in CI",
			input:       PolicyInput{Checks: 1, CI: true},
			wantBlocked: true,
			wantReason:  "fail closed",
		},
		{
			name:        "an explicit --strict=false opts out of the CI default",
			input:       PolicyInput{Checks: 1, CI: true, NoStrict: true},
			wantProceed: true,
			wantReason:  "could not check",
		},
		{
			name:        "--strict=false still blocks a match in CI",
			input:       PolicyInput{Matches: match, Checks: 1, CI: true, NoStrict: true},
			wantBlocked: true,
			wantReason:  "match",
		},
		{
			name:        "--strict=false downgrades an incomplete resolution in CI",
			input:       PolicyInput{Incomplete: true, CI: true, NoStrict: true},
			wantProceed: true,
			wantReason:  "incomplete",
		},
		{
			name:        "stale index proceeds interactively",
			input:       PolicyInput{Checks: 1, Checked: true, Stale: true},
			wantProceed: true,
			wantReason:  "stale",
		},
		{
			name:        "stale index blocks under strict",
			input:       PolicyInput{Checks: 1, Checked: true, Stale: true, Strict: true},
			wantBlocked: true,
			wantReason:  "stale",
		},
		{
			name:        "stale index blocks in CI",
			input:       PolicyInput{Checks: 1, Checked: true, Stale: true, CI: true},
			wantBlocked: true,
			wantReason:  "stale",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.input)
			if got.Proceed != tc.wantProceed {
				t.Fatalf("Proceed = %v, want %v (reason %q)", got.Proceed, tc.wantProceed, got.Reason)
			}
			if got.Blocked != tc.wantBlocked {
				t.Fatalf("Blocked = %v, want %v (reason %q)", got.Blocked, tc.wantBlocked, got.Reason)
			}
			if tc.wantProceed && tc.wantBlocked {
				t.Fatal("test case asks for both proceed and blocked")
			}
			if !strings.Contains(got.Reason, tc.wantReason) {
				t.Fatalf("Reason = %q, want it to contain %q", got.Reason, tc.wantReason)
			}
			if got.Checked != tc.input.Checked {
				t.Fatalf("Checked = %v, want %v", got.Checked, tc.input.Checked)
			}
			if got.Stale != tc.input.Stale {
				t.Fatalf("Stale = %v, want %v", got.Stale, tc.input.Stale)
			}
			if len(tc.input.Matches) != 0 && len(got.Matches) != len(tc.input.Matches) {
				t.Fatalf("Matches = %+v, want the input's matches", got.Matches)
			}
		})
	}
}
