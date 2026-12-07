package guard

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// TestExtensionEcosystemsMatchDataset pins the constants to the values the
// OSSF records carry. The index is keyed on the record string, so a Trivy-style
// "vscode" name would silently never match in production.
func TestExtensionEcosystemsMatchDataset(t *testing.T) {
	if EcosystemVSCode != "VSCode" {
		t.Fatalf("EcosystemVSCode = %q, want the dataset's %q", EcosystemVSCode, "VSCode")
	}
	if EcosystemOpenVSX != "VSCode:https://open-vsx.org" {
		t.Fatalf("EcosystemOpenVSX = %q, want the dataset's %q", EcosystemOpenVSX, "VSCode:https://open-vsx.org")
	}
}

// fakeMatcher answers from a map keyed by "ecosystem|name|version" and records
// every lookup, so a test can prove which ecosystems were queried.
type fakeMatcher struct {
	hits    map[string][]malwaredb.Match
	checked bool
	err     error
	calls   []string
}

func (f *fakeMatcher) MatchPackage(_ context.Context, ecosystem, name, version string) ([]malwaredb.Match, bool, error) {
	f.calls = append(f.calls, ecosystem+"|"+name+"|"+version)
	if f.err != nil {
		return nil, false, f.err
	}
	return f.hits[ecosystem+"|"+name+"|"+version], f.checked, nil
}

func TestMatchInventoryChecksExtensionsAgainstBothEcosystems(t *testing.T) {
	matcher := &fakeMatcher{
		checked: true,
		hits: map[string][]malwaredb.Match{
			"VSCode|evil.publisher|2.0.0":                      {{ID: "MAL-2026-0003", Summary: "Marketplace"}},
			"VSCode:https://open-vsx.org|evil.publisher|2.0.0": {{ID: "MAL-2026-0004", Summary: "Open VSX"}},
		},
	}

	records, err := MatchInventory(context.Background(), matcher, []InventoryEntry{
		{Kind: KindExtension, Source: "ext", Ecosystem: EcosystemVSCode, Name: "evil.publisher", Version: "2.0.0"},
		{Kind: KindExtension, Source: "ext", Ecosystem: EcosystemVSCode, Name: "clean.ext", Version: "1.0.0"},
	})
	if err != nil {
		t.Fatalf("MatchInventory: %v", err)
	}

	if want := []string{
		"VSCode|evil.publisher|2.0.0",
		"VSCode:https://open-vsx.org|evil.publisher|2.0.0",
		"VSCode|clean.ext|1.0.0",
		"VSCode:https://open-vsx.org|clean.ext|1.0.0",
	}; !reflect.DeepEqual(matcher.calls, want) {
		t.Fatalf("calls = %v, want %v", matcher.calls, want)
	}

	if len(records) != 2 {
		t.Fatalf("records = %+v, want two", records)
	}
	if !records[0].Checked || len(records[0].Matches) != 2 {
		t.Fatalf("record = %+v, want both ecosystem matches", records[0])
	}
	if records[0].Matches[0].ID != "MAL-2026-0003" || records[0].Matches[1].ID != "MAL-2026-0004" {
		t.Fatalf("matches = %+v, want them sorted by id", records[0].Matches)
	}
	if !records[1].Checked || len(records[1].Matches) != 0 {
		t.Fatalf("record = %+v, want a checked clean entry", records[1])
	}
}

func TestMatchInventoryDeduplicatesMatches(t *testing.T) {
	matcher := &fakeMatcher{
		checked: true,
		hits: map[string][]malwaredb.Match{
			"VSCode|ext|1.0.0":                      {{ID: "MAL-2026-0001", Summary: "one"}},
			"VSCode:https://open-vsx.org|ext|1.0.0": {{ID: "MAL-2026-0001", Summary: "one"}},
		},
	}

	records, err := MatchInventory(context.Background(), matcher, []InventoryEntry{
		{Kind: KindExtension, Ecosystem: EcosystemVSCode, Name: "ext", Version: "1.0.0"},
	})
	if err != nil {
		t.Fatalf("MatchInventory: %v", err)
	}
	if len(records) != 1 || len(records[0].Matches) != 1 {
		t.Fatalf("records = %+v, want one advisory once", records)
	}
}

func TestMatchInventoryLeavesUnresolvedEntriesUnchecked(t *testing.T) {
	matcher := &fakeMatcher{checked: true}
	records, err := MatchInventory(context.Background(), matcher, []InventoryEntry{
		{Kind: KindMCP, Source: "mcp.json", Name: "local-tool", Unresolved: "unsupported command: /usr/local/bin/tool"},
	})
	if err != nil {
		t.Fatalf("MatchInventory: %v", err)
	}
	if len(matcher.calls) != 0 {
		t.Fatalf("calls = %v, want no lookup for an unresolved entry", matcher.calls)
	}
	if records[0].Checked || records[0].Unresolved == "" {
		t.Fatalf("record = %+v, want unchecked and unresolved", records[0])
	}
}

func TestMatchInventoryUncheckedIndexStaysVisible(t *testing.T) {
	matcher := &fakeMatcher{checked: false}
	records, err := MatchInventory(context.Background(), matcher, []InventoryEntry{
		{Kind: KindMCP, Ecosystem: EcosystemNPM, Name: "pkg", Version: "1.0.0"},
	})
	if err != nil {
		t.Fatalf("MatchInventory: %v", err)
	}
	if records[0].Checked {
		t.Fatalf("record = %+v, want checked=false when the index is unavailable", records[0])
	}
}

func TestMatchInventoryPropagatesErrors(t *testing.T) {
	boom := errors.New("boom")
	matcher := &fakeMatcher{err: boom}
	if _, err := MatchInventory(context.Background(), matcher, []InventoryEntry{
		{Kind: KindMCP, Ecosystem: EcosystemNPM, Name: "pkg"},
	}); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
}

func TestMatchInventoryStopsOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	matcher := &fakeMatcher{checked: true}
	if _, err := MatchInventory(ctx, matcher, []InventoryEntry{
		{Kind: KindMCP, Ecosystem: EcosystemNPM, Name: "pkg"},
	}); err == nil {
		t.Fatal("MatchInventory accepted a cancelled context")
	}
}
