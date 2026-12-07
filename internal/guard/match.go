package guard

import (
	"context"
	"sort"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// Matcher is the read-only index lookup the inventory needs. It is satisfied
// by *malwaredb.Service; tests inject a fake so no index is built.
type Matcher interface {
	MatchPackage(ctx context.Context, ecosystem, name, version string) ([]malwaredb.Match, bool, error)
}

// MatchInventory matches every resolved entry against the malware index. An
// entry stays unchecked when it has no exact package (an unresolved MCP
// server) or the index is unavailable; an extension is checked against both
// the Marketplace and Open VSX ecosystems the dataset files extensions under.
//
// The result keeps the entries' order, and each entry's matches are sorted by
// advisory id so the report is stable.
func MatchInventory(ctx context.Context, matcher Matcher, entries []InventoryEntry) ([]InventoryRecord, error) {
	records := make([]InventoryRecord, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		record := InventoryRecord{
			Kind:       entry.Kind,
			Editor:     entry.Editor,
			Source:     entry.Source,
			Name:       entry.Name,
			Version:    entry.Version,
			Ecosystem:  entry.Ecosystem,
			Enabled:    entry.Enabled,
			Unresolved: entry.Unresolved,
		}
		if entry.Unresolved != "" || entry.Ecosystem == "" || entry.Name == "" {
			records = append(records, record)
			continue
		}

		ecosystems := []string{entry.Ecosystem}
		if entry.Kind == KindExtension {
			ecosystems = []string{EcosystemVSCode, EcosystemOpenVSX}
		}

		seen := make(map[string]struct{}, 1)
		for _, ecosystem := range ecosystems {
			matches, checked, err := matcher.MatchPackage(ctx, ecosystem, entry.Name, entry.Version)
			if err != nil {
				return nil, err
			}
			record.Checked = record.Checked || checked
			for _, match := range matches {
				if _, duplicate := seen[match.ID]; duplicate {
					continue
				}
				seen[match.ID] = struct{}{}
				record.Matches = append(record.Matches, match)
			}
		}
		sort.Slice(record.Matches, func(i, j int) bool {
			return record.Matches[i].ID < record.Matches[j].ID
		})
		records = append(records, record)
	}
	return records, nil
}
