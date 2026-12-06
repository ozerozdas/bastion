package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// TestMigration15KeepsScansAndAcceptsVerify applies 00015 over a v14 database that already has a
// scan and its scanner run, and checks the rebuild keeps them and accepts the
// verify trigger.
func TestMigration15KeepsScansAndAcceptsVerify(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "bastion.db")
	db, err := sql.Open(Driver, dataSourceName(path))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = db.Close() }()

	provider, err := newProvider(db)
	if err != nil {
		t.Fatalf("newProvider: %v", err)
	}
	if _, err := provider.UpTo(ctx, 14); err != nil {
		t.Fatalf("UpTo(14): %v", err)
	}

	if _, err := db.ExecContext(ctx, `INSERT INTO assets (kind, display_name, ref, metadata_json, created_at) VALUES ('path', 'x', '/x', '{}', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scans (asset_id, status, "trigger") VALUES (1, 'succeeded', 'cli')`); err != nil {
		t.Fatalf("insert scan: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scanner_runs (scan_id, scanner) VALUES (1, 'trivy')`); err != nil {
		t.Fatalf("insert scanner run: %v", err)
	}

	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("Up: %v", err)
	}

	var scans, runs int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans`).Scan(&scans); err != nil {
		t.Fatalf("count scans: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scanner_runs`).Scan(&runs); err != nil {
		t.Fatalf("count scanner runs: %v", err)
	}
	if scans != 1 || runs != 1 {
		t.Fatalf("scans/scanner_runs = %d/%d, want 1/1 (no cascade)", scans, runs)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scans (asset_id, status, "trigger", ref_override) VALUES (1, 'queued', 'verify', 'abc')`); err != nil {
		t.Fatalf("insert verify scan: %v", err)
	}
}
