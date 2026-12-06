package jobs_test

import (
	"context"
	"testing"
	"time"

	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/jobs"
	"github.com/ozerozdas/bastion/internal/scanners"
	"github.com/ozerozdas/bastion/internal/sources"
	"github.com/ozerozdas/bastion/internal/store"
	"github.com/ozerozdas/bastion/internal/store/sqlcdb"
)

// recordListener keeps the scan ids a succeeded scan reports to the completion
// listener.
type recordListener struct {
	scanIDs chan int64
}

func (l *recordListener) ScanSucceeded(scanID, _ int64) {
	l.scanIDs <- scanID
}

// TestVerifyScanDoesNotNotify proves a fix plan verification's branch scan is
// kept out of the "new findings" alert: only a default-branch scan that
// succeeded reaches the completion listener (#207).
func TestVerifyScanDoesNotNotify(t *testing.T) {
	db := openTestDB(t)
	asset := createAsset(t, db, "path", "/tmp/verify-notify")
	_, sourcesByKind := pathSource()

	listener := &recordListener{scanIDs: make(chan int64, 4)}
	manager := newManager(t, jobs.Config{
		DB:          db,
		Sources:     sourcesByKind,
		Scanners:    []scanners.Scanner{&fakeScanner{name: "fake", kinds: []sources.TargetKind{sources.KindPath}}},
		Normalizers: map[string]findings.Normalizer{"fake": &fakeNormalizer{}},
		Concurrency: 1,
		Notify:      listener,
	})

	ctx := context.Background()
	defaultScan, err := manager.Enqueue(ctx, asset.ID, store.ScanTriggerCLI)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	waitForStatus(t, db, defaultScan, store.ScanStatusSucceeded)
	select {
	case got := <-listener.scanIDs:
		if got != defaultScan {
			t.Fatalf("notified scan = %d, want the default-branch scan %d", got, defaultScan)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("default-branch scan never notified")
	}

	verifyScan, err := manager.EnqueueRef(ctx, asset.ID, store.ScanTriggerVerify, "head-sha")
	if err != nil {
		t.Fatalf("EnqueueRef: %v", err)
	}
	row, err := sqlcdb.New(db).GetScan(ctx, verifyScan)
	if err != nil {
		t.Fatalf("GetScan(%d): %v", verifyScan, err)
	}
	if row.Trigger != store.ScanTriggerVerify || !row.RefOverride.Valid {
		t.Fatalf("verify scan = trigger %q ref_override %+v, want verify with a commit", row.Trigger, row.RefOverride)
	}
	waitForStatus(t, db, verifyScan, store.ScanStatusSucceeded)

	select {
	case got := <-listener.scanIDs:
		t.Fatalf("verify scan %d notified (got %d); a branch scan must not alert", verifyScan, got)
	case <-time.After(250 * time.Millisecond):
	}
}
