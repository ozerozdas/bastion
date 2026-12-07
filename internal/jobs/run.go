package jobs

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/scanners"
	"github.com/ozerozdas/bastion/internal/sources"
	"github.com/ozerozdas/bastion/internal/store"
	"github.com/ozerozdas/bastion/internal/store/sqlcdb"
)

// run executes one scan: resolve, fetch, scan, merge and persist. Every exit
// path ends in exactly one final status, so no scan can be left running.
func (m *Manager) run(job *scanJob) {
	ctx := job.ctx
	res := store.ScanResult{ScannerRuns: []store.ScannerRun{}}

	// A scan canceled while queued must not appear as running.
	if ctx.Err() != nil {
		m.finish(job, res, "", store.ScanStatusCanceled, "")
		return
	}

	startedAt := time.Now().UTC().Format(time.RFC3339)
	if err := m.queries.MarkScanRunning(ctx, sqlcdb.MarkScanRunningParams{
		StartedAt: sql.NullString{String: startedAt, Valid: true},
		ID:        job.scanID,
	}); err != nil {
		// A scan canceled at this instant never became running; canceling it
		// from here keeps the final status truthful.
		m.finishAfterError(ctx, job, res, "", fmt.Errorf("mark scan running: %w", err))
		return
	}

	m.progress(job, StageResolve, "")
	target, targetRef, err := m.resolve(ctx, job.asset)
	if err != nil {
		m.finishAfterError(ctx, job, res, targetRef, fmt.Errorf("resolve target: %w", err))
		return
	}

	m.progress(job, StageFetch, "")
	src, ok := m.sources[target.Kind]
	if !ok {
		m.finish(job, res, targetRef, store.ScanStatusFailed,
			fmt.Sprintf("no source for target kind %q", target.Kind))
		return
	}
	ws, err := src.Fetch(ctx, target)
	if err != nil {
		m.finishAfterError(ctx, job, res, targetRef, fmt.Errorf("fetch %s: %w", target.Ref, err))
		return
	}
	if ws == nil {
		m.finish(job, res, targetRef, store.ScanStatusFailed, "source returned no workspace")
		return
	}

	failures := m.collect(ctx, job, ws, target, &res)

	// The workspace is removed before the result is persisted: once a caller
	// sees the final status, nothing this scan created is still on disk.
	if err := ws.Close(); err != nil {
		slog.Warn("jobs: remove workspace", "scan_id", job.scanID, "error", err)
	}

	switch {
	case ctx.Err() != nil:
		m.finish(job, res, targetRef, store.ScanStatusCanceled, "")
	case len(failures) > 0:
		m.finish(job, res, targetRef, store.ScanStatusFailed,
			fmt.Sprintf("scanner failed: %s", strings.Join(failures, ", ")))
	default:
		m.finish(job, res, targetRef, store.ScanStatusSucceeded, "")
	}
}

// collect runs every scanner that supports the target kind, normalizes and
// merges the output, and returns the names of scanners that failed. A failing
// scanner never discards another scanner's findings.
func (m *Manager) collect(ctx context.Context, job *scanJob, ws *sources.Workspace, target sources.Target, res *store.ScanResult) []string {
	asset := findings.Asset{
		ID:          job.asset.ID,
		Kind:        findings.AssetKind(job.asset.Kind),
		DisplayName: job.asset.DisplayName,
		Ref:         target.Ref,
	}

	var failures []string
	var osFamily, osName string
	for _, sc := range m.scanners {
		if !sc.Supports(target.Kind) {
			continue
		}
		if ctx.Err() != nil {
			break
		}

		run := store.ScannerRun{
			Scanner:        sc.Name(),
			ScannerVersion: sc.Version(),
			Status:         "succeeded",
		}
		release, err := m.acquireScanner(ctx, sc)
		if err != nil {
			// Canceled while waiting for a serialized scanner: the scanner
			// never ran, but the run is part of the scan's history.
			run.Status = "canceled"
			run.Error = err.Error()
			res.ScannerRuns = append(res.ScannerRuns, run)
			break
		}

		m.progress(job, StageScan, sc.Name())
		start := time.Now()
		// The options copy is per scanner: Progress publishes the stage the
		// adapter is waiting on as an ordinary progress event for this scan.
		scanOpts := m.options
		scanOpts.Progress = func(stage string) {
			m.progress(job, stage, sc.Name())
		}
		fs, pkgs, imageSource, warnings, scanErr := m.runScanner(ctx, job, sc, ws, scanOpts, asset)
		duration := time.Since(start).Milliseconds()
		run.DurationMS = &duration
		release()

		switch {
		case scanErr != nil && ctx.Err() != nil:
			run.Status = "canceled"
			run.Error = scanErr.Error()
		case scanErr != nil:
			run.Status = "failed"
			run.Error = scanErr.Error()
			failures = append(failures, sc.Name())
		default:
			res.Findings = append(res.Findings, fs...)
			res.Packages = append(res.Packages, pkgs...)
			// Partial coverage is a warning, not a failure: the scanner's
			// findings are real, it just could not cover everything.
			run.Warning = strings.Join(warnings, "; ")
			if imageSource.OSFamily != "" {
				osFamily, osName = imageSource.OSFamily, imageSource.OSName
			}
			if imageSource.URL != "" {
				// The image declares its source repository; persistence links
				// it unless a manual link already exists.
				res.ImageSource = store.ImageSource{
					URL:      imageSource.URL,
					Revision: imageSource.Revision,
				}
			}
		}
		res.ScannerRuns = append(res.ScannerRuns, run)
	}

	// OSV and the local malware index match the inventory the scanners
	// produced, not the workspace, so they run once over the merged packages.
	// A failure is recorded and logged but never added to failures: advisories
	// are an enrichment, and a network error must not fail a scan whose
	// findings are complete.
	m.enrichAdvisories(ctx, job, asset, res, m.advisories)
	m.enrichAdvisories(ctx, job, asset, res, m.malwareIndex)

	// The outdated lookup reads the same inventory and is opt-in (#38). Like
	// the advisory lookup it is an enrichment: partial coverage is a warning
	// on its scanner run, and a failure never fails the scan.
	m.enrichOutdated(ctx, job, asset, res)
	m.enrichEOL(ctx, job, asset, osFamily, osName, res)

	// One finding per fingerprint per scan (PROJECT_SPEC.md §5), in a stable
	// order so persistence and golden output do not depend on scanner order.
	res.Findings = findings.Merge(res.Findings)
	// Reachability is a property of the merged finding, so it is classified
	// after the merge: the surviving finding carries one answer.
	m.enrichReachability(ctx, job, ws, res)
	findings.SortFindings(res.Findings)
	findings.SortPackages(res.Packages)
	return failures
}

// enrichAdvisories runs one advisory matcher over the scan's package
// inventory. An opt-in matcher that is off is skipped without a scanner run.
// A failure is recorded in scanner_runs and logged, never added to failures.
func (m *Manager) enrichAdvisories(ctx context.Context, job *scanJob, asset findings.Asset, res *store.ScanResult, matcher AdvisoryMatcher) {
	if matcher == nil || !matcherEnabled(matcher) || len(res.Packages) == 0 || ctx.Err() != nil {
		return
	}

	m.progress(job, StageScan, matcher.Name())
	run := store.ScannerRun{
		Scanner:        matcher.Name(),
		ScannerVersion: matcher.Version(),
		Status:         "succeeded",
	}
	start := time.Now()
	fs, err := matcher.Match(ctx, res.Packages, asset)
	duration := time.Since(start).Milliseconds()
	run.DurationMS = &duration
	switch {
	case err != nil && ctx.Err() != nil:
		run.Status = "canceled"
		run.Error = err.Error()
	case err != nil:
		slog.Warn("jobs: advisory lookup failed", "scan_id", job.scanID, "scanner", matcher.Name(), "error", err)
		run.Status = "failed"
		run.Error = err.Error()
	default:
		res.Findings = append(res.Findings, fs...)
	}
	res.ScannerRuns = append(res.ScannerRuns, run)
}

// enrichOutdated adds latest-version findings for the scan's package inventory
// (#38). It runs only when the user opted in and the inventory is non-empty.
// Like the advisory lookup it is an enrichment: failures and partial coverage
// are recorded in scanner_runs and logged, never added to failures.
func (m *Manager) enrichOutdated(ctx context.Context, job *scanJob, asset findings.Asset, res *store.ScanResult) {
	if m.outdated == nil || !m.outdated.Enabled() || len(res.Packages) == 0 || ctx.Err() != nil {
		return
	}

	m.progress(job, StageScan, m.outdated.Name())
	run := store.ScannerRun{
		Scanner:        m.outdated.Name(),
		ScannerVersion: m.outdated.Version(),
		Status:         "succeeded",
	}
	start := time.Now()
	fs, warnings, err := m.outdated.Match(ctx, res.Packages, asset)
	duration := time.Since(start).Milliseconds()
	run.DurationMS = &duration
	switch {
	case err != nil && ctx.Err() != nil:
		run.Status = "canceled"
		run.Error = err.Error()
	case err != nil:
		slog.Warn("jobs: outdated package lookup failed", "scan_id", job.scanID, "error", err)
		run.Status = "failed"
		run.Error = err.Error()
	default:
		res.Findings = append(res.Findings, fs...)
		// Partial coverage is a warning, not a failure: the findings that
		// were produced are real.
		run.Warning = strings.Join(warnings, "; ")
	}
	res.ScannerRuns = append(res.ScannerRuns, run)
}

// enrichEOL adds end-of-life findings for the scan's OS and runtimes (#55). It
// runs only when the user opted in. Failures and partial coverage are recorded
// in scanner_runs and logged, never added to failures.
func (m *Manager) enrichEOL(ctx context.Context, job *scanJob, asset findings.Asset, osFamily, osName string, res *store.ScanResult) {
	if m.eol == nil || !m.eol.Enabled() || (osFamily == "" && len(res.Packages) == 0) || ctx.Err() != nil {
		return
	}

	m.progress(job, StageScan, m.eol.Name())
	run := store.ScannerRun{
		Scanner:        m.eol.Name(),
		ScannerVersion: m.eol.Version(),
		Status:         "succeeded",
	}
	start := time.Now()
	fs, warnings, err := m.eol.Match(ctx, osFamily, osName, res.Packages, asset)
	duration := time.Since(start).Milliseconds()
	run.DurationMS = &duration
	switch {
	case err != nil && ctx.Err() != nil:
		run.Status = "canceled"
		run.Error = err.Error()
	case err != nil:
		slog.Warn("jobs: end-of-life lookup failed", "scan_id", job.scanID, "error", err)
		run.Status = "failed"
		run.Error = err.Error()
	default:
		res.Findings = append(res.Findings, fs...)
		run.Warning = strings.Join(warnings, "; ")
	}
	res.ScannerRuns = append(res.ScannerRuns, run)
}

// enrichReachability marks the scan's Go vulnerabilities reachable,
// unreachable or unknown (#37). Like the advisory lookup it is an enrichment:
// a failure is recorded in scanner_runs and logged, never added to failures.
// A workspace without a Go module adds no scanner run at all.
func (m *Manager) enrichReachability(ctx context.Context, job *scanJob, ws *sources.Workspace, res *store.ScanResult) {
	if m.reachability == nil || !m.reachability.Enabled() || ctx.Err() != nil {
		return
	}
	if ws == nil || ws.Dir == "" {
		return
	}

	m.progress(job, StageScan, m.reachability.Name())
	run := store.ScannerRun{
		Scanner:        m.reachability.Name(),
		ScannerVersion: m.reachability.Version(),
		Status:         "succeeded",
	}
	start := time.Now()
	ran, err := m.reachability.Enrich(ctx, ws.Dir, res.Findings)
	duration := time.Since(start).Milliseconds()
	run.DurationMS = &duration
	if !ran {
		return
	}
	switch {
	case err != nil && ctx.Err() != nil:
		run.Status = "canceled"
		run.Error = err.Error()
	case err != nil:
		slog.Warn("jobs: Go reachability failed", "scan_id", job.scanID, "error", err)
		run.Status = "failed"
		run.Error = err.Error()
	}
	res.ScannerRuns = append(res.ScannerRuns, run)
}

// runScanner scans one workspace and normalizes the raw output. An adapter that
// can read the image's OCI source labels returns them too; scanners without the
// concept return the zero value.
func (m *Manager) runScanner(ctx context.Context, job *scanJob, sc scanners.Scanner, ws *sources.Workspace, opts scanners.Options, asset findings.Asset) ([]findings.Finding, []findings.Package, scanners.ImageSource, []string, error) {
	norm := m.normalizers[sc.Name()]
	if norm == nil {
		return nil, nil, scanners.ImageSource{}, nil, fmt.Errorf("%s: no normalizer configured", sc.Name())
	}

	raw, err := sc.Scan(ctx, ws, opts)
	if err != nil {
		return nil, nil, scanners.ImageSource{}, nil, fmt.Errorf("%s: %w", sc.Name(), err)
	}
	m.progress(job, StageNormalize, sc.Name())
	fs, pkgs, err := norm.Normalize(raw, asset)
	if err != nil {
		return nil, nil, scanners.ImageSource{}, nil, fmt.Errorf("normalize %s: %w", sc.Name(), err)
	}
	var imageSource scanners.ImageSource
	if reader, ok := sc.(scanners.ImageSourceReader); ok {
		imageSource = reader.ImageSource(raw)
	}
	return fs, pkgs, imageSource, raw.Warnings, nil
}

// finishAfterError records a failed stage, or canceled when the context ended
// while the stage was running.
func (m *Manager) finishAfterError(ctx context.Context, job *scanJob, res store.ScanResult, targetRef string, err error) {
	if ctx.Err() != nil {
		m.finish(job, res, targetRef, store.ScanStatusCanceled, "")
		return
	}
	m.finish(job, res, targetRef, store.ScanStatusFailed, err.Error())
}

// finish persists one final scan state and publishes it. Persistence ignores
// the job context: canceling a scan must not prevent its final row from
// landing.
func (m *Manager) finish(job *scanJob, res store.ScanResult, targetRef, status, errMsg string) {
	res.Status = status
	res.TargetRef = targetRef
	res.Error = errMsg
	res.FinishedAt = time.Now()
	if res.ScannerRuns == nil {
		res.ScannerRuns = []store.ScannerRun{}
	}

	if err := store.SaveScanResult(context.WithoutCancel(job.ctx), m.db, job.scanID, res); err != nil {
		slog.Error("jobs: persist scan result", "scan_id", job.scanID, "error", err)
		m.publish(Event{
			Type:    EventFinished,
			ScanID:  job.scanID,
			AssetID: job.asset.ID,
			Status:  status,
			Error:   fmt.Sprintf("persist scan result: %v", err),
		})
		return
	}
	m.publish(Event{
		Type:    EventFinished,
		ScanID:  job.scanID,
		AssetID: job.asset.ID,
		Status:  status,
		Error:   errMsg,
	})
	// Notify only once the final row is durable. The listener runs on its own
	// goroutine so an external service never delays the worker, and it gets no
	// scan context: the job's context is canceled as soon as the worker moves
	// on.
	//
	// A branch scan (fix plan verification, #207) is not the asset's scan, so
	// its findings must not trigger the asset's "new findings" alert.
	if status == store.ScanStatusSucceeded && m.notify != nil && job.asset.RefOverride == "" {
		go m.notify.ScanSucceeded(job.scanID, job.asset.ID)
	}
}
