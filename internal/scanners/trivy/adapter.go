package trivy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ozerozdas/bastion/internal/scanners"
	"github.com/ozerozdas/bastion/internal/sources"
)

// Scanner adapts ScanFS to the scanners.Scanner interface.
type Scanner struct {
	// manager owns the vulnerability DB. Nil means no up-front download: Trivy
	// fetches the DB itself during the scan, as the CLI does.
	manager *Manager
}

// New returns a Trivy scanner adapter.
func New() *Scanner { return &Scanner{} }

// NewWithManager returns a Trivy scanner that makes sure the vulnerability DB
// is on disk before it scans, so the download is observable and shared with a
// user-triggered one.
func NewWithManager(m *Manager) *Scanner { return &Scanner{manager: m} }

// Name returns the stable scanner id.
func (*Scanner) Name() string { return "trivy" }

// Version returns the Trivy release bastion is built against.
func (*Scanner) Version() string { return Version }

// Supports reports whether Trivy can scan target kind k. Trivy scans a
// filesystem workspace (local paths and checked-out repos) and local images.
func (*Scanner) Supports(k sources.TargetKind) bool {
	return k == sources.KindPath || k == sources.KindRepo || k == sources.KindImage
}

// Serialized reports that Trivy's library state is process-global, so the job
// pool must run one Trivy scan at a time (ADR-001). ScanFS also holds its own
// lock as a last line of defence; this flag lets the pool avoid occupying a
// worker while a scan waits for that lock.
func (*Scanner) Serialized() bool { return true }

// Scan runs the filesystem or image scan against ws. Trivy's cache
// (vulnerability DB, misconfiguration checks) lives under opts.CacheDir.
func (s *Scanner) Scan(ctx context.Context, ws *sources.Workspace, opts scanners.Options) (*scanners.RawResult, error) {
	if ws == nil {
		return nil, errors.New("trivy: workspace is required")
	}
	if s.manager != nil {
		// A scan without the DB makes Trivy download it itself, inside the
		// scan, where nobody can see it happen. Report the wait and share the
		// download with any other caller instead.
		if s.manager.Status().State != DBReady {
			if opts.Progress != nil {
				opts.Progress(scanners.PhaseWaitingDB)
			}
			if err := s.manager.EnsureReady(ctx); err != nil {
				return nil, fmt.Errorf("trivy: vulnerability DB: %w", err)
			}
		}
	}

	// User Rego packs only run on a filesystem or repository workspace: an
	// image has no local config tree to check. A missing or empty data dir
	// yields nothing, so the scan is exactly as before.
	var (
		packs    []checkPack
		warnings []string
	)
	if ws.Image == "" && ws.Dir != "" {
		packs, warnings = discoverCheckPacks(opts.DataDir)
	}

	raw, err := s.scan(ctx, ws, opts, packs)
	if err != nil {
		return nil, scanError(err, packs)
	}
	return &scanners.RawResult{
		Scanner:      s.Name(),
		Version:      s.Version(),
		WorkspaceDir: ws.Dir,
		Raw:          raw,
		// The namespace→pack map lets Normalize attribute a misconfiguration
		// to the pack that produced it. It is nil when no pack ran.
		Data:     packNamespaces(packs),
		Warnings: warnings,
	}, nil
}

// scanError wraps a failed scan. A pack Trivy cannot load aborts the whole
// scan, and Trivy's own error does not name the file, so the loaded packs are
// named here: the user needs to know where to look.
func scanError(err error, packs []checkPack) error {
	if len(packs) == 0 {
		return fmt.Errorf("trivy: scan: %w", err)
	}
	names := make([]string, len(packs))
	for i, pack := range packs {
		names[i] = fmt.Sprintf("%q", pack.name)
	}
	return fmt.Errorf("trivy: scan with rule packs %s loaded, one may be at fault: %w",
		strings.Join(names, ", "), err)
}

// scan dispatches on the workspace: an image has no directory.
func (s *Scanner) scan(ctx context.Context, ws *sources.Workspace, opts scanners.Options, packs []checkPack) (json.RawMessage, error) {
	switch {
	case ws.Image != "" && ws.RegistryAuth != nil:
		// A registry target carries a short-lived login resolved for this
		// scan. Trivy pulls it remotely; the login never leaves memory.
		return ScanRemoteImage(ctx, ws.Image, opts.CacheDir, *ws.RegistryAuth)
	case ws.Image != "":
		// The source resolved the daemon when it fetched the image; the
		// option is only a fallback for callers that built a workspace
		// themselves.
		host := ws.DockerHost
		if host == "" {
			host = opts.DockerHost
		}
		return ScanImage(ctx, ws.Image, opts.CacheDir, host)
	case ws.Dir != "":
		return ScanFS(ctx, ws.Dir, opts.CacheDir, opts.SkipDirs, packs)
	default:
		return nil, errors.New("workspace has neither a directory nor an image")
	}
}
