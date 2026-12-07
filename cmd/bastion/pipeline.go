package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/ozerozdas/bastion/internal/app"
	"github.com/ozerozdas/bastion/internal/connections"
	githubclient "github.com/ozerozdas/bastion/internal/connections/github"
	"github.com/ozerozdas/bastion/internal/docker"
	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/jobs"
	"github.com/ozerozdas/bastion/internal/scanners"
	"github.com/ozerozdas/bastion/internal/scanners/gitleaks"
	"github.com/ozerozdas/bastion/internal/scanners/opengrep"
	"github.com/ozerozdas/bastion/internal/scanners/osv"
	"github.com/ozerozdas/bastion/internal/scanners/trivy"
	"github.com/ozerozdas/bastion/internal/secrets"
	"github.com/ozerozdas/bastion/internal/sources"
	githubsource "github.com/ozerozdas/bastion/internal/sources/github"
	"github.com/ozerozdas/bastion/internal/sources/localpath"
	"github.com/ozerozdas/bastion/internal/store"
)

// The scan pipeline is one implementation shared by `bastion scan` and the
// server (PROJECT_SPEC.md §4): the CLI must not carry a second persisting
// pipeline, and the UI must not carry a third. Everything that builds a
// jobs.Manager lives here.

// pipelineConfig wires a jobs.Manager.
type pipelineConfig struct {
	// DB is the SQLite handle scans are persisted through.
	DB *sql.DB
	// ScannerList are the scanners every scan runs.
	ScannerList []scanners.Scanner
	// Sources maps a target kind to its fetcher.
	Sources map[sources.TargetKind]sources.Source
	// Options are the scanner options (cache dir, HMAC key).
	Options scanners.Options
	// Advisories enriches the merged package inventory with external
	// advisories; nil disables the lookup.
	Advisories jobs.AdvisoryMatcher
	// MalwareIndex enriches the merged package inventory with malicious-package
	// advisories matched locally (#203); nil disables the lookup.
	MalwareIndex jobs.AdvisoryMatcher
	// Outdated enriches the package inventory with latest-version findings;
	// nil disables the lookup.
	Outdated jobs.OutdatedMatcher
	// EOL reports end-of-life operating systems and runtimes; nil disables it.
	EOL jobs.EOLMatcher
	// Reachability classifies Go vulnerabilities; nil disables the enrichment.
	Reachability jobs.ReachabilityEnricher
	// Concurrency is the worker count; zero means jobs.DefaultConcurrency.
	Concurrency int
	// Events receives scan lifecycle events; nil means none.
	Events jobs.Publisher
	// Notify is told after a scan succeeds; nil means no notification.
	Notify jobs.CompletionListener
	// Resolve turns an asset into a fetchable target.
	Resolve jobs.ResolveFunc
}

// newScanManager builds the manager with the adapters that normalize their own
// output. A scanner without a normalizer fails its scanner_run rather than
// running unnormalized, so the mapping is built here once.
func newScanManager(cfg pipelineConfig) (*jobs.Manager, error) {
	normalizers := make(map[string]findings.Normalizer, len(cfg.ScannerList))
	for _, scanner := range cfg.ScannerList {
		if a, ok := scanner.(adapter); ok {
			normalizers[scanner.Name()] = a
		}
	}
	manager, err := jobs.New(jobs.Config{
		DB:           cfg.DB,
		Sources:      cfg.Sources,
		Scanners:     cfg.ScannerList,
		Normalizers:  normalizers,
		Advisories:   cfg.Advisories,
		MalwareIndex: cfg.MalwareIndex,
		Outdated:     cfg.Outdated,
		EOL:          cfg.EOL,
		Reachability: cfg.Reachability,
		Options:      func() scanners.Options { return cfg.Options },
		Concurrency:  cfg.Concurrency,
		Events:       cfg.Events,
		Notify:       cfg.Notify,
		Resolve:      cfg.Resolve,
	})
	if err != nil {
		return nil, fmt.Errorf("scan pipeline: %w", err)
	}
	return manager, nil
}

// newRepoResolver returns the server's asset resolver. A repository needs a
// commit SHA, which needs the token of the connection the asset belongs to
// (falling back to the default GitHub token), so it is resolved per scan
// rather than once at startup.
func newRepoResolver(db *sql.DB, tokens *connections.Service, buildVersion string) jobs.ResolveFunc {
	return func(ctx context.Context, asset jobs.Asset) (sources.Target, string, error) {
		target := sources.Target{Kind: asset.Kind, AssetID: asset.ID, Ref: asset.Ref}
		switch asset.Kind {
		case sources.KindImage:
			return resolveImageTarget(ctx, db, tokens, target)
		case sources.KindRepo:
			// Continue below.
		default:
			return target, "", nil
		}

		owner, name, err := splitRepoRef(asset.Ref)
		if err != nil {
			return sources.Target{}, "", err
		}
		// A branch scan (#207) fetches one exact commit: the pull request's
		// head, already resolved by the caller. No token lookup and no second
		// ResolveSHA call is needed, and scans.ref_override keeps the scan out
		// of the asset's default-branch state.
		if asset.RefOverride != "" {
			if !isCommitSHA(asset.RefOverride) {
				return sources.Target{}, "", fmt.Errorf("scan: %s: ref override %q is not a 40-character commit SHA",
					asset.Ref, asset.RefOverride)
			}
			return sources.Target{Kind: sources.KindRepo, AssetID: asset.ID, Ref: asset.Ref + "@" + asset.RefOverride}, asset.RefOverride, nil
		}
		stored, err := store.LoadAssetTarget(ctx, db, asset.ID)
		if err != nil {
			return sources.Target{}, "", fmt.Errorf("scan: %w", err)
		}
		token, err := tokens.ConnectionToken(ctx, stored.ConnectionID)
		if err != nil {
			return sources.Target{}, "", fmt.Errorf("scan: %s: %w", asset.Ref, err)
		}
		client, err := githubclient.New(githubclient.Config{Token: token, Version: buildVersion})
		if err != nil {
			return sources.Target{}, "", fmt.Errorf("scan: create GitHub client: %w", err)
		}

		ref := stored.DefaultBranch
		if ref == "" {
			repo, err := client.Repo(ctx, owner, name)
			if err != nil {
				return sources.Target{}, "", fmt.Errorf("scan: get repo %s: %w", asset.Ref, err)
			}
			ref = repo.DefaultBranch
		}
		if ref == "" {
			return sources.Target{}, "", fmt.Errorf("scan: %s reports no default branch", asset.Ref)
		}
		sha, err := client.ResolveSHA(ctx, owner, name, ref)
		if err != nil {
			return sources.Target{}, "", fmt.Errorf("scan: resolve %s@%s: %w", asset.Ref, ref, err)
		}
		return sources.Target{Kind: sources.KindRepo, AssetID: asset.ID, Ref: asset.Ref + "@" + sha}, sha, nil
	}
}

// resolveImageTarget attaches a short-lived ECR login when the image asset
// belongs to an AWS connection. A local image has no connection and keeps
// using the Docker daemon. The login is held in memory for this scan only.
func resolveImageTarget(ctx context.Context, db *sql.DB, tokens *connections.Service, target sources.Target) (sources.Target, string, error) {
	stored, err := store.LoadAssetTarget(ctx, db, target.AssetID)
	if err != nil {
		return sources.Target{}, "", fmt.Errorf("scan: %w", err)
	}
	target.ConnectionID = stored.ConnectionID
	registry := metadataRegistry(stored.MetadataJSON)
	if registry == "" {
		registry = registryFromRef(target.Ref)
	}
	if stored.ConnectionID <= 0 {
		// An ECR image whose connection was deleted must not silently fall back
		// to the local daemon: the ref would not be there and the failure would
		// be confusing.
		if strings.Contains(registry, ".dkr.ecr.") {
			return sources.Target{}, "", errors.New("the AWS connection for this image was removed; add it again")
		}
		return target, "", nil
	}

	credentials, err := tokens.ECRCredentials(ctx, stored.ConnectionID, registry)
	if err != nil {
		return sources.Target{}, "", fmt.Errorf("scan: %s: %w", target.Ref, err)
	}
	target.RegistryAuth = &sources.RegistryAuth{
		Username: credentials.Username,
		Password: credentials.Password,
	}
	// The ref is digest-pinned, so the digest is the scan's resolved target.
	return target, digestFromRef(target.Ref), nil
}

// metadataRegistry reads the registry an ECR asset stored at creation.
func metadataRegistry(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var metadata map[string]string
	if err := json.Unmarshal([]byte(raw), &metadata); err != nil {
		return ""
	}
	return metadata["registry"]
}

// registryFromRef is the host part of a digest-pinned reference. It backs the
// metadata check for an asset created before metadata existed.
func registryFromRef(ref string) string {
	name, _, ok := strings.Cut(ref, "@")
	if !ok {
		return ""
	}
	registry, _, ok := strings.Cut(name, "/")
	if !ok {
		return ""
	}
	return registry
}

// digestFromRef returns the "@sha256:..." digest of a pinned image reference,
// or "" when the reference is not pinned.
func digestFromRef(ref string) string {
	_, digest, ok := strings.Cut(ref, "@")
	if !ok {
		return ""
	}
	return digest
}

// splitRepoRef splits an asset's canonical owner/name ref. The API validated
// it when the asset was created; a stored ref is trusted but still split
// safely.
func splitRepoRef(fullName string) (owner, name string, err error) {
	owner, name, ok := strings.Cut(fullName, "/")
	if !ok || owner == "" || name == "" {
		return "", "", fmt.Errorf("scan: asset ref %q is not owner/name", fullName)
	}
	return owner, name, nil
}

// tokenDownloader fetches repository tarballs with the token of the connection
// that owns the repository asset, falling back to the default GitHub token for
// a repository bastion does not track. The token is only ever held in memory.
type tokenDownloader struct {
	db      *sql.DB
	tokens  *connections.Service
	version string
}

// Tarball implements githubsource.Downloader.
func (d *tokenDownloader) Tarball(ctx context.Context, owner, name, sha string) (io.ReadCloser, error) {
	token, err := d.token(ctx, owner+"/"+name)
	if err != nil {
		return nil, err
	}
	client, err := githubclient.New(githubclient.Config{Token: token, Version: d.version})
	if err != nil {
		return nil, fmt.Errorf("scan: create GitHub client: %w", err)
	}
	return client.Tarball(ctx, owner, name, sha)
}

// token resolves the credential for one repository.
func (d *tokenDownloader) token(ctx context.Context, fullName string) (string, error) {
	target, found, err := store.RepoAssetTarget(ctx, d.db, fullName)
	if err != nil {
		return "", fmt.Errorf("scan: %w", err)
	}
	if !found {
		return d.tokens.Token(ctx)
	}
	return d.tokens.ConnectionToken(ctx, target.ConnectionID)
}

// newRepoSource builds the GitHub source the server fetches repositories with.
func newRepoSource(paths app.Paths, db *sql.DB, tokens *connections.Service, buildVersion string) (sources.Source, error) {
	src, err := githubsource.New(&tokenDownloader{db: db, tokens: tokens, version: buildVersion}, githubsource.Options{
		WorkspacesDir: paths.WorkspacesDir(),
	})
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	return src, nil
}

// serverScanShutdownGrace bounds the worker drain when the server stops.
const serverScanShutdownGrace = 10 * time.Second

// newServerScanManager wires the server's scan pipeline: local paths and
// repositories, the same scanners as the CLI, and a resolver that reads the
// asset's connection token for repositories. Scans left unfinished by the
// previous process are failed before the server accepts requests, so a queued
// scan can never stay queued forever. bus receives the lifecycle events the
// SSE endpoint streams. trivyDB is the vulnerability DB manager the scans and
// the /api/trivy-db endpoints share.
func newServerScanManager(ctx context.Context, db *sql.DB, paths app.Paths, concurrency int, tokens *connections.Service, secretStore secrets.Store, bus jobs.Publisher, trivyDB *trivy.Manager, outdated jobs.OutdatedMatcher, eolLookup jobs.EOLMatcher, reachability jobs.ReachabilityEnricher, sast *opengrep.Service, malwareIndex jobs.AdvisoryMatcher, osvSettings *osv.Settings, notify jobs.CompletionListener) (*jobs.Manager, error) {
	hmacKey, err := secrets.LocalKey(secretStore)
	if err != nil {
		// Only secret fingerprints need the key; everything else still works,
		// so a missing keyring must not keep the server from starting.
		slog.Warn("secret fingerprints will not be stable until a key is available", "error", err)
	}

	repoSource, err := newRepoSource(paths, db, tokens, version)
	if err != nil {
		return nil, err
	}
	advisories := osv.New(version)
	// The same Settings instance backs /api/osv, so a PUT takes effect on the
	// next scan without a restart.
	advisories.Settings = osvSettings
	manager, err := newScanManager(pipelineConfig{
		DB: db,
		// Trivy serializes itself (ADR-001); running adapters one after
		// another also keeps Gitleaks independent of that lock. Opengrep is
		// always in the list: Supports is false while SAST is off, so a
		// disabled module changes nothing.
		ScannerList: []scanners.Scanner{trivy.NewWithManager(trivyDB), gitleaks.New(), opengrep.NewScanner(sast)},
		Sources: map[sources.TargetKind]sources.Source{
			sources.KindPath:  localpath.New(),
			sources.KindRepo:  repoSource,
			sources.KindImage: docker.NewSource(),
		},
		Options: scanners.Options{
			CacheDir: paths.TrivyCacheDir(),
			HMACKey:  hmacKey,
			DataDir:  paths.DataDir,
		},
		Advisories:   advisories,
		MalwareIndex: malwareIndex,
		Outdated:     outdated,
		EOL:          eolLookup,
		Reachability: reachability,
		Concurrency:  concurrency,
		Events:       bus,
		Notify:       notify,
		Resolve:      newRepoResolver(db, tokens, version),
	})
	if err != nil {
		return nil, err
	}
	if err := manager.Recover(context.WithoutCancel(ctx)); err != nil {
		_ = manager.Close()
		return nil, err
	}
	// Only now may the server pick up what `bastion mcp` queued: Recover fails
	// the rows a previous, dead serve left behind, and the poller must never
	// claim a scan Recovery is about to fail.
	manager.StartHandoff()
	return manager, nil
}

// stopScanManager drains the worker pool at shutdown. An expired drain is
// logged, not fatal: the process is stopping either way.
func stopScanManager(manager *jobs.Manager) {
	ctx, cancel := context.WithTimeout(context.Background(), serverScanShutdownGrace)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		slog.Warn("scan workers did not stop cleanly", "error", err)
	}
}

// isCommitSHA reports whether s is a 40-character hexadecimal commit SHA. A
// branch scan's ref override must already be one: it is a value the GitHub API
// returned, never a user-supplied branch name.
func isCommitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}
