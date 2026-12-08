package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

const guardRefreshTestSHA = "0123456789abcdef0123456789abcdef01234567"

// guardRefreshSnapshot serves the snapshot commit lookup and the archive from
// one httptest server, counting each request. It is the fake fetcher every
// refresh test uses, so no test touches GitHub.
type guardRefreshSnapshot struct {
	t *testing.T

	mu      sync.Mutex
	sha     string
	archive []byte
	shaHits int
	tarHits int
	failTar bool
}

func newGuardRefreshSnapshot(t *testing.T) *guardRefreshSnapshot {
	t.Helper()
	return &guardRefreshSnapshot{t: t, sha: guardRefreshTestSHA, archive: guardRefreshArchive(t)}
}

func (s *guardRefreshSnapshot) start() *httptest.Server {
	s.t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/ossf/malicious-packages/commits/main":
			s.mu.Lock()
			s.shaHits++
			sha := s.sha
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/vnd.github.sha")
			_, _ = io.WriteString(w, sha+"\n")
		case strings.HasPrefix(r.URL.Path, "/tar.gz/"):
			s.mu.Lock()
			s.tarHits++
			archive := s.archive
			fail := s.failTar
			s.mu.Unlock()
			if fail {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(archive)
		default:
			// A handler goroutine must not call Fatalf; answer so the service
			// sees an error instead of hanging.
			s.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	s.t.Cleanup(server.Close)
	return server
}

func (s *guardRefreshSnapshot) counts() (sha, tar int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shaHits, s.tarHits
}

func (s *guardRefreshSnapshot) setFailTar(fail bool) {
	s.mu.Lock()
	s.failTar = fail
	s.mu.Unlock()
}

// guardRefreshArchive builds the one-advisory snapshot the refresh indexes.
func guardRefreshArchive(t *testing.T) []byte {
	t.Helper()
	record := []byte(`{"id":"MAL-2026-0001","summary":"Malicious code in left-pad (npm)",` +
		`"affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"versions":["1.0.0"]}]}`)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	header := &tar.Header{
		Name:     "malicious-packages-main/osv/malicious/npm/left-pad/MAL-2026-0001.json",
		Mode:     0o644,
		Size:     int64(len(record)),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(header); err != nil {
		t.Fatalf("write tar header: %v", err)
	}
	if _, err := tw.Write(record); err != nil {
		t.Fatalf("write tar body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

// guardRefreshDepsFor wires a service against the fake snapshot server. With
// enabled false no consent file is written, which is the off default.
func guardRefreshDepsFor(t *testing.T, server *httptest.Server, enabled bool) guardRefreshDeps {
	t.Helper()
	deps, _ := guardRefreshDepsWithCache(t, server, enabled)
	return deps
}

// guardRefreshDepsWithCache is guardRefreshDepsFor that also returns the cache
// directory, for tests that tamper with the cached index.
func guardRefreshDepsWithCache(t *testing.T, server *httptest.Server, enabled bool) (guardRefreshDeps, string) {
	t.Helper()
	dataDir := t.TempDir()
	cacheDir := t.TempDir()
	base := strings.TrimRight(server.URL, "/")
	service := malwaredb.New(malwaredb.Config{
		DataDir:    dataDir,
		CacheDir:   cacheDir,
		SHAURL:     base + "/repos/ossf/malicious-packages/commits/main",
		TarballURL: base + "/tar.gz",
		Spawn:      func(f func()) { f() },
		Version:    "test",
	})
	if enabled {
		if err := service.SetEnabled(true); err != nil {
			t.Fatalf("SetEnabled: %v", err)
		}
	}
	return guardRefreshDeps{
		service:      service,
		settingsPath: filepath.Join(dataDir, malwareIndexSettingsFile),
		timeout:      time.Minute,
	}, cacheDir
}

func TestGuardRefreshDownloadsIndex(t *testing.T) {
	snapshot := newGuardRefreshSnapshot(t)
	deps := guardRefreshDepsFor(t, snapshot.start(), true)

	report, err := runGuardRefresh(t.Context(), deps)
	if err != nil {
		t.Fatalf("runGuardRefresh: %v", err)
	}
	if report.SHA != guardRefreshTestSHA {
		t.Errorf("SHA = %q, want %q", report.SHA, guardRefreshTestSHA)
	}
	if report.Count != 1 || report.Packages != 1 {
		t.Errorf("counts = %d advisories over %d packages, want 1 over 1", report.Count, report.Packages)
	}
	if report.BuiltAt == "" {
		t.Error("BuiltAt is empty")
	}
	if !report.Updated {
		t.Error("Updated = false on a cold cache, want true")
	}
	if sha, tar := snapshot.counts(); sha != 1 || tar != 1 {
		t.Errorf("requests = %d commit, %d archive; want one each", sha, tar)
	}

	var out bytes.Buffer
	if err := writeGuardRefreshText(&out, report); err != nil {
		t.Fatalf("writeGuardRefreshText: %v", err)
	}
	for _, want := range []string{"malware index: updated " + guardRefreshTestSHA, "1 advisories over 1 package names"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("text output is missing %q:\n%s", want, out.String())
		}
	}
}

func TestGuardRefreshReusesIndexWithinDailyBudget(t *testing.T) {
	snapshot := newGuardRefreshSnapshot(t)
	deps := guardRefreshDepsFor(t, snapshot.start(), true)

	if _, err := runGuardRefresh(t.Context(), deps); err != nil {
		t.Fatalf("first runGuardRefresh: %v", err)
	}
	report, err := runGuardRefresh(t.Context(), deps)
	if err != nil {
		t.Fatalf("second runGuardRefresh: %v", err)
	}
	if report.Updated {
		t.Error("Updated = true on the second run inside the daily budget, want false")
	}
	if sha, tar := snapshot.counts(); sha != 1 || tar != 1 {
		t.Errorf("requests = %d commit, %d archive; want the second run to skip the network", sha, tar)
	}
}

// TestGuardRefreshFailsWithoutIndexFile covers a partly restored CI cache: the
// metadata says the index was built today, but the index file is gone. Inside
// the daily budget Refresh does nothing, so refresh must not report success.
func TestGuardRefreshFailsWithoutIndexFile(t *testing.T) {
	snapshot := newGuardRefreshSnapshot(t)
	deps, cacheDir := guardRefreshDepsWithCache(t, snapshot.start(), true)
	if _, err := runGuardRefresh(t.Context(), deps); err != nil {
		t.Fatalf("first runGuardRefresh: %v", err)
	}
	if err := os.Remove(filepath.Join(cacheDir, "malware-index", "malware-index.json.gz")); err != nil {
		if err := os.Remove(filepath.Join(cacheDir, "malware-index.json.gz")); err != nil {
			t.Fatalf("remove the cached index: %v", err)
		}
	}
	if _, err := runGuardRefresh(t.Context(), deps); err == nil {
		t.Fatal("runGuardRefresh succeeded without an index file, want an error")
	}
}

func TestGuardRefreshRequiresConsent(t *testing.T) {
	snapshot := newGuardRefreshSnapshot(t)
	deps := guardRefreshDepsFor(t, snapshot.start(), false)

	_, err := runGuardRefresh(t.Context(), deps)
	if err == nil {
		t.Fatal("runGuardRefresh succeeded with the index off")
	}
	for _, want := range []string{"local malware index is off", "Malware index", deps.settingsPath} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error does not name %q: %v", want, err)
		}
	}
	if sha, tar := snapshot.counts(); sha != 0 || tar != 0 {
		t.Errorf("requests = %d commit, %d archive with the index off; want none", sha, tar)
	}
}

func TestGuardRefreshReportsFailure(t *testing.T) {
	snapshot := newGuardRefreshSnapshot(t)
	snapshot.setFailTar(true)
	deps := guardRefreshDepsFor(t, snapshot.start(), true)

	_, err := runGuardRefresh(t.Context(), deps)
	if err == nil {
		t.Fatal("runGuardRefresh succeeded with a failing archive")
	}
	if !strings.Contains(err.Error(), "guard refresh: malware-index: refresh") {
		t.Fatalf("error does not name the failed refresh: %v", err)
	}
}

func TestGuardRefreshCommandJSON(t *testing.T) {
	snapshot := newGuardRefreshSnapshot(t)
	deps := guardRefreshDepsFor(t, snapshot.start(), true)
	root := newRootCmdWithOptions(&rootOptions{
		dataDir:  t.TempDir(),
		cacheDir: t.TempDir(),
		guardRefreshDeps: func(*rootOptions) (guardRefreshDeps, error) {
			return deps, nil
		},
	})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"guard", "refresh", "--format", "json"})

	if err := root.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var report guardRefreshReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode output %q: %v", out.String(), err)
	}
	if report.SHA != guardRefreshTestSHA || report.Count != 1 {
		t.Errorf("report = %+v, want the refreshed index", report)
	}
}

func TestGuardRefreshCommandOffExitsOne(t *testing.T) {
	snapshot := newGuardRefreshSnapshot(t)
	deps := guardRefreshDepsFor(t, snapshot.start(), false)
	root := newRootCmdWithOptions(&rootOptions{
		dataDir:  t.TempDir(),
		cacheDir: t.TempDir(),
		guardRefreshDeps: func(*rootOptions) (guardRefreshDeps, error) {
			return deps, nil
		},
	})
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"guard", "refresh"})

	err := root.Execute()
	if err == nil {
		t.Fatal("Execute succeeded with the index off")
	}
	if code := exitCode(err); code != 1 {
		t.Fatalf("exitCode = %d, want 1", code)
	}
}
