package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ozerozdas/bastion/internal/assets"
	awsclient "github.com/ozerozdas/bastion/internal/aws"
	"github.com/ozerozdas/bastion/internal/connections"
	"github.com/ozerozdas/bastion/internal/connections/github"
	"github.com/ozerozdas/bastion/internal/epss"
	"github.com/ozerozdas/bastion/internal/events"
	"github.com/ozerozdas/bastion/internal/httpapi/gen"
	"github.com/ozerozdas/bastion/internal/jobs"
	"github.com/ozerozdas/bastion/internal/licencepolicy"
	"github.com/ozerozdas/bastion/internal/localllm"
	"github.com/ozerozdas/bastion/internal/notifications"
	"github.com/ozerozdas/bastion/internal/preferences"
	"github.com/ozerozdas/bastion/internal/reports"
	"github.com/ozerozdas/bastion/internal/scanners/depsdev"
	"github.com/ozerozdas/bastion/internal/scanners/opengrep"
	"github.com/ozerozdas/bastion/internal/scanners/trivy"
	"github.com/ozerozdas/bastion/internal/secrets"
	"github.com/ozerozdas/bastion/internal/securitynews"
	"github.com/ozerozdas/bastion/internal/store"
	"github.com/ozerozdas/bastion/internal/update"
)

// fakeGitHub stands in for internal/connections/github. Handler tests never
// call GitHub: they drive User and ListRepos through this fake.
type fakeGitHub struct {
	mu       sync.Mutex
	user     github.User
	userErr  error
	repos    []github.Repo
	reposErr error
	repo     github.Repo
	repoErr  error
	// pullRequestFactory backs the fix plan pull request endpoint (#47). Nil
	// leaves the endpoint unconfigured.
	pullRequestFactory reports.PullRequestClientFactory
	// scanEnqueuerOff leaves the fix plan verification endpoint (#207) without
	// a scan enqueuer, so a test can assert the 503 answer.
	scanEnqueuerOff bool
}

func newFakeGitHub() *fakeGitHub {
	return &fakeGitHub{user: github.User{Login: "octocat"}}
}

func (f *fakeGitHub) User(context.Context) (github.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.user, f.userErr
}

func (f *fakeGitHub) ListRepos(context.Context) ([]github.Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.repos, f.reposErr
}

// Repo answers asset creation's default-branch lookup. The zero repo resolves
// to owner/name on main, so tests only set repo when they need another answer.
func (f *fakeGitHub) Repo(_ context.Context, owner, name string) (github.Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.repoErr != nil {
		return github.Repo{}, f.repoErr
	}
	if f.repo.FullName == "" {
		return github.Repo{FullName: owner + "/" + name, DefaultBranch: "main"}, nil
	}
	return f.repo, nil
}

func (f *fakeGitHub) setUserErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.userErr = err
}

func (f *fakeGitHub) setRepos(repos []github.Repo, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.repos, f.reposErr = repos, err
}

// fakeAWS stands in for internal/aws. Handler tests never call AWS: the
// factory records the profile and region it was given and answers from state.
type fakeAWS struct {
	mu           sync.Mutex
	identity     awsclient.Identity
	repositories []awsclient.Repository
	credentials  awsclient.Credentials
	err          error
	profile      string
	region       string
}

func newFakeAWS() *fakeAWS {
	return &fakeAWS{identity: awsclient.Identity{
		Account: "123456789012",
		ARN:     "arn:aws:iam::123456789012:user/bastion-test",
		UserID:  "AIDAEXAMPLE",
	}}
}

func (f *fakeAWS) Identity(context.Context) (awsclient.Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.identity, f.err
}

func (f *fakeAWS) Repositories(context.Context) ([]awsclient.Repository, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.repositories, f.err
}

func (f *fakeAWS) AuthorizationToken(context.Context) (awsclient.Credentials, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.credentials, f.err
}

func (f *fakeAWS) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// setCall records the profile and region the service built the client with.
func (f *fakeAWS) setCall(profile, region string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.profile, f.region = profile, region
}

// lastCall returns the profile and region of the most recent client.
func (f *fakeAWS) lastCall() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.profile, f.region
}

// fakeGitHubTokens backs the fix plan pull request (#47): a GitHub connection
// with a token.
type fakeGitHubTokens struct{}

func (fakeGitHubTokens) ConnectionToken(context.Context, int64) (string, error) {
	return "test-token", nil
}

func (fakeGitHubTokens) ConnectionKind(context.Context, int64) (string, error) {
	return connections.KindGitHub, nil
}

// fakeTokens answers every credential lookup, so asset creation never needs a
// keyring or the environment fallback.
type fakeTokens struct{}

func (fakeTokens) Token(context.Context) (string, error) { return "test-token", nil }

func (fakeTokens) ConnectionToken(context.Context, int64) (string, error) {
	return "test-token", nil
}

func (fakeTokens) ConnectionKind(context.Context, int64) (string, error) {
	return connections.KindAWS, nil
}

func (fakeTokens) AWSRegistry(context.Context, int64) (string, error) {
	return "123456789012.dkr.ecr.eu-central-1.amazonaws.com", nil
}

// testServer is a Server listening on a real loopback port, with request logs
// captured so tests can assert what was (and was not) written.
type testServer struct {
	*Server

	url         string
	logs        *syncBuffer
	client      *http.Client
	db          *sql.DB
	secretStore *secrets.MemoryStore
	github      *fakeGitHub
	aws         *fakeAWS
	scanManager *jobs.Manager
	events      *events.Broker
}

// newTestServer starts the server on an ephemeral loopback port. Tests use
// httptest with a pre-bound listener so the port in the URL is the port the
// server validates the Host header against.
func newTestServer(t *testing.T) *testServer {
	t.Helper()
	return newTestServerWithGitHub(t, nil)
}

// newTestServerWithGitHub is newTestServer with a caller-controlled fake
// GitHub. A nil fake gets one whose User succeeds as "octocat".
func newTestServerWithGitHub(t *testing.T, fake *fakeGitHub) *testServer {
	t.Helper()
	return newTestServerWithUpdate(t, fake, nil)
}

// newTestServerWithUpdate is newTestServerWithGitHub with a caller-controlled
// release checker. A nil checker gets unset consent and throwaway directories,
// so no test accidentally reads or writes the user's data.
func newTestServerWithUpdate(t *testing.T, fake *fakeGitHub, checker *update.Checker) *testServer {
	t.Helper()
	return newTestServerWithConfig(t, fake, checker, nil, nil, nil, nil, nil)
}

// newTestServerWithEPSS is newTestServer with a caller-controlled EPSS feed,
// so handler tests observe real enrichment without reaching FIRST.org.
func newTestServerWithEPSS(t *testing.T, feed *epss.Service) *testServer {
	t.Helper()
	return newTestServerWithConfig(t, nil, nil, nil, feed, nil, nil, nil)
}

// newTestServerWithOutdated is newTestServer with a caller-controlled
// outdated-package lookup, so handler tests observe the stored setting without
// reaching deps.dev.
func newTestServerWithOutdated(t *testing.T, service *depsdev.Service) *testServer {
	t.Helper()
	return newTestServerWithConfig(t, nil, nil, nil, nil, service, nil, nil)
}

// newTestServerWithSecurityNews is newTestServer with a caller-controlled
// Security News feed, so handler tests observe the stored setting and a real
// sanitized item without reaching a feed host.
func newTestServerWithSecurityNews(t *testing.T, news *securitynews.Service) *testServer {
	t.Helper()
	return newTestServerWithConfig(t, nil, nil, nil, nil, nil, nil, news)
}

// newTestServerWithTrivyDB is newTestServer with a caller-controlled
// vulnerability DB manager, so handler tests observe real manager states
// without ever reaching the network.
func newTestServerWithTrivyDB(t *testing.T, manager *trivy.Manager) *testServer {
	t.Helper()
	return newTestServerWithConfig(t, nil, nil, manager, nil, nil, nil, nil)
}

// newTestServerWithMalwareIndex is newTestServer with a caller-controlled
// malware index, so handler tests observe the reported status and the stored
// choice without reaching github.com/ossf/malicious-packages.
func newTestServerWithMalwareIndex(t *testing.T, service malwareIndexService) *testServer {
	t.Helper()
	return newTestServerWithConfig(t, nil, nil, nil, nil, nil, nil, nil, func(cfg *Config) {
		cfg.MalwareIndex = service
	})
}

// newTestServerWithOSV is newTestServer with a caller-controlled OSV online
// lookup setting, so handler tests observe the stored choice without reaching
// api.osv.dev.
func newTestServerWithOSV(t *testing.T, settings osvSettings) *testServer {
	t.Helper()
	return newTestServerWithConfig(t, nil, nil, nil, nil, nil, nil, nil, func(cfg *Config) {
		cfg.OSV = settings
	})
}

// newTestServerWithConfig builds the test server with every optional service a
// caller wants to control. Nil values get the defaults described above. The
// variadic mutate functions run last, for a service only one test needs.
func newTestServerWithConfig(t *testing.T, fake *fakeGitHub, checker *update.Checker, manager *trivy.Manager, feed *epss.Service, outdated *depsdev.Service, sast *opengrep.Service, news *securitynews.Service, mutate ...func(*Config)) *testServer {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port, err := listenerPort(t, ln)
	if err != nil {
		t.Fatalf("listener port: %v", err)
	}

	if fake == nil {
		fake = newFakeGitHub()
	}
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "bastion.db"))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secretStore := secrets.NewMemoryStore()
	awsFake := newFakeAWS()
	service, err := connections.NewService(db, secretStore,
		connections.WithGitHubFactory(
			func(string) (connections.GitHubClient, error) { return fake, nil },
		),
		connections.WithAWSFactory(
			func(profile, region string) (connections.AWSClient, error) {
				awsFake.setCall(profile, region)
				return awsFake, nil
			},
		),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// No sources or scanners: a queued scan fails its pipeline quickly, which
	// is all the API tests need (the endpoint contract, not scanning).
	bus := events.NewBroker()
	scanManager, err := jobs.New(jobs.Config{DB: db, Concurrency: 1, Events: bus})
	if err != nil {
		t.Fatalf("jobs.New: %v", err)
	}
	t.Cleanup(func() { _ = scanManager.Close() })

	reportOptions := testEPSSOption(feed)
	if fake.pullRequestFactory != nil {
		reportOptions = append(reportOptions, reports.WithGitHub(fake.pullRequestFactory, fakeGitHubTokens{}))
	}
	if !fake.scanEnqueuerOff {
		reportOptions = append(reportOptions, reports.WithScanEnqueuer(scanManager))
	}
	reportService, err := reports.NewService(db, reportOptions...)
	if err != nil {
		t.Fatalf("reports.NewService: %v", err)
	}
	licencePolicyService, err := licencepolicy.NewService(db)
	if err != nil {
		t.Fatalf("licencepolicy.NewService: %v", err)
	}
	preferencesService, err := preferences.NewService(db)
	if err != nil {
		t.Fatalf("preferences.NewService: %v", err)
	}
	notificationsService, err := notifications.New(notifications.Config{
		DataDir: t.TempDir(),
		DB:      db,
		Secrets: secretStore,
		Reports: reportService,
		BaseURL: "http://127.0.0.1:" + strconv.Itoa(port),
	})
	if err != nil {
		t.Fatalf("notifications.New: %v", err)
	}
	llmService, err := localllm.New(localllm.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("localllm.New: %v", err)
	}

	assetService, err := assets.NewService(db,
		assets.WithScanManager(scanManager),
		assets.WithGitHub(
			func(string) (assets.RepoClient, error) { return fake, nil },
			fakeTokens{},
		),
	)
	if err != nil {
		t.Fatalf("assets.NewService: %v", err)
	}

	logs := &syncBuffer{}
	if checker == nil {
		checker = update.New(update.Config{
			CurrentVersion: "test-version",
			DataDir:        t.TempDir(),
			CacheDir:       t.TempDir(),
			Getenv:         func(string) string { return "" },
		})
	}
	sastService := opengrep.New(opengrep.Config{DataDir: t.TempDir(), ModulesDir: t.TempDir()})
	if sast != nil {
		sastService = sast
	}
	cfg := Config{
		Version:       "test-version",
		Port:          port,
		Logger:        slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Connections:   service,
		Reports:       reportService,
		Assets:        assetService,
		Events:        bus,
		Update:        checker,
		TrivyDB:       manager,
		EPSS:          feed,
		SecurityNews:  news,
		Outdated:      outdated,
		SAST:          sastService,
		LicencePolicy: licencePolicyService,
		Preferences:   preferencesService,
		Notifications: notificationsService,
		LLM:           llmService,
		MCP: MCPSetup{
			Command: "/opt/bastion/bin/bastion",
			Args:    []string{"mcp", "--data-dir", filepath.Join(t.TempDir(), "data")},
		},
	}
	for _, apply := range mutate {
		apply(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ts := httptest.NewUnstartedServer(srv.Handler())
	_ = ts.Listener.Close()
	ts.Listener = ln
	ts.Start()
	t.Cleanup(ts.Close)

	return &testServer{
		Server:      srv,
		url:         ts.URL, // http://127.0.0.1:<port>
		logs:        logs,
		db:          db,
		secretStore: secretStore,
		github:      fake,
		aws:         awsFake,
		scanManager: scanManager,
		events:      bus,
		client: &http.Client{
			// Redirects are asserted, not followed.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Timeout: 5 * time.Second,
		},
	}
}

// testEPSSOption avoids boxing a typed nil *epss.Service into a non-nil
// reports.EPSSLookup, which would make the service call Lookup on nil.
func testEPSSOption(feed *epss.Service) []reports.Option {
	if feed == nil {
		return nil
	}
	return []reports.Option{reports.WithEPSS(feed)}
}

// listenerPort returns the port a test listener bound to.
func listenerPort(t *testing.T, ln net.Listener) (int, error) {
	t.Helper()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %q is not TCP", ln.Addr())
	}
	return addr.Port, nil
}

// do sends a request to the test server and returns the response. body may be
// nil. The caller closes the body.
func (ts *testServer) do(t *testing.T, method, path string, mutate func(*http.Request)) *http.Response {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), method, ts.url+path, http.NoBody)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if mutate != nil {
		mutate(req)
	}
	resp, err := ts.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// login performs the token exchange and returns the session cookie.
func (ts *testServer) login(t *testing.T) *http.Cookie {
	t.Helper()

	resp := ts.do(t, http.MethodGet, "/?t="+ts.token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token exchange: status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("token exchange: got %d cookies, want 1", len(cookies))
	}
	return cookies[0]
}

// refreshTarget returns the URL the token-exchange page refreshes to.
func refreshTarget(t *testing.T, resp *http.Response) string {
	t.Helper()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read exchange page: %v", err)
	}
	_, rest, ok := strings.Cut(string(body), `content="0; url=`)
	if !ok {
		t.Fatalf("exchange page has no refresh: %s", body)
	}
	target, _, _ := strings.Cut(rest, `"`)
	return html.UnescapeString(target)
}

// withCookie attaches the session cookie to a request.
func withCookie(cookie *http.Cookie) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(cookie) }
}

// readProblem decodes an RFC 9457 problem+json body.
func readProblem(t *testing.T, resp *http.Response) gen.Problem {
	t.Helper()

	if got, want := resp.Header.Get("Content-Type"), "application/problem+json"; got != want {
		t.Fatalf("Content-Type = %q, want %q", got, want)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var problem gen.Problem
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem %q: %v", body, err)
	}
	return problem
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// logLines returns the captured log lines, decoded from JSON.
func (b *syncBuffer) logLines(t *testing.T) []map[string]any {
	t.Helper()

	var lines []map[string]any
	scanner := bufio.NewScanner(strings.NewReader(b.String()))
	for scanner.Scan() {
		var line map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			t.Fatalf("log line %q is not JSON: %v", scanner.Text(), err)
		}
		lines = append(lines, line)
	}
	return lines
}

// waitForServer blocks until the server answers, so tests do not race the
// listener goroutine.
func waitForServer(t *testing.T, client *http.Client, url string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(url + "/api/health")
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server at %s did not come up", url)
}
