# Install-time guard — implementation plan (issue #206)

- **Issue:** #206 · **Design note:** `docs/design/install-guard.md` (now matches the agreed answers)
- **Predecessor:** ADR-008 (`.pm/decisions/ADR-008-local-malware-index.md`) — the local OSSF index
- **Convention note:** the repo has no `docs/plans/`; durable planning lives in `.handoff/` (this
  file is local and gitignored, per `.handoff/PLAN.md`). If a committed plan is wanted, the
  natural home is `docs/design/` beside `install-guard.md` — flag that to the human before
  committing anything.
- **Status:** implemented in v0.7; M4 documents it.

## Status

| Milestone | PR | State |
|---|---|---|
| M0 — read-only inventory | #246 | merged |
| M1 — npm shim | #247 | merged |
| M2 — pnpm, yarn, bun, npx, bunx | #248 | merged |
| M2 — pip, uv, pipx, uvx | #249 | merged |
| M3 — CI action and `guard refresh` | #250 | merged |
| M4 — docs | this PR (`docs/206-m4-guard-docs`) | in review |

## 1. Scope and non-goals

Ship `bastion guard <pm> <args…>` — a package-manager shim that (1) runs a read-only static
pass over the manifest in front of you, (2) matches the requested packages and the machine's
extension/MCP inventory against the local ADR-008 index, and (3) prints a verdict then either
blocks or execs the real package manager. Plus a read-only `bastion guard inventory` report.

Agreed answers this plan encodes:

1. **MCP resolution: exact only** — `npx`/`bunx` → npm, `uvx`/`pipx run` → PyPI (pinned version
   when present). Any other `command` is listed as **unresolved**, never guessed.
2. **Extensions: VS Code + forks only** (Cursor, Windsurf, VSCodium). JetBrains and others out.
3. **CI/Action defaults fail-closed**; interactive defaults fail-open; `strict: false` opts out.
4. **7-day staleness default; a match always fails closed** even on a stale index; staleness
   changes only how a *miss* is treated.
5. **Static pass = install hooks, `.npmrc` registry overrides, git/tarball deps.** No general
   manifest linting.

Non-goals (unchanged from the design note): not a sandbox; does not catch installs that bypass
the shim; no loopback registry proxy; no per-ecosystem plugin packaging; no `bastion serve`
inventory endpoint in this plan (the shim and `inventory` command read it; exposing it over the
API is a later, separate change).

## 2. Hard constraints

- **No new outbound network calls.** The guard only reads local files and reuses the two ADR-008
  calls (`api.github.com …/commits/main`, `codeload.github.com …/tar.gz/<sha>`), which are already
  listed in `docs/wiki/Network-Calls.md`. Exec'ing the real package manager is the package
  manager's own traffic, not bastion's — call this out in the docs milestone.
- **Stdlib + existing deps only** (`cobra`, `golang.org/x/mod/semver` already in the graph). No
  new Go or npm dependency; a new one needs a one-line justification (CONTRIBUTING.md).
- **Tests make no live calls** — external seams behind interfaces/fakes, fixture home dirs, the
  existing `httptest` + injected-clock pattern from `internal/malwaredb/helpers_test.go`.
- `CGO_ENABLED=0`; the shim's exec path is `exec.LookPath` + `syscall.Exec` (no shell).
- Respect §4.2: `internal/guard` may import `malwaredb`/`findings`/`app`; it must not import
  `internal/scanners/*` libraries.

## 3. Architecture

### 3.1 New match primitive on `malwaredb`

The existing `Service.Match` is wrong for the guard on two counts: it maps ecosystem names
through `osv.Ecosystem` (which has **no** `vscode` / `vscode:open-vsx.org` entry, so extension
records can never match), and when the cache is absent it does a **foreground** `Refresh`
(bounded 10 min) — a shim must never block an install on the network.

Add `internal/malwaredb/match_package.go`:

```go
// Match is one malicious-package advisory that names a package.
type Match struct {
    ID      string // "MAL-…"
    Summary string
}

// MatchPackage reports the advisories naming ecosystem/name/version in the cached
// index. It never downloads: checked is false when the index is enabled but no cache
// exists, so a caller can tell "clean" from "could not check". ecosystem is the raw
// OSV string (npm, PyPI, Go, vscode, vscode:open-vsx.org, …), not a Trivy name.
func (s *Service) MatchPackage(ctx context.Context, ecosystem, name, version string) (matches []Match, checked bool, err error)
```

Implementation reuses `currentIndex()` (cache load, no network), `normalizeName`, and
`advisory.affected` — a thin wrapper, not new matching logic. A version-less name matches every
advisory naming the package and marks the match `Unpinned`; the guard blocks on an unpinned match,
because it cannot prove the requested version is clean. Add
`internal/malwaredb/match_package_test.go`.

The guard triggers the daily-budgeted *background* refresh via the existing `Status()`, never a
foreground download, and computes staleness from `Snapshot().BuiltAt` against `--allow-stale`.

### 3.2 New package `internal/guard/`

| File | Responsibility |
|---|---|
| `guard.go` | Public `Request`/`Result`/`Verdict` types; the orchestrate-and-decide entry point. |
| `inventory.go` | Read editor extensions (`extensions.json` + per-extension `package.json`) and MCP `mcpServers` configs → `[]InventoryEntry`. Parsed with size/path budgets, never executed. |
| `static.go` | npm-family static pass: install hooks, `.npmrc` registry overrides, git/tarball deps → `[]ReviewSignal`. |
| `resolve.go` | Turn `pm` + args (+ `package.json`/lockfile when no package args) into `[]PkgSpec`. |
| `match.go` | Match requested specs and resolved inventory entries via `malwaredb.MatchPackage`. |
| `policy.go` | Pure function: verdict from matches/`checked`/staleness/`--strict`/CI-default. |
| `run.go` | Exec seam (`exec.LookPath` + `syscall.Exec`) behind an interface; stderr verdict; exit path. |

Core types:

```go
type PkgSpec struct{ Ecosystem, Name, Version string }
type InventoryEntry struct {
    Kind      string // "extension" | "mcp"
    Source    string // e.g. "~/.vscode/extensions", "claude_desktop_config.json"
    Ecosystem string // "vscode", "vscode:open-vsx.org", "npm", "PyPI", "" when unresolved
    Name      string
    Version   string
    Unresolved string // non-empty when the MCP command could not be resolved exactly
}
type ReviewSignal struct{ Level, Message string } // "warn"; never blocks by itself
type Verdict struct {
    Proceed  bool
    Blocked  bool
    Checked  bool // false => "could not check" (missing index)
    Stale    bool
    Matches  []malwaredb.Match
    Signals  []ReviewSignal
    Reason   string
}
```

### 3.3 CLI surface

New `cmd/bastion/guard.go`, registered in `main.go` (`root.AddCommand(newGuardCmd(opts))`).

```
bastion guard inventory [--format json|table] [--extensions-root <dir>]
bastion guard <pm> <pm-args…>          # pm ∈ {npm, pnpm, yarn, bun, pip, uv}
                                        # plus executors in milestone c: npx, bunx, pipx, uvx
Shared shim flags:
  --strict                fail closed anywhere
  --allow-stale <dur>     staleness threshold for misses (default 168h = 7d)
  --offline               never trigger the background refresh
  --no-guard              exec the pm unguarded (escape hatch)
  --check                 print the verdict and exit without exec (dry run)
```

Exit codes (extend `exitCode` in `main.go`): `0` proceed/clean, `1` error, `2` reserved for the
existing `--fail-on` threshold, `3` guard blocked (`errGuardBlock` sentinel). CI maps `3`.

### 3.4 Shim data flow

1. cobra hands `pm` + args through to `guard.Run`.
2. **Static pass** (npm-family only; `pip`/`uv` skip it in v1) on the CWD: read `package.json`
   and `.npmrc`; emit `ReviewSignal`s for `postinstall`/`preinstall` scripts, a `.npmrc` that
   re-enables scripts or points at a non-default registry, and git/tarball dependency specs.
3. **Resolve** requested packages: from args (`install pkg@1.2.3`), or from `package.json`
   (+ lockfile for pinned versions) when `install`/`ci` carry no package args.
4. **Inventory** (best-effort, budgeted): read editor extensions and MCP `command`/`args`, recover
   exact `npx`/`bunx`/`uvx`/`pipx run` package names, mark everything else unresolved.
5. **Match** every spec and every resolved inventory entry via `MatchPackage`; `checked` false if
   no index exists.
6. **Policy** (pure, unit-tested): any match → `Blocked` (always fails closed). No match +
   `checked` + not stale → proceed. No match + (`!checked` or stale) → warn+proceed unless
   `--strict`/CI-default → blocked. `--no-guard` → proceed.
7. **Verdict to stderr**, then either exit `3` (blocked) or `exec.LookPath` + `syscall.Exec` the
   real `pm` with the original args (transparent stdout/stdin/exit).

## 4. Milestones (each an independently mergeable PR)

### M0 — read-only inventory: `bastion guard inventory`

**Goal.** Ship the read-only inventory and the `MatchPackage` primitive; no exec path yet.

**Files.**
- Add `internal/malwaredb/match_package.go` + `match_package_test.go`.
- Add `internal/guard/inventory.go`, `internal/guard/match.go`, `internal/guard/guard.go`
  (types only), and `internal/guard/inventory_test.go`, `match_test.go`.
- Add `cmd/bastion/guard.go` (only the `guard` parent + `inventory` subcommand) and register it
  in `cmd/bastion/main.go`.
- Add fixtures `testdata/guard/home/.vscode/extensions/…`, `…/claude_desktop_config.json`,
  `…/.mcp.json`, `…/.cursor/mcp.json`, and a small prebuilt index fixture (or reuse
  `malwaredb`'s archive helper) under `testdata/guard/`.
- Update `docs/wiki/Network-Calls.md` with one line: `bastion guard` adds no new calls; it
  reuses the ADR-008 index.

**CLI.** `bastion guard inventory [--format json|table] [--extensions-root <dir>]` lists each
editor extension (publisher/name/version, enabled/disabled) and each MCP server (resolved
package or `unresolved`), each with its index match (`MAL-…` or clean/`unchecked`).

**Data flow.** `inventory.ReadEditors(root)` + `inventory.ReadMCPServers(paths)` → entries →
`malwaredb.MatchPackage` per entry → JSON/table to stdout. `--extensions-root` and the MCP
paths are resolved from `os.UserHomeDir()`/`os.UserConfigDir()` at the CLI layer only; the
readers take explicit roots so tests pass fixture dirs (no real `$HOME`).

**Test plan (fakes, no network).**
- Readers against `testdata/guard/home/…` fixtures: disabled-set filtering, malformed/missing
  files → empty not error, budgets (a giant `package.json` is truncated/skipped), `env` never
  read.
- `MatchPackage` with an in-memory index built from the existing archive fixture: npm hit, PyPI
  PEP-503 hit, `vscode`/`vscode:open-vsx.org` hit (the case `Match` cannot reach), miss, `checked
  == false` on empty cache, version-less → every named advisory, marked unpinned.
- Golden test for `--format json` output (`testdata/guard/inventory.golden.json`, `-update` to
  refresh, matching §9.5).

**Acceptance.**
- `bastion guard inventory --format json` on a fixture home is stable and names matches.
- No network: grep the diff for `http`/`client.Do` outside `malwaredb` (which is unchanged here).
- `make check` passes (gofmt, golangci-lint, go test, build).

**Risks.** Windows/macOS/Linux path differences for Claude Desktop/VS Code — mitigate by
resolving paths only at the CLI layer and testing readers on injected roots; a wrong default
path yields "not found", never an error.

### M1 — npm shim: `bastion guard npm …`

**Goal.** The static pass + resolution + match + exec path for npm, with the full fail policy
and flags. This is the load-bearing milestone.

**Files.**
- Add `internal/guard/static.go`, `resolve.go`, `policy.go`, `run.go` + `*_test.go`.
- Extend `cmd/bastion/guard.go` with the `npm` subcommand and the shared flags; extend
  `exitCode` in `main.go` for code `3`.
- Fixtures `testdata/guard/project/package.json`, `package-lock.json`, `.npmrc` (hook,
  registry-override, git/tarball variants).

**CLI.** `bastion guard npm install [pkg@ver…]`, `bastion guard npm ci`, with
`--strict`/`--allow-stale`/`--offline`/`--no-guard`/`--check`.

**Data flow.** §3.4 with `pm == npm`.

**Test plan (fakes, no network).**
- Static pass: fixture `package.json` with `preinstall`/`postinstall`, a `.npmrc` with a
  registry override or `ignore-scripts=false`, git (`github:user/repo`) and tarball deps →
  expected `ReviewSignal`s; a clean fixture → none. Golden output.
- Resolution: `install pkg@1.2.3` → one spec; bare `install` → specs from `package.json` +
  lockfile; scoped names (`@scope/pkg`) and PEP-503/npm case normalization.
- Policy (pure table-driven): match → blocked even when `Stale`; miss+checked+not-stale →
  proceed; miss+stale → proceed unless strict; miss+unchecked → proceed unless strict;
  `--no-guard` → proceed always.
- Exec: the seam is a fake `execer`; assert the fake receives `npm` + the original args; assert
  the real `LookPath`+`Exec` code is the only path and is not invoked in tests (inject a fake
  via a `Config` field, mirroring `malwaredb.Spawn`).
- `run_test.go` end-to-end with an in-memory index + fake exec: a malicious `left-pad` blocks
  with exit `3` and never calls the execer; a clean install calls it.

**Acceptance.**
- `bastion guard npm install left-pad@1.0.0` (index seeded with MAL-2026-0001) exits `3` and
  does not run npm; a clean package execs npm transparently.
- `--check` prints the verdict JSON/table and exits without exec.
- `make check` passes; no new outbound call.

**Risks.** `syscall.Exec` drops Go-side cleanup (deferred logging) — acceptable (process is
replaced); the verdict is flushed to stderr before exec. Lockfile parsing must be
best-effort/tolerant (a malformed lockfile degrades to "could not resolve", not a crash).

### M2 — other package managers: pnpm/yarn/bun, pip/uv (+ npx/bunx/pipx/uvx)

**Goal.** Reuse the M1 engine across the rest of the surface; add exact executor resolution.

**Files.**
- Extend `internal/guard/resolve.go` (per-pm arg conventions; `pip install -r requirements.txt`
  and `uv pip install`/`pyproject.toml`/`requirements.txt` as the PyPI sources), and
  `cmd/bastion/guard.go` subcommands.
- Extend `internal/guard/inventory.go` if the MCP resolver needs to share code with the
  executor resolution (single `resolveCommand(command, args)` used by both).
- Fixtures for `requirements.txt`, `pyproject.toml`, `pnpm-lock.yaml`, `yarn.lock`,
  `bun.lockb` (minimal, or degrade gracefully when lockfiles are absent).

**CLI.** `bastion guard {pnpm,yarn,bun,npx,bunx} …` and `bastion guard {pip,uv,pipx,uvx} …`,
same shared flags.

**Data flow.** Static pass only for the npm-family; `pip`/`uv` skip it (no `.npmrc`/hooks
analogue in v1). Resolution maps `npx`/`bunx` → npm, `uvx`/`pipx run` → PyPI (exact, pinned
version when present) — the same resolver the MCP inventory uses, so both agree.

**Test plan.** Per-pm resolution golden tests; executor resolution table (each of
`npx -y pkg`, `npx pkg@1.2.3`, `bunx pkg`, `uvx pkg`, `pipx run pkg`, and an unresolvable
`command` like `/usr/local/bin/tool`); one end-to-end run per pm against the fake execer.

**Acceptance.** Every listed pm runs through the same match+policy path with a green `make check`;
no new dependency; executor resolution is exact-only.

**Risks.** `bun.lockb` is binary — prefer reading `package.json`/`bun.lock`-less resolution and
degrade to "could not resolve" rather than parsing a binary format; PyPI version extraction
from `requirements.txt` is best-effort (constraints are ignored, not guessed).

### M3 — CI / GitHub Action integration (strict default)

**Goal.** A composite action that runs the guard fail-closed in CI, with `strict: false` opt-out,
a headless index-enable path, and index caching.

**Files.**
- Add `guard/action.yml` (sibling to `action.yml`), reusing the existing "Install bastion" step
  pattern (checksum-verified release download).
- Add `cmd/bastion/guard.go` subcommand `bastion guard refresh` (foreground `malwaredb.Refresh`,
  reporting the built SHA/count) — needed so CI can build the index before the strict step.
- Update `docs/wiki/Network-Calls.md` and the README "Network calls" table: the Action enables
  the existing opt-in index and warms it; still no new call.

**Action inputs.** `version` (pin), `pm` (default `npm`), `command` (default `ci`),
`strict` (default `"true"`; `"false"` opts out), `allow-stale` (default `168h`), `cache`
(default `"true"`).

**Steps.**
1. Install bastion (pinned, checksummed).
2. Enable the index headlessly: write `{"enabled":true}` to
   `$BASTION_DATA_DIR/malware-index-settings.json` (a temp data dir) — **no bastion code change**;
   this is the same consent file the UI writes, so consent semantics are untouched.
3. `actions/cache` on `<cache>/malware-index`, keyed by weekly week (mirroring the trivy step)
   with a bare `restore-keys` fallback.
4. `bastion guard refresh` (idempotent; bounded 10 min) so a cold cache is built before the
   strict step.
5. `bastion guard <pm> <command> --strict --allow-stale …`; exit `3` fails the step with a clear
   message; `strict: false` drops `--strict`.

**Test plan.** The action is YAML and can't run in `go test`; verify by hand/dry-run and keep
the policy it drives unit-tested (already in M1). Add a CI smoke job on the repo itself that runs
the action with `strict: false` against a benign fixture so regressions surface in CI.

**Acceptance.** A PR adding a known-malicious dep fails the guard step (exit 3); `strict: false`
lets it proceed; a warm cache skips the 48 MB download on re-runs.

**Risks.** First-run cold cache in strict mode would block on a missing index — the `refresh`
step is the mitigation and must run before the guard step. GitHub-hosted runners' `actions/cache`
restore can be skipped on cache miss; the `refresh` step is the fallback. Headless consent via
the settings file must be documented so nobody mistakes it for a new network call.

### M4 — docs

**Files.** `README.md` (a short "Install-time guard" section + `Network calls` row), the
`docs/wiki/` pages that list CLI commands and network calls, and `docs/design/install-guard.md`
(final pass). Reference issue #206 and the `strict`/CI semantics explicitly.

**Acceptance.** Every new behavior is described; the "no new outbound calls" claim is stated;
`make check` unaffected.

## 5. Cross-cutting decisions

- **Consent:** the guard reads the same `malware-index-settings.json` (missing → off) and
  `osv-settings.json`; no third consent file. `--strict`/`--allow-stale` are per-invocation.
- **Staleness is computed from `Snapshot().BuiltAt`** against `--allow-stale`; the background
  refresh is triggered via `Status()` and never blocks the shim.
- **Verdict output** goes to stderr so the exec'ed package manager owns stdout; `inventory` and
  `--check` write JSON/table to stdout.
- **`checked` is load-bearing:** "clean" and "could not check" must be distinguishable, which is
  exactly what `MatchPackage`'s second return encodes.

## 6. Verification strategy

- `make check` (web typecheck/test/build, gofmt, golangci-lint, go test, build) green on every PR.
- Golden tests for inventory JSON, static-pass signals and per-pm resolution (§9.5; `-update`
  only with a reason in the task log).
- A grep audit per PR: no new `http.Client.Do`/`net.Dial`/URL constant outside `malwaredb`; the
  only network-touching code paths remain the two ADR-008 calls.
- The M1 policy table is the single source of truth for fail-open/fail-closed/CI behavior; the
  action's `strict` default is a thin wrapper over it.

## 7. Risks

| Risk | Mitigation |
|---|---|
| `Match` can't see extension ecosystems (`osv.Ecosystem` gap) | New `MatchPackage` primitive (§3.1), not an `osv.Ecosystem` change. |
| Foreground refresh blocking an install | Guard never downloads; `Status()` background refresh only; `refresh` is a separate CI command. |
| First CI run has no index → strict blocks | `bastion guard refresh` + `actions/cache` warm step (M3). |
| Headless consent (CI) misread as a new network call | The Action writes the existing consent file; documented in M3/M4. |
| `syscall.Exec` loses deferred cleanup | Flush verdict before exec; acceptable for a shim. |
| Lockfile parsing fragility | Best-effort, tolerant; degrade to "could not resolve", never crash. |
| Cross-OS config paths | Paths resolved only at the CLI layer; readers tested on injected roots. |

## 8. Decisions (2026-12-07)

1. **Plan location:** committed as `docs/design/install-guard-plan.md`; `.handoff/` keeps the working copy.
2. **Exit code `3`** for a guard block, separate from `2` (`--fail-on` threshold).
3. **`bastion guard refresh`** is a public subcommand: the Action and CI need it to warm the index before an install. (Orchestrator's call; revisit in review if a hidden step is preferred.)
4. **`--check` dry-run** is in M1.
