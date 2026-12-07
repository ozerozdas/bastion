# Design note: install-time guard against malicious packages

Status: accepted (answers agreed in #206) · Issue: #206 · Predecessor: ADR-008 (local malware index, #203)

This note decides the *shape* of the install-time guard, not its code. It assumes the
local malware index from ADR-008 exists and is opt-in, and reuses it as the matching
engine. Nothing here adds an outbound network call that is not already documented.

## Recommendation at a glance

Ship **`bastion guard <pm> <args…>`**, a package-manager **shim** that (1) runs a
read-only static pass over the manifest in front of you, (2) matches the requested
packages and the machine's extension/MCP inventory against the local malware index,
and (3) either prints a verdict or execs the real package manager. Fail **open**
interactively (warn + proceed) and **closed** in CI / `bastion`'s GitHub Action by
default; `--strict` fails closed anywhere, and a known-malware **match always fails
closed** even on a stale index. Extension and MCP-server inventory is a read-only
report the shim and `bastion serve` both expose.

## Mechanism

| Option | Verdict |
|---|---|
| **Shim** (`bastion guard npm install …`) | **Recommended for v1.** Works with no daemon running, needs no package-manager reconfiguration, one code path for all ecosystems, and gives a natural place for the read-only static pass *before* anything executes. |
| **Loopback registry proxy** | Correct in theory (catches every install, even IDE-triggered), but wrong for v1: it must stay running, the user must repoint npm/pip at it permanently (which rewrites lockfile `resolved` URLs and breaks private-registry auth), and it needs per-ecosystem registry semantics (npm, PyPI, crates, Go…). A large surface and an operational burden, for a local tool. |
| **Pre-commit / lockfile check** | Weakest. It runs *after* packages are already installed, only where hooks are wired, and can be bypassed by any flow that skips hooks. |

The shim is the only option that can also do the **static pass first** — the
read-only review a reviewer already asked for in #206: flag install hooks
(`postinstall`/`preinstall` scripts), a project `.npmrc` that re-enables scripts or
points at another registry, git/tarball dependencies, and editor tasks that run on
folder open — *before* the package manager is invoked. A known-malware match and a
first-seen hook are different signals; the shim reports both.

`bastion guard` execs the real package manager with the original args (`exec.LookPath`
+ `syscall.Exec`), so it is transparent in scripts and CI. It is a **best-effort
guard**: it only sees installs that go *through* it. Direct `npm install`, IDE-triggered
installs, and `npx`/`uv` spawned by build scripts bypass it. That is accepted and
stated (see Non-goals).

## Inventory: editor extensions and MCP servers

The guard reads two read-only inventories from the user's own machine and matches
each entry against the index. Reading is a privilege the user already has; the files
are untrusted data and are parsed with budgets, never executed.

**Editor extensions** — read `<extensions>/extensions.json` (enabled/disabled set) and
each `<extensions>/<publisher>.<name>-<version>/package.json` for `publisher`, `name`
and `version`:

| Editor | Path |
|---|---|
| VS Code | macOS `~/.vscode/extensions` · Linux `~/.vscode/extensions` · Windows `%USERPROFILE%\.vscode\extensions` |
| Cursor | `~/.cursor/extensions` |
| Windsurf | `~/.windsurf/extensions` |
| VSCodium | `~/.vscode-oss/extensions` |

Scope is **VS Code and its forks only** (Cursor, Windsurf, VSCodium); JetBrains and
other editors have no feed data, so they are out of scope — a data gap, not an
inventory gap.

All four roots are read by default; a missing one is skipped silently, and
`--extensions-root` replaces the set with one custom root. Each entry carries its
editor.

Extensions match the `VSCode` (Marketplace) and `VSCode:https://open-vsx.org` ecosystems
the dataset already carries. The publisher/name/version from `package.json` maps directly
onto those records.

**MCP servers** — read the `mcpServers` map from the clients' config files:

| Client | Path |
|---|---|
| Claude Desktop | macOS `~/Library/Application Support/Claude/claude_desktop_config.json` · Linux `~/.config/Claude/claude_desktop_config.json` · Windows `%APPDATA%\Claude\claude_desktop_config.json` |
| Project / VS Code / Claude Code | `./.mcp.json` |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |

Only the `command` and `args` are read to recover *what is executed*; `env` values
(tokens, keys) are never read, printed or matched. Resolution is **exact only**:
`npx`/`bunx` resolve to the `npm` ecosystem and `uvx`/`pipx run` to `PyPI`, with a
pinned version when one is present. Any other command — a bare binary, a shell
wrapper, a Go module path — is listed as **unresolved**, never guessed: a wrong
mapping is worse than a visible gap. The OSSF dataset has **no dedicated MCP
ecosystem today**, so MCP coverage is indirect (resolve tool → underlying package).

## Data source and network calls

Matched entirely locally against the ADR-008 index. **No new destinations.** The
guard reuses the two existing, opt-in, once-a-day calls:

- `GET api.github.com/repos/ossf/malicious-packages/commits/main` (commit SHA)
- `GET codeload.github.com/ossf/malicious-packages/tar.gz/<sha>` (snapshot, only on change)

When the guard runs with the index on but stale, it triggers the same daily-budgeted
refresh, bounded as today (10 min), and never blocks the install on the network. OSV's
online `MAL-` advisories remain available as a second source through the existing
`api.osv.dev` lookup for a richer verdict, but the guard's *decision* comes from the
local index so it works offline. Extension/MCP records are already in the index;
ADRs note they simply lack an inventory source, which this guard supplies.

## Fail-open vs fail-closed

- **Interactive default: fail open (warn + proceed).** A local guard that
  hard-blocks `npm install` because a feed failed would be intolerable day-to-day
  and would get uninstalled. A missing/stale index yields a warning ("could not
  check") and the install proceeds. This matches the existing scanner philosophy: a
  network error never fails a scan.
- **A match always fails closed**, even on a stale index. An old index still proves
  a package is malicious; it just cannot prove a package is clean. A known match
  aborts with a non-zero exit before the package manager runs, whatever the
  staleness or the fail-open default.
- **CI default: fail closed.** The GitHub Action and any CI wrapper default to
  fail-closed; the interactive shell stays fail-open. CI is where a stale or missing
  index should block. An explicit `strict: false` input opts a CI invocation back
  out.
- **`--strict`: fail closed anywhere.** For air-gapped review or the cautious: a
  match, a missing index, or a feed older than the configured threshold aborts with
  a non-zero exit before the package manager runs.
- **`--allow-stale <duration>` (default 7 days) / `--offline`:** control how old an
  index may be before a *miss* counts as "stale", and suppress the refresh so the
  guard never touches the network. Staleness changes only how a miss is treated,
  never a match.
- **`--no-guard`:** run the package manager unguarded (escape hatch, and what
  scripts that call `bastion guard` through a hook can use).

Consent follows the existing convention: the guard reads the same
`malware-index-settings.json` (missing/unreadable → **off**, fail closed) and
`osv-settings.json` (missing → **on**, unreadable/invalid → **off**). The guard does
not add a third consent file; `--strict`/`--allow-stale` are per-invocation flags, not
stored state.

## Non-goals (v1)

- Not a sandbox: `bastion guard` never promises to make an unknown package safe, only
  to match what the feeds name and to flag first-seen hooks/config.
- Does not catch installs that bypass the shim (direct `npm install`, IDE installers,
  build-spawned `npx`/`uv`). The registry proxy is the only mechanism that would, and
  it is explicitly deferred.
- Does not block or rewrite the package manager's own behavior; the shim is advisory
  unless `--strict`.
- No per-ecosystem package-manager plugin packaging in v1 (one shim, all ecosystems).

## Answers (agreed in #206, 2026-12-07)

1. **MCP resolution:** exact only — `npx`/`bunx` (npm) and `uvx`/`pipx run` (PyPI),
   with a pinned version when present. Everything else is "unresolved".
2. **Extension scope:** VS Code and its forks (Cursor, Windsurf, VSCodium) only;
   other editors are out of scope until the data exists.
3. **CI `--strict` default:** the GitHub Action / CI path defaults to fail-closed,
   the interactive shell stays fail-open, and `strict: false` opts out.
4. **Staleness:** 7-day default; a match always fails closed even on a stale index;
   staleness only changes how a miss is treated.
5. **Static-pass depth:** install hooks, `.npmrc` registry overrides, and
   git/tarball dependencies — no general manifest linting in v1.
