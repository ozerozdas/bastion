# CLI Reference

```
bastion [flags]                  # same as `bastion serve`
bastion serve   [--port N] [--no-browser] [--concurrency N]
bastion scan    --path DIR | --repo owner/name[@ref]
                [--format json|table|sarif|cyclonedx] [--fail-on critical|high|medium|low]
                [--skip-dirs DIR]...  [--no-store]
bastion report  [--format md|html|json] [--asset ID]
bastion doctor  [--json]
bastion guard inventory [--format json|table] [--extensions-root DIR]
bastion guard refresh [--format table|json]
bastion guard npm [--strict] [--allow-stale DUR] [--offline] [--no-guard]
                  [--check] [--format table|json] <npm args…>
bastion guard pnpm|yarn|bun|npx|bunx
                  [--strict] [--allow-stale DUR] [--offline] [--no-guard]
                  [--check] [--format table|json] <args…>
bastion guard pip|uv|pipx|uvx
                  [--strict] [--allow-stale DUR] [--offline] [--no-guard]
                  [--check] [--format table|json] <args…>
bastion version
```

## Global flags

These work with every subcommand.

| Flag | Default | Meaning |
|---|---|---|
| `--data-dir` | platform config dir | Where `bastion.db` lives |
| `--cache-dir` | platform cache dir | Vulnerability DBs and temporary workspaces |
| `--log-format` | `text` | `text` or `json` |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |

See [Configuration and Paths](Configuration-and-Paths.md) for defaults and environment variables.

## `bastion serve`

Starts the local web UI. This is also what plain `bastion` does.

| Flag | Default | Meaning |
|---|---|---|
| `--port` | random free port | Port on `127.0.0.1` |
| `--no-browser` | off | Print the URL but don't open a browser |
| `--concurrency` | `2` | Maximum scans running at once |

## `bastion scan`

Scans one target without the UI and prints the findings.

| Flag | Meaning |
|---|---|
| `--path DIR` | Scan a local directory |
| `--repo owner/name[@ref]` | Scan a GitHub repo (default branch unless `@ref` is given). Token comes from a saved connection or `BASTION_GITHUB_TOKEN` |
| `--format` | `json` (default), `table`, `sarif` or `cyclonedx` (CycloneDX 1.6 SBOM, also downloadable from **Projects → Scans**) |
| `--fail-on SEVERITY` | Exit `2` if an open finding is at or above this severity |
| `--skip-dirs DIR` | Skip a directory; repeat for more |
| `--no-store` | Do not touch the database (ideal for CI) |
| `--quiet` | Do not print scan progress on stderr |

Give exactly one of `--path` or `--repo`.

The local malware index is off by default. When it is on in the data directory this scan
uses and no index is cached, `bastion scan` downloads and builds it first (~48 MB, bounded
at 10 minutes). CI is unaffected unless it is enabled there.

Progress is printed to stderr as plain lines (`trivy: running…`, `trivy: waiting for vulnerability database…`, `trivy: succeeded (4s)`, `osv: failed: <reason>`); stdout carries only the selected format. `--quiet` silences them.

```sh
# Human-readable scan of the current directory
bastion scan --path . --format table

# A GitHub repo's default branch, as JSON
bastion scan --repo ozerozdas/bastion --format json
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan finished; nothing at or above `--fail-on` |
| `1` | The scan itself failed (bad flags, network, scanner error, …) |
| `2` | Scan finished and found an open finding at or above `--fail-on` |

This lets CI tell "findings found" from "the scan broke".

## `bastion report`

Prints one snapshot of the fleet: coverage per project, open findings by severity, SLA
status, triage decisions with their reason and expiry, active suppression rules and the
licence policy. The Markdown and HTML documents show each project's last scan and its
failed scanners; the full scanner-run list is in JSON, under `coverage.assets[].scanners`.
It is the same document `GET /api/reports/snapshot` serves to the web UI.

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `md` | `md` (Markdown), `html` (one self-contained page) or `json` |
| `--asset ID` | whole fleet | Report on one project by id; asset names are not resolved |

It makes no network call, so it works offline and in CI. Like every other command it opens
the local database, and applies pending schema migrations as `bastion doctor` does. The
output is deterministic: the same database produces the same bytes, apart from the
generated-at line (the `generated_at` field in JSON), which carries the snapshot's
timestamp in UTC.

The report contains finding details as scanned (titles, paths, messages), which can include
local filesystem paths and repository names — review it before sharing it outside your
team.

```sh
# Markdown for every project
bastion report

# One project as a self-contained page
bastion report --asset 3 --format html > report.html

# Machine-readable, for a pipeline
bastion report --format json > report.json
```

## `bastion doctor`

Prints paths, versions, keyring availability and database health. Use `--json` for
scripting. First thing to run when something is wrong — see [Troubleshooting](Troubleshooting.md).

## `bastion guard inventory`

Lists what is installed on this machine and matches each entry against the local
malware index:

- **Editor extensions** — the extensions under every installed editor's
  `extensions` directory: VS Code (`~/.vscode/extensions`), Cursor
  (`~/.cursor/extensions`), Windsurf (`~/.windsurf/extensions`) and VSCodium
  (`~/.vscode-oss/extensions`). A missing directory is skipped silently, so an
  editor that is not installed adds nothing to the report. Each row names the
  editor it came from. Extensions are listed enabled and disabled alike: each
  extension's `package.json` supplies its publisher, name and version, while the
  `extensions.json` entry says whether it is enabled.
- **MCP servers** — the `mcpServers` entries in Claude Desktop's
  `claude_desktop_config.json`, the project's `./.mcp.json`, `~/.cursor/mcp.json`
  and `~/.codeium/windsurf/mcp_config.json`. Only `command` and `args` are read;
  `env` values (tokens and keys) are never read, printed or matched.

A server resolves to a package only when the mapping is exact: `npx`/`bunx` to
npm, `uvx` and `pipx run` to PyPI, with a pinned version when the argument pins
one. Anything else is reported as `unresolved` instead of guessed. The command
never executes an extension or an MCP server.

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `table` | `table` or `json` |
| `--extensions-root DIR` | every editor root above | Read one custom extensions directory instead, labelled `custom` |

The table has an `EDITOR` column, and each JSON entry carries an `editor` field
(empty for MCP rows, which are not tied to an editor root). Both formats list the
extension roots that were actually scanned (`extension_roots` in the JSON); a
root that does not exist is not listed.

The report says `clean` for a package the cached index checked and names the
`MAL-…` advisories it matched; `unchecked` means the index is off or has no cache,
so "clean" and "could not check" stay distinguishable. The index is **stale** once
the cached snapshot is more than seven days old (`index_stale` and `index_age` in
the JSON): an entry that did not match is then reported as `stale` instead of
`clean`, while a match still counts however old the index is. The inventory makes
**no network call** and never builds the index; turn the local malware index on in
the UI to match entries. Exit code `0` is a completed report, `1` an error; code `3`
is a guard block, described under `bastion guard npm`.

## `bastion guard refresh`

Downloads and rebuilds the local malware index in the foreground. It is the step a
CI job runs before a strict guard invocation, so a cold runner has an index to match
against instead of failing closed on "could not check".

The index is opt-in and `refresh` never turns it on: it exits `1` unless
`malware-index-settings.json` says `{"enabled": true}` — the same file the web UI
writes when you turn the local malware index on. In a headless job, write that file
into the job's data directory. It makes the two documented snapshot requests ([Network
Calls](Network-Calls.md)): the dataset commit lookup and, only when it moved, the
archive (~48 MB), bounded at ten minutes. Inside the daily budget it reuses the cached
index and reports it unchanged.

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `table` | `table` or `json` |

The table prints one line: `malware index: updated <sha>, built <time>, N advisories
over M package names`. The JSON report carries `sha`, `built_at`, `count`, `packages`,
`unevaluable` and `updated`. Exit `0` is a refreshed or reused index, `1` an error —
including the index being off or the download failing.

## `bastion guard npm`

Runs npm behind the install-time guard:

```sh
bastion guard npm install left-pad@1.0.0
bastion guard npm ci
bastion guard npm --strict --check install lodash
```

The guard's own flags must come **before** the npm command. Everything from the
npm command onward is forwarded unchanged — including npm's own `--offline`, so
the shim never strips an option npm understands.

bastion's global flags — `--data-dir`, `--cache-dir`, `--log-format` and
`--log-level` — work both before `guard npm` and immediately after `npm`:

```sh
bastion --data-dir ./state guard npm install left-pad@1.0.0
bastion guard npm --data-dir ./state install left-pad@1.0.0
```

The shim applies them to bastion itself and never forwards them to npm. An
option after the npm command always belongs to npm.

npm's `--prefix DIR` / `-C DIR` is honoured wherever npm accepts it: the static
pass, `package.json` and `package-lock.json` are read from that project instead
of the working directory. npm 11's `--allow-scripts` package names are checked
like any other requested package, including in a global install
(`npm install -g --allow-scripts esbuild`).

Before npm runs, the guard:

1. **Runs a read-only static pass** over the project's `package.json` and
   `.npmrc`. It reports install hooks (`preinstall`, `install`, `postinstall`),
   a `.npmrc` that points at another registry or sets `ignore-scripts=false`, and
   dependencies that are git or tarball references. These are warnings only:
   they never block by themselves.
2. **Resolves what would install.** `install`/`i`/`add` and `update`/`up`/`upgrade`
   use the package arguments; without arguments, and for `ci`, every package in
   `package-lock.json` (transitive dependencies included) plus any
   `package.json` dependency the lockfile does not pin; with no usable
   `package-lock.json` the transitive set is invisible, so the resolution is
   incomplete (as for pnpm, yarn and bun). A package named without
   an exact version is matched against every advisory for that name, and the
   report then says what the advisory covers
   (`— malicious versions: 3.3.6, >= 3.3.0 < 3.3.7; pin a version to check it`,
   or `— all versions`) so an unpinned request is not just a bare id. An
   argument that is not a registry package (a git URL, a tarball, a local path),
   an npm option the guard does not recognize, and `npm exec`/`npm x` make the
   resolution **incomplete**: reported as `not matched`, never guessed.
3. **Matches** those packages and the resolved extension/MCP inventory against
   the local malware index. This adds no network call: with the index on, the
   guard may start the same daily-budgeted background refresh the rest of
   bastion uses; `--offline` suppresses even that.
4. **Prints a verdict** and then either exits `3` or replaces itself with npm
   (`exec`), so stdout, stdin and the exit status are npm's.

| Flag | Default | Meaning |
|---|---|---|
| `--strict` | off | Fail closed when the index is missing or older than `--allow-stale` |
| `--strict=false` | — | Explicitly opt out of the `CI` fail-closed default for this invocation; a match still blocks |
| `--allow-stale DUR` | `168h` | How old the index may be before a miss counts as stale |
| `--offline` | off | Never trigger the background index refresh (also forwarded to npm) |
| `--no-guard` | off | Run npm unguarded (escape hatch) |
| `--check` | off | Print the verdict and exit without running npm |
| `--format` | `table` | `table` or `json` report format (with `--check`) |

In the JSON report an unpinned match carries the same coverage as
`affected_versions` (exact versions followed by readable ranges) and
`all_versions`.

The fail policy:

- A **known malware match always blocks**, even on a stale index, and exits `3`
  without running npm.
- A **miss on a fresh, available index** proceeds.
- A **missing or stale index** warns and proceeds interactively. With
  `--strict`, or when `CI` is set, it fails closed instead. `--strict=false`
  overrides the `CI` default for this invocation.
- An **incomplete resolution** warns and proceeds interactively; with
  `--strict`, or when `CI` is set, it fails closed. `--strict=false` overrides
  the `CI` default; a malware match still blocks.
- `--no-guard` proceeds without checking.
- With nothing to check (for example `bastion guard npm run build` on a machine
  with no installed inventory), the guard proceeds and still reports static
  signals.

`--check` writes the verdict to stdout instead of stderr and does not exec; a
blocked verdict still exits `3`. Exit code `0` is a pass or a dry run, `1` an
error (including npm not being found on `PATH`), and `3` a guard block.

The guard is best-effort: it only sees installs that go through it. Direct
`npm install`, installs triggered by an editor, and `npx` spawned by a build
script bypass it. The same protection in CI is the
[`ozerozdas/bastion/guard` action](CI-Integration.md#guard-action), which runs this
command fail-closed and warms the index first.

## `bastion guard pnpm`, `yarn`, `bun`, `npx` and `bunx`

The same shim for the other node package managers and the two executors:

```sh
bastion guard pnpm add left-pad@1.0.0
bastion guard yarn add left-pad@1.0.0
bastion guard bun add left-pad@1.0.0
bastion guard npx --check left-pad@1.0.0
bastion guard bunx --check left-pad@1.0.0
```

The flags, the verdict report and the fail policy are the npm section's: the
guard's flags come before the manager command, the manager's arguments are
forwarded unchanged, and bastion's global flags (`--data-dir`, `--cache-dir`,
`--log-format`, `--log-level`) work both before `guard <pm>` and immediately
after the manager name. A match always blocks; a missing or stale index, or an
incomplete resolution, warns and proceeds interactively and fails closed under
`--strict` or `CI`; `--strict=false` overrides the `CI` default (never a match);
a block exits `3` without running the manager.

**pnpm, Yarn and bun** read a node project like npm. A bare install resolves the
project's lockfile pins plus the `package.json` dependencies the lockfile does
not pin:

| Manager | Lockfile read | Notes |
|---|---|---|
| pnpm | `pnpm-lock.yaml` | pnpm 5–7 (`/name/version`) and pnpm 8–10 (`name@version`) keys; a peer suffix is dropped; aliased and patched keys resolve to the package they install |
| Yarn | `yarn.lock` | Classic (v1) and Berry (v2+) formats, including indented headers; an entry whose version cannot be read makes the resolution incomplete |
| bun | `bun.lock` | The text lockfile only; `bun.lockb`, bun's older binary lockfile, is **not parsed** |

A project with a `package.json` and no readable lockfile — including a bun
project whose only lockfile is `bun.lockb` — resolves as **incomplete**: the
transitive dependencies are invisible, so a pass is not evidence of clean. A
lockfile that parses but pins nothing while `package.json` names dependencies is
treated the same way.

The install commands are each manager's own: `add`, `install`/`i`, and
`update`/`up`/`upgrade` where it exists. With no subcommand `yarn` and `bun`
install the project; bare `pnpm` prints help, so there is nothing to check. A
command that neither installs nor fetches (`pnpm run`, `yarn test`, `bun build`)
is forwarded without a check. A first token that is a `package.json` script name
(`pnpm dev`, `yarn tsc`, `bun dev`) and, for bun, an existing source file
(`bun ./index.ts`) also proceed; any other unknown subcommand is **incomplete**,
because it may fetch and run a package the guard never sees.

**Global installs** never read the project the command happens to run in, because
a global install has no project. `pnpm add -g`/`--global`, `yarn global add` and
`bun add -g` check the packages they name. `yarn global upgrade` with no package
names is incomplete (the guard keeps no global inventory); the known non-install
`yarn global bin|dir|ls|list|remove|rm` subcommands proceed, and any other
`yarn global` subcommand is incomplete.

**Fetch-and-run.** `pnpm dlx`, `pnpm exec`, `yarn dlx` and `bun x` resolve through
the same executor as `npx`: the guard checks the one package the command names
and keeps a version pin only when the argument is an exact version. **`npx` and
`bunx`** read no project and run no static pass; they check the one package they
would fetch and run.

For all of these, an unknown option, no package, several packages, a git URL or
a local path makes the resolution **incomplete** — reported as `not matched`,
never guessed.

## `bastion guard pip`, `uv`, `pipx` and `uvx`

The same shim for the Python package managers. Every package is matched as the
PyPI ecosystem:

```sh
bastion guard pip install requests==2.31.0
bastion guard pip install -r requirements.txt
bastion guard uv sync
bastion guard pipx install black
bastion guard uvx --check ruff
```

The flags, the verdict report and the fail policy are the npm section's: the
guard's flags come before the manager command, the manager's arguments are
forwarded unchanged, bastion's global flags (`--data-dir`, `--cache-dir`,
`--log-format`, `--log-level`) work both before `guard <pm>` and immediately
after the manager name, a match always blocks, and a block exits `3` without
running the manager. There is no Python static pass in this version: there is no
`.npmrc` or install-hook analogue the guard reads.

**pip** checks `install`, `download` and `wheel` (all three fetch packages).
Positional requirements are read with PEP 508: an exact `==`/`===` pin is kept,
while a range, an extras group or an environment marker leaves the name without
a version, so it is matched against every advisory for that name (the report
says which versions are affected). Extras and markers are otherwise ignored.
`-r`/`--requirement` files are read recursively within a size and file budget,
including nested `-r` includes; `-c`/`--constraint` files are read but are never
treated as installs. A local project argument (`pip install .`, `-e ./project`,
`pip install ./project[dev]`) contributes the dependencies its
`pyproject.toml` `[project].dependencies` declares, plus the requested extras;
without a lockfile its build and transitive dependencies stay invisible, so the
resolution is **incomplete**. A VCS (`git+…`), URL, local wheel/sdist or other
non-registry requirement, an unknown option, and an unknown subcommand are
likewise incomplete — reported as `not matched`, never guessed. `pip list`,
`show`, `freeze`, `uninstall` and the other read-only subcommands proceed
without a check. An alternate index (`--index-url`, `-i`, `--extra-index-url`,
`--find-links`/`-f`, also inside a requirements file) is reported as a warning
signal; the requested packages are still checked. **`python -m pip` bypasses
the shim** and is not guarded.

**uv** follows the same rules for `uv pip install` (pip's grammar) and reads
the project lockfile for the project-wide commands: `uv sync` and `uv add` (its
named packages plus the full transitive set). `uv lock` only writes the lockfile,
installs nothing, and proceeds. `uv.lock` is read as
TOML; every registry package it pins is checked at its exact version, the local
project and workspace members are skipped (their registry dependencies appear in
the lock separately), and a git or URL source adds an incomplete reason. A
missing or unreadable `uv.lock`, or one with no package entry at all, makes the
resolution incomplete. `uv tool install` checks the package it names (`--from`
names it when the positional is only the executable), `uv tool run` is `uvx`,
`uv tool upgrade` with no package names is incomplete. `uv run` inside a project
(a `pyproject.toml` here or above) syncs the project first, so it is checked like
`uv sync`, unless `--no-sync` or `--no-project` is given; outside a project a
script run has nothing to check. A script's inline metadata (PEP 723
`# /// script` block) adds its `dependencies`, and `uv run --with <pkg>`,
`--with-requirements <file>` and `--with-editable <path>` check what they add.
`uv venv` installs nothing, but `uv venv --seed` fetches pip, setuptools and
wheel, which are checked (an alternate index on the command line adds a
warning signal).

**pipx** checks `install`, `upgrade`, `inject` and `reinstall`; a `--spec` value
is the package, and `pipx inject` skips the venv name that comes first.
`pipx run` goes through the same executor resolver as the MCP inventory, so the
package the guard checks is the one the inventory reports. `pipx install-all`,
`upgrade-all`, `reinstall-all` and `runpip` read or run the installed inventory
and are incomplete; `list`, `uninstall` and the other read-only subcommands
proceed. **`uvx`** checks the one package it would fetch and run; an explicit
`--from` names that package, and an unknown option, no package, several packages
or a git/path argument is incomplete.

Guard each manager by putting the binary named `pip`/`uv`/`pipx`/`uvx` on
`PATH` in front of the real one, as with the node managers.

## `bastion version`

Prints the version.
