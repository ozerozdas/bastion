# CI Integration

`bastion scan` runs headless, so any CI runner can use it. Three flags matter:

- `--no-store` — don't create or touch a database on the runner,
- `--format sarif` — output for GitHub code scanning and other SARIF tools,
- `--fail-on <severity>` — fail the job (exit `2`) on serious findings.

The local malware index is off by default, so CI is unaffected. If it is enabled in the
data directory a job uses and no index is cached there, the first `bastion scan` downloads
the snapshot and builds the index before matching (~48 MB, bounded at 10 minutes).

## Secrets key

Secret findings are stored redacted together with an HMAC (see
[Findings](Findings.md#secrets)). The HMAC key normally lives in the OS keyring, which CI
runners don't have — provide one through the environment:

```sh
export BASTION_HMAC_KEY="$(openssl rand -base64 32)"
```

## Generic example

```sh
bastion scan --path . --no-store --skip-dirs testdata \
  --format sarif --fail-on critical > bastion.sarif
```

## GitHub Action

The repository ships a composite action. It installs a pinned release (checked against
the release's `checksums.txt`), caches the vulnerability DB weekly, runs the scan,
uploads SARIF to code scanning and then fails on the threshold:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v7
  - uses: ozerozdas/bastion@v0.6.2
    with:
      fail-on: critical        # empty: never fail on findings
      skip-dirs: |
        testdata
      # version: v0.6.2       # bastion release to install
      # upload-sarif: "true"  # false: only write bastion.sarif
```

Outputs: `sarif-file` and `exit-code` (`0` clean, `2` threshold reached). The SARIF is
uploaded before the step fails, so findings show up in code scanning either way.
[`.github/workflows/action-sample.yml`](../../.github/workflows/action-sample.yml) is a
working example.

## Guard action

The install-time guard ships as a second composite action,
`ozerozdas/bastion/guard` (source: [`guard/action.yml`](../../guard/action.yml)). It
runs a package install behind the guard and fails the step (exit `3`) when a requested
package matches the local malware index:

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@v7
  - uses: ozerozdas/bastion/guard@v0.7.0
    with:
      pm: npm               # npm, pnpm, yarn, bun, npx, bunx, pip, uv, pipx, uvx
      command: ci           # whitespace-separated arguments for the manager
      strict: "true"        # default; "false" warns instead of failing closed
      allow-stale: 168h     # a miss older than this is "could not check"
      cache: "true"         # cache the built index weekly
```

| Input | Default | Meaning |
|---|---|---|
| `version` | `v0.7.0` | bastion release to install (v0.7.0 or newer: the guard needs `bastion guard refresh`); the archive is checked against its `checksums.txt` |
| `pm` | `npm` | Package manager or executor to guard |
| `command` | `ci` | Whitespace-separated arguments passed to the manager; must not start with `-` |
| `strict` | `"true"` | `"false"` passes `--strict=false`, downgrading a missing/stale index or an incomplete resolution to a warning; a known malware match still blocks |
| `allow-stale` | `168h` | How old the cached index may be before a miss counts as unchecked |
| `cache` | `"true"` | Cache the built malware index between runs, keyed weekly |
| `github-token` | the workflow token | Sent only to the index's one GitHub API commit lookup, to avoid shared-runner rate limits; `""` keeps the lookup anonymous |

The action installs a pinned, checksum-verified bastion, points the job at temporary
data and cache directories, and writes `{"enabled": true}` to
`$BASTION_DATA_DIR/malware-index-settings.json`. That is the same consent file the UI
writes, so the opt-in semantics are unchanged — it enables the index for **that
temporary data directory only** and touches no setting on the runner or your machine.
It then caches the index weekly, runs `bastion guard refresh` (bounded at ten
minutes) so the strict step has an index, and finally runs
`bastion guard <pm> [--strict|--strict=false] --allow-stale <dur> -- <command>`.
The `--` ends the guard's flags, so a command argument that starts with `-` reaches
the package manager instead of being read as a guard flag; a first command token that
starts with `-` is rejected outright, since that is a caller error rather than a
manager command.

`strict: "false"` passes `--strict=false` instead of setting `--strict`: the guard
treats `CI=true` as fail-closed on its own, so the explicit flag is what turns that
default off for this invocation. The environment is never changed, so `npm`, `pnpm`
and `yarn` still see `CI=true` and keep their CI lockfile behaviour. A package that
matches the malware index still blocks — the opt-out only downgrades a missing/stale
index and an incomplete resolution from failure to a warning.

This adds **no new network destination**: `refresh` uses the existing
`ossf/malicious-packages` snapshot calls listed in [Network Calls](Network-Calls.md).
See `testdata/guard/ci-smoke` for the benign npm project the repository's own
`guard-smoke` CI job checks with `strict: "false"`.

## Manual GitHub Actions example

```yaml
- name: Install bastion
  run: curl -fsSL https://raw.githubusercontent.com/ozerozdas/bastion/master/install.sh | sh

- name: Scan
  run: |
    export BASTION_HMAC_KEY="$(openssl rand -base64 32)"
    ~/.local/bin/bastion scan --path . --no-store \
      --format sarif --fail-on critical > bastion.sarif
```

Uploading the SARIF file to GitHub code scanning needs the `security-events: write`
permission.

## Tips

- The first scan on a fresh runner downloads the ~1.7 GB vulnerability DB. Cache the
  [cache directory](Configuration-and-Paths.md) (`~/.cache/bastion` on Linux) between runs.
- Use `--skip-dirs` for fixtures that contain intentionally vulnerable files (bastion skips
  its own `testdata` this way).
- Exit `1` means the scan broke, not that it found something — don't treat it as a pass.
