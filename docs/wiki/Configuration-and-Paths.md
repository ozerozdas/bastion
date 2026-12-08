# Configuration and Paths

Precedence everywhere: **flag > environment variable > platform default**.

## Directories

| What | macOS default | Linux default | Windows default | Override |
|---|---|---|---|---|
| Data dir (SQLite `bastion.db`) | `~/Library/Application Support/bastion` | `~/.config/bastion` | `%AppData%\bastion` | `--data-dir`, `BASTION_DATA_DIR` |
| Cache dir | `~/Library/Caches/bastion` | `~/.cache/bastion` | `%LocalAppData%\bastion` | `--cache-dir`, `BASTION_CACHE_DIR` |
| Trivy DB and checks | `<cache>/trivy` | `<cache>/trivy` | `<cache>\trivy` | via cache dir |
| Local malware index and its metadata | `<cache>/malware-index` | `<cache>/malware-index` | `<cache>\malware-index` | via cache dir |
| Repo workspaces | `<cache>/workspaces` | `<cache>/workspaces` | `<cache>\workspaces` | via cache dir |
| Opengrep and Trivy user rule packs | `<data>/rules` | `<data>/rules` | `<data>\rules` | via data dir |

The defaults follow Go's `os.UserConfigDir()` and `os.UserCacheDir()`. On Windows that is
`%AppData%` (`C:\Users\<user>\AppData\Roaming`) for data and `%LocalAppData%`
(`C:\Users\<user>\AppData\Local`) for cache. Run `bastion doctor` to see the directories
bastion actually resolved on your machine.

- The **data dir** holds your projects, scans, findings and ignore decisions. Back it up if
  you care about them.
- The **cache dir** is the big one (the vulnerability DB is ~1.7 GB). Deleting it is safe;
  the next scan downloads the DB again.
- Workspaces are deleted after each scan.

Each opt-in module stores its consent as a small `<module>-settings.json` in the data dir.
For this feature: `malware-index-settings.json` (local malware index; **off when missing**)
and `osv-settings.json` (online OSV lookup; **on when missing**, **off when the file exists
but is unreadable or invalid** — a damaged file must not re-enable a lookup you turned off).
When the index is on, the
built index is `<cache>/malware-index/malware-index.json.gz`, with
`malware-index-meta.json` beside it (dataset SHA, build time, counts, last error). Deleting
that directory is also safe: the next scan or `bastion serve` rebuilds it.

## User rule packs for Opengrep and Trivy

Both scanners load your own rules from the same data directory, one
subdirectory per pack:

```text
<data-dir>/rules/<pack-name>/*.yaml   # Opengrep (SAST) rules
<data-dir>/rules/<pack-name>/*.yml    # Opengrep (SAST) rules
<data-dir>/rules/<pack-name>/*.rego   # Trivy checks (filesystem and repo scans)
```

One subdirectory is one pack, and the directory name is the pack name (lowercase
letters, digits, `.`, `_` and `-`, starting with a letter or digit). Each scanner
reads only its own file type: a pack of `.yaml`/`.yml` files is an Opengrep pack,
a pack of `.rego` files is a Trivy pack, and a pack holding only the other
scanner's files is skipped silently rather than reported as invalid.

### Opengrep packs

When SAST is enabled, a pack's rules run beside the pinned bundled rules;
findings they produce carry the pack name in `rule_pack`, while `scanner` stays
`opengrep`. The pack is provenance only: it is not part of the finding
fingerprint, so adding or renaming a pack does not make an existing finding look
new.

Each rule needs `id`, `message`, `severity`, `languages` and a pattern key
(`pattern`, `patterns`, `pattern-either`, `pattern-regex`, ...). Both the
`rules:` list form and a single-rule document work.

### Trivy check packs

A Trivy pack holds Rego checks. Each file must declare the package exactly
`user.<pack-name>` (no sub-packages) and a METADATA block whose `custom.id` is
set:

```rego
# METADATA
# title: "Workload runs as root"
# scope: package
# custom:
#   id: USR-001
#   severity: HIGH
#   provider: generic
#   service: general

package user.mypack

deny[res] {
	res := "container runs as root"
}
```

- `custom.id` is required. Trivy defaults a missing id to `N/A`; bastion rejects
  such a file instead of storing an unusable rule id.
- A check id that already belongs to one of Trivy's built-in checks (the id, its
  AVD id or an alias) is rejected, and so is an id another pack already
  declared. Running both would leave two findings for one rule that cannot be
  told apart. Packs load in name order, so the first claim on an id wins
  deterministically.
- Packs run beside the built-in checks. Findings from a pack carry its name in
  `rule_pack`; built-in findings leave it empty. Like the SAST attribution it is
  provenance only and is not part of the fingerprint.
- Packs apply to filesystem and repository scans only. Image scans keep using
  Trivy's built-in checks, because an image has no local config tree.
- A `schemas:` annotation may only name a schema Trivy ships (`dockerfile`,
  `kubernetes`, `cloud`, `rbac`, `terraform-raw`, ...) or a `<name>.json` file
  in the pack directory. Trivy builds one schema set for the whole scan and
  aborts on an unknown name, so one bad reference would fail every check.

### Validation

A pack that fails validation (bad name, unreadable or invalid file, package
other than exactly `user.<pack-name>`, missing or colliding rule id,
unresolvable schema, forbidden builtin) is skipped with a warning naming the
pack, the offending file and the reason. The other packs, the bundled rules and
every other scanner still run.

Packs are validated to contain no network or environment builtins: a check that
calls `http.send`, `opa.runtime()`, `net.lookup_ip_addr` or any other
nondeterministic builtin (`time.now_ns` excepted) is rejected. This is a
guardrail, not a sandbox: a pack that passes validation still executes as the
user running bastion, exactly like Trivy itself. Only install packs you trust,
and review them before you do.

## Environment variables

| Variable | Purpose |
|---|---|
| `BASTION_DATA_DIR` | Data directory |
| `BASTION_CACHE_DIR` | Cache directory |
| `BASTION_GITHUB_TOKEN` | Read-only GitHub token for headless use, when no keyring / saved connection is available; it also authenticates the malware index's one commit lookup (rate limit only) |
| `BASTION_HMAC_KEY` | Base64 32-byte key for secret HMACs; overrides the keyring key (needed in CI) |

## Credentials

Tokens and keys live in the OS keyring:

| OS | Keyring |
|---|---|
| macOS | Keychain |
| Linux | Secret Service (GNOME Keyring, KWallet, …) |
| Windows | Credential Manager |

There is **no plaintext fallback file**. If no keyring is available (headless Linux, CI),
use the environment variables above.
