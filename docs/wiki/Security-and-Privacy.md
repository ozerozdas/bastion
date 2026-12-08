# Security and Privacy

Bastion is a local tool protecting a local user. It trusts your machine and your user
account; it does not trust the network or the code it scans.

## Network calls

Nothing else is called. No telemetry, no analytics, and no update check unless you turn
it on.

| Destination | When | Why |
|---|---|---|
| `mirror.gcr.io/aquasec/trivy-db`, `ghcr.io/aquasecurity/trivy-db` | **Download** in the top bar (sidebar in the Classic layout), or the first scan that needs it; then on DB refresh | Vulnerability advisories (~1.7 GB first time) |
| `mirror.gcr.io/aquasec/trivy-java-db`, `ghcr.io/aquasecurity/trivy-java-db` | Scans with Java artifacts | Maps `.jar` files to artifacts |
| `mirror.gcr.io/aquasec/trivy-checks:2` | Misconfiguration scanning | IaC checks bundle (~2.6 MB) |
| `api.osv.dev` | Scans with a non-empty package inventory, while the online lookup is on (default) | Package advisories, including `MAL-` malware. Sends package name, version and ecosystem only, with `User-Agent: bastion/<version>`; off under **Configuration > Modules** means no request |
| `api.github.com` | **Only on your action**: test connection, list repos, add, scan | Identity, repo list, commit SHA, tarball |
| `api.github.com` (`ossf/malicious-packages`) | At most once a day, only after you turn the local malware index on | The dataset commit; the ~48 MB snapshot follows from `codeload.github.com` when it changed. Sends your IP and `User-Agent: bastion/<version>`; package names stay local |
| `codeload.github.com` | Redirect of a repository tarball call, or the malware snapshot download | The repository archive, or the ~48 MB public snapshot matched locally |
| `endoflife.date` | Scans that detect an OS or Go runtime, **only after you turn the End-of-life check on** | Release cycles of that product, cached for a day. Sends the product name only |
| `github.com/ozerozdas/bastion/releases/latest` | At most once a day, only after you turn the release check on in the UI | Newest release tag. Sends your IP and `User-Agent: bastion/<version>`; the redirect is not followed |
| `feeds.feedburner.com`, `www.bleepingcomputer.com`, `www.cisa.gov`, `isc.sans.edu`, `krebsonsecurity.com`, `www.securityweek.com`, `www.darkreading.com`, `www.exploit-db.com`, `googleprojectzero.blogspot.com`, `portswigger.net`, `www.reddit.com` | **Only after you turn Security News on**; at most every 30 minutes per enabled source (2 minutes after a failure) | The source's RSS/Atom feed: titles, short plain-text summaries, dates and links. Sends your IP and `User-Agent: bastion/<version>`; each feed is cached in memory, HTML is stripped, and only http(s) links are kept. Redirects stay on the same host |

GitHub is contacted in the background only by the daily release check and, once you turn
the local malware index on, by its daily snapshot check; every other scan, discovery and
download call happens on your action. Opening the UI does not download the vulnerability
DB: it arrives when you press **Download** (top bar, or sidebar in the Classic layout) or
when a scan needs it. Request URLs are never logged (private-repo redirects carry a short-lived token). The release check
is disabled by `BASTION_NO_UPDATE_CHECK=1`, in CI, and in `dev` builds, whatever the stored
choice.

The install-time guard (`bastion guard`) adds no destination: it reads local files and the
cached index, and a shim invocation never waits on the network — at most it starts the
same daily-budgeted background refresh, which never blocks the install. `bastion guard
refresh` — the command the guard GitHub Action runs before its strict step — makes exactly
the two `ossf/malicious-packages` snapshot calls above, only once the index is enabled.

## The local server

| Protection | What it does |
|---|---|
| Loopback only | Binds `127.0.0.1`; random port unless `--port` |
| Session check | Every route, UI included, needs the session cookie |
| DNS-rebinding guard | `Host` must be `127.0.0.1:<port>` or `localhost:<port>`, else `421` |
| CSRF | Mutating `/api/*` calls need the `X-Bastion: 1` header; no CORS, so other sites can't send it |
| Response headers | `Content-Security-Policy: default-src 'self'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer` |

### The startup URL

The URL bastion prints looks like `http://127.0.0.1:PORT/?t=TOKEN`. The token is
**single-use**: the first visit trades it for an `HttpOnly; SameSite=Strict` cookie, and
the page reloads itself without the token so it leaves the address bar and history. A
second visit with the same token is rejected.

Treat the URL as a password until you've opened it.

## Data at rest

- **Tokens** — OS keyring only; never in SQLite, logs or API responses.
- **Secrets found in code** — redacted plus HMAC, never the raw value
  ([details](Findings.md#secrets)).
- **Malware index** — a public snapshot of `ossf/malicious-packages` in the cache directory,
  matched on this machine; your package names are never part of it.
- **Scanned content** is untrusted input. Downloads are capped (512 MiB compressed tarball,
  2 GiB / 200k files extracted) and partial coverage is reported, not hidden.

## What bastion does *not* protect against

- Another process running as your user — it can read the database, cache and cookie, and
  use your keyring.
- A compromised machine (malware, keylogger, an unlocked session).
- Someone who opens the startup URL before you do.
- Malicious scanned content beyond the limits above. Bastion is not a sandbox; Trivy and
  Gitleaks parse untrusted files in-process.
- Network observers of your GitHub or registry traffic beyond normal TLS.
