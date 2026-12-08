# Using the Web UI

The left navigation has four sections: Dashboard, Findings, Projects (with **Projects |
Scans** tabs) and Connections.

## Layout

Configuration → Appearance has two separate choices: the **Layout** and the **Color
theme**. Any layout works with any color theme.

- **Rail** (the default) — a narrow rail of large icons on the left, named by a tooltip
  on hover or focus, and a top bar with search (⌘K / Ctrl+K), status pills and the
  light/dark toggle. On a wide screen only the page panel scrolls; the frame stays put.
- **Classic** — the wide sidebar with labelled sections, search and the status cards in
  its footer.

Below 1024px both layouts use the same slide-out menu.

## Vulnerability DB status

The Rail layout shows the vulnerability DB as a pill in the top bar; the Classic layout
shows it in the sidebar footer. When the DB is missing, **Download (~1.7 GB)** fetches it
in the background — or the first scan that needs it starts the same download — and the
status shows progress. A failed download shows the error and a **Retry** button. In the
Rail layout, click the pill to open these actions. Opening the UI only reads the status;
nothing is downloaded until you ask or a scan runs.

## Dashboard

The overview across all projects:

- open findings by severity (critical / high / medium / low) and by type,
- the riskiest projects,
- when each project was last scanned.

A **Get started** card at the top ticks off four steps — connect GitHub, add a
project, run the first scan and scan in CI or from the CLI — from the data the
page already has. It hides once all four are done, or when you dismiss it; the
CLI step and the dismissal are remembered in this browser only.

## Findings

Findings from the **latest scan of every project** — one list for "what is critical
anywhere?". No project selected means all of them.

- **Project** — each row names the project it belongs to. The **Project** filter narrows
  the list to one project; a **View findings** link on a Projects row opens this page with
  that filter already set. Older `/reports` and `/security-reports` links redirect here.
- **Filter** by project, type (vulnerability, secret, misconfiguration, licence), severity
  and status. Findings are severity-ordered, critical first.
- **Detail** — description, location, package and installed version, the **fixed version**,
  the scanner and rule that produced it, and references.
- **Hide a finding** as *ignored*, *accepted risk* or *false positive*, one at a time or in
  bulk across projects. A reason is required. The decision sticks to the finding's
  fingerprint (its project plus the issue found), so it applies to later scans of the same
  project too — see [Findings](Findings.md#ignoring-findings).
- **Grouped view** — grouped is the default; the **Single / Grouped** toggle flips it. The
  toggle only appears while every project is listed, since grouped folds one rule into one
  row across projects showing its worst severity, how many projects it reaches and the
  fixed version. Opting out is part of the URL (`/findings?view=single`). Opening a grouped
  row lists every affected project, and hiding it there applies one decision to all of them
  after a confirm step that states the count.

## Projects

Every scannable thing is a *project* (internally an *asset*):

| Kind | How to add |
|---|---|
| GitHub repository | **List repositories** (repos the token can see), or type any public repo as `owner/name` |
| Local directory | **Add a local path** with an absolute path |

Each row shows the last scan status and severity counts. **Scan** queues a scan; progress
streams live. A GitHub scan resolves the default branch to a commit SHA, downloads that
tarball, scans it and deletes the workspace afterwards.

The page has two tabs: **Projects** (the table above) and **Scans**. The tab is part of
the URL (`/projects?tab=scans`), so a reload or a shared link keeps it; the old
`/scan-history` URL opens the Scans tab.

### Scans

Every past scan with its status, trigger, duration and error (if any). A failed scan shows
a human-readable cause and a suggested next step. The **Project** filter is part of the URL
(`/projects?tab=scans&asset=<id>`), so a filtered list can be bookmarked.

Every succeeded scan has a **Compare** link. It opens `/scans/<id>/diff` and compares that
scan with the previous succeeded scan of the same project, grouping findings as **New**,
**Fixed** and **Persisting** with the same drawer as Findings; a fixed finding opens
read-only, because it is already gone from the newer scan. **Compare with** picks any other
succeeded scan of the project and is part of the URL (`?against=<id>`), so a comparison can
be bookmarked, and **← Scans** returns to the project's filtered Scans tab.

Every succeeded scan also has a **CycloneDX** link in the SBOM column: it downloads the
scan's package inventory as a CycloneDX 1.6 JSON BOM (`GET /api/scans/<id>/sbom`).

### Scheduled scans

The **Schedule** column sets a project to **Off**, **Daily** or **Weekly**. Schedules run
only while `bastion serve` is open. A scan missed while bastion was closed runs once at the
next start, and notifications work as they do for any other scan. Scheduled scans appear
in the scan history with the `ui` trigger.

### Verify a fix

On a fix plan step with an open pull request, **Verify** scans the pull request's head
commit and compares it with the project's latest scan. The step then shows
**Closes N of M promised findings**, and warns with a link to the branch scan when the
upgrade introduced new findings. The step stays in the plan until the change is merged and
rescanned; a verification scan never replaces the project's latest scan.

Verify makes no new network call: it looks up the branch head and downloads that commit's
tarball, the same two GitHub calls a repository scan already makes. Closing the pull
request without merging drops the verification with it.

## Reports

The **Reports** page collects the saved views: licences and SBOM, the trend, CVE insights,
malware, runtimes, scan history, the audit pack, OWASP Top 10 and SLA. The project switcher
scopes every report; with no project selected they cover the whole fleet.

At the top, **Export snapshot** downloads one snapshot of the current scope as
**Markdown**, **HTML** or **JSON**: coverage per project, open findings by severity, SLA
status, triage decisions (with reason and expiry), active suppression rules and the licence
policy. Markdown and HTML show each project's last scan and its failed scanners; the full
scanner-run list is in JSON (`coverage.assets[].scanners`). The file is built without a
network call; like every command it reads the local database (and applies pending schema
migrations, as `bastion doctor` does), so it is identical apart from its timestamp line.
`bastion report` writes the same document from the CLI — see
[CLI Reference](CLI-Reference.md#bastion-report).

The report contains finding details as scanned (titles, paths, messages), which can include
local filesystem paths and repository names — review it before sharing it outside your
team.

The Markdown and HTML snapshots can serve as audit evidence: they list the decisions taken,
whether a user or an agent decided (`decided by`) and when a decision expires. Person
identity arrives with repository-based decisions (#214).

## Connections

Where credentials live: **GitHub** tokens and **AWS** profiles for ECR.

- **Add** — paste a read-only token (see [Getting Started](Getting-Started.md#3-connect-github-optional)).
  It is stored in the OS keychain.
- **Test** — calls `GET /user` and shows which GitHub login the token belongs to.
- **Remove** — deletes the connection and its keychain entry.
