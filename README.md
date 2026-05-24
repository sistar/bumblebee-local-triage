# lightbee

A lightweight, locally-run supply-chain triage tool for developer endpoints.
Inspired by — and consuming the same exposure catalogs as —
[Perplexity's Bumblebee](https://github.com/perplexityai/bumblebee).

`lightbee` walks your laptop's installed package universe (npm, pip, Homebrew,
Go modules, Flutter/Dart pub, CocoaPods, Swift Package Manager, Gradle/Android),
matches what it finds against published exposure catalogs of compromised
packages, persists triage decisions across scans, and ships with a single-page
web UI for working through hits.

---

## Why this exists

### The problem

Modern dev machines accumulate thousands of installed packages across many
ecosystems. When a supply-chain attack like
[Shai-Hulud](https://socket.dev/blog/antv-packages-compromised),
[node-ipc](https://socket.dev/blog/node-ipc-package-compromised), or
[the Laravel Lang compromise](https://socket.dev/blog/laravel-lang-compromise)
lands in your favourite package manager, the question every developer asks is:

> _Did I install one of the affected versions, anywhere on this machine?_

Answering it manually means a half hour of `grep`-ing across `node_modules`,
`site-packages`, `~/.gradle/caches`, and so on — and it has to be repeated
every time a new advisory drops.

### What Bumblebee does

[Perplexity Security's Bumblebee](https://www.marktechpost.com/2026/05/23/perplexity-open-sources-bumblebee-a-read-only-supply-chain-scanner-for-developer-endpoints/)
is a read-only scanner that solves the same problem at fleet scale: a small
agent runs on every endpoint, scans every 15 minutes, and matches the
installed package inventory against an _exposure catalog_ of compromised
package/version pairs maintained as JSON files in
[`bumblebee/threat_intel/`](https://github.com/perplexityai/bumblebee/tree/main/threat_intel).

When Perplexity publishes a new catalog (via PRs from Perplexity Computer
ingesting public advisories), every endpoint picks it up on its next scan.
Bumblebee outputs are then routed to an organisation's ingestion and triage
pipeline.

### Where lightbee fits

`lightbee` is a developer-local cousin focused on the right-hand side of
Bumblebee's pipeline diagram — _ingestion & triage_ — for a single machine,
without the fleet management infrastructure. Concretely it adds:

- A **persistent triage workflow** — mark a hit as _acknowledged_,
  _investigating_, or _dismissed_; the decision sticks across scans and across
  process restarts.
- A **single-page web UI** for working through hits with filters, sorting,
  and per-hit notes — no SIEM required.
- **Automatic catalog updates from the upstream git repo** so a fresh
  advisory becomes a fresh hit on your machine within an hour.
- **macOS launchd integration** to run as a background service on a
  configurable interval.

It reuses Perplexity's exposure catalog format byte-for-byte, so the
threat-intel feeds described in the diagram below are usable as-is.

```
                    ┌─────────────────────────────────────────────────┐
                    │                  lightbee                        │
                    │                                                  │
  ~/bumblebee/      │  ┌──────────┐    ┌──────────┐    ┌──────────┐  │
  threat_intel/  ─► │  │ catalog  │ ─► │ scanners │ ─► │  audit   │  │
  (git pull)        │  │ (in-mem) │    │ npm/pip/ │    │ sink     │  │
                    │  └──────────┘    │ brew/go/ │    │          │  │
                    │       ▲          │ pub/pods/│    │          │  │
                    │       │ reload   │ swiftpm/ │    │          │  │
                    │ ┌─────┴─────┐    │ gradle   │    │          │  │
                    │ │  updater  │    └─────┬────┘    └────┬─────┘  │
                    │ │ (git pull)│          │              │        │
                    │ └───────────┘          ▼              ▼        │
                    │                    NDJSON files    in-memory   │
                    │                    on disk         state.json  │
                    │                                        │        │
                    │  ┌─────────────────────────────────────┴─────┐ │
                    │  │  HTTP server (localhost:7777)              │ │
                    │  │  • SPA: filter, sort, triage               │ │
                    │  │  • /api/status /api/hits /api/triage       │ │
                    │  └────────────────────────────────────────────┘ │
                    └─────────────────────────────────────────────────┘
```

---

## Features

| Area | What it does |
|---|---|
| **Ecosystems** | npm, pip / pypi, Homebrew, Go modules, Cargo (Rust), RubyGems, Composer / Packagist (PHP), Flutter (Dart pub), CocoaPods, Swift Package Manager, Gradle (Android), VS Code / Cursor / Windsurf editor extensions |
| **Catalog format** | Lightbee-native and upstream Bumblebee `threat_intel/*.json` schemas are both supported transparently |
| **Multiple catalogs** | `--catalog` accepts either a single file or a directory of catalogs (merged in memory, attribution preserved per hit) |
| **Continuous scans** | `watch` runs in foreground on an interval; `serve` runs the same loop alongside an HTTP server |
| **Triage state** | Per-hit decision (`open`, `investigating`, `acknowledged`, `dismissed`) + note, persisted atomically to `state.json` |
| **Web UI** | Embedded, dependency-free single-page app at `http://localhost:7777` |
| **Auto-update** | `git pull --ff-only` against the catalog's upstream repository on a configurable interval; hot-reloads the in-memory catalog when HEAD moves |
| **Stable output** | NDJSON inventory + audit logs on disk, suitable for piping into `jq`, log shippers, or external tools |
| **Background service** | macOS `launchd` plist template included |

---

## Build & install

`lightbee` is a single static Go binary with no runtime dependencies beyond
`git` (only used for catalog auto-update).

```sh
git clone <this-repo> lightbee
cd lightbee
go build -o lightbee .
./lightbee version
```

Requires Go 1.22 or newer (uses method-prefixed `http.ServeMux` patterns and
`http.FileServerFS`). Tested on Go 1.26 / darwin/arm64.

To get the upstream exposure catalogs:

```sh
git clone https://github.com/perplexityai/bumblebee ~/bumblebee
```

The cloned repo's `threat_intel/` directory is what you'll point `--catalog`
at.

---

## Quickstart

### One-shot scan

```sh
./lightbee scan --catalog ~/bumblebee/threat_intel/
```

Walks `$HOME` and writes:
- `inventory.ndjson` — every installed package found (NDJSON)
- `audit.ndjson` — hits against the catalog (NDJSON, may be empty — good news)

### Continuous + UI

```sh
./lightbee serve --catalog ~/bumblebee/threat_intel/
```

Then open <http://localhost:7777>. Scans run immediately and every 15 minutes
afterwards; the catalog is `git pull`'d hourly.

---

## Commands

### `lightbee scan`

One-shot scan. Exits when finished.

```
--root <path>                  filesystem root for walkers (default: $HOME)
--catalog <path>               *.json file or directory of catalogs
                               (default: ./catalog/mini-shai-hulud.json)
--inventory <path>             NDJSON inventory output (default: ./inventory.ndjson)
--audit <path>                 NDJSON audit/hits output (default: ./audit.ndjson)
--ecosystems <comma-list>      restrict scanners; see below
--quiet                        suppress per-scanner stderr summary
```

### `lightbee watch`

Same flags as `scan`, plus:

```
--interval <duration>          time between scans (default: 15m)
```

Runs in the foreground, appending to the inventory and audit files on every
iteration. Ctrl-C exits cleanly.

### `lightbee serve`

Continuous scans + HTTP server + triage UI.

```
--addr <host:port>             listen address (default: localhost:7777)
--root <path>                  filesystem root for walkers (default: $HOME)
--catalog <path>               *.json file or directory of catalogs
--inventory <path>             NDJSON inventory output (default: ./inventory.ndjson)
--audit <path>                 NDJSON audit/hits output (default: ./audit.ndjson)
--state <path>                 triage state file (default: ./state.json)
--ecosystems <comma-list>      restrict scanners
--interval <duration>          time between scans (default: 15m)
--catalog-update-interval <d>  git-pull frequency for the catalog repo
                               (default: 1h; 0 = disabled; only active if
                               --catalog points inside a git working tree)
```

### `lightbee version` / `lightbee help`

Print version or usage.

---

## Scanned ecosystems

| Scanner | CLI name | Inventory `ecosystem` | What it reads |
|---|---|---|---|
| npm | `npm` | `npm` | every `node_modules/<pkg>/package.json` under `--root`, including scoped packages |
| Python | `pip` | `pypi` | `site-packages/*.dist-info/METADATA` (PEP 376) under `--root`; covers system, user, virtualenvs, pipx |
| Homebrew | `brew` | `brew` | `$HOMEBREW_PREFIX/Cellar/<formula>/<version>` (defaults to `/opt/homebrew/Cellar` and `/usr/local/Cellar`) — `--root` ignored |
| Go modules | `gomod` | `go` | the module download cache: `$GOMODCACHE`, `$GOPATH/pkg/mod`, or `~/go/pkg/mod` — `--root` ignored |
| Rust / Cargo | `cargo` | `cargo` | `$CARGO_HOME/registry/cache/<index>/<name>-<version>.crate` (defaults to `~/.cargo`) — `--root` ignored |
| Ruby / Bundler | `rubygems` | `rubygems` | `<gem_home>/specifications/<name>-<version>.gemspec` under `$GEM_HOME`, `~/.gem`, `~/.rbenv/versions`, `~/.asdf/installs/ruby`, `~/.rubies`, `/Library/Ruby/Gems`, `/usr/{,local/}lib/ruby/gems`, `/opt/homebrew/lib/ruby/gems` — `--root` ignored |
| PHP / Composer | `composer` | `packagist` | every `composer.lock` under `--root`; both `packages` and `packages-dev` arrays |
| Flutter / Dart | `pub` | `pub` | `$PUB_CACHE/hosted/<server>/<name>-<version>/` (defaults to `~/.pub-cache`) — `--root` ignored |
| CocoaPods | `cocoapods` | `cocoapods` | every `Podfile.lock` under `--root`; top-level pods only (subspecs share a version) |
| Swift Package Manager | `swiftpm` | `swiftpm` | every `Package.resolved` under `--root`; both v1 and v2 schemas |
| Gradle / Android | `gradle` | `gradle` | `~/.gradle/caches/modules-2/files-2.1/<group>/<artifact>/<version>` — `--root` ignored |
| Editor extensions | `editor-extension` | `editor-extension` | per-user marketplace dirs for VS Code, VS Code Insiders, VS Code Server, Cursor, Cursor Server, Windsurf, Windsurf Next, VSCodium; reads each extension's `package.json` for authoritative `<publisher>.<name>` + version, falls back to directory name parsing — `--root` ignored |

Scanners labeled "`--root` ignored" use a fixed, well-known path on disk
because the relevant cache is per-user, not per-project. The walking scanners
honour `--root` and prune:

- hidden directories (`.git`, `.idea`, etc.) and large macOS state dirs
  (`Library`, `Pictures`, `Movies`, etc.)
- ecosystem caches handled by a targeted-path scanner (`.gradle`, `.pub-cache`)
- ecosystem store directories already inside one of the walks (`.npm`,
  `.pnpm-store`, `.yarn`)

Symlinks are not followed. Permission-denied subtrees are skipped silently.

### Selecting ecosystems

```sh
./lightbee scan --ecosystems npm,pip
./lightbee serve --ecosystems brew,gomod,gradle
```

Names match the **CLI name** column above. Default = all.

---

## Exposure catalogs

A catalog is JSON that lists known-compromised `(ecosystem, package, version)`
tuples plus optional metadata (severity, advisory URL, note).

### Schema

Two shapes are accepted, distinguished by where the package name lives:

**Lightbee-native** (compact, easy to hand-edit):

```json
{
  "name": "my-catalog",
  "version": "1",
  "entries": [
    {
      "ecosystem": "npm",
      "name": "evil-pkg",
      "versions": ["1.0.0", "1.0.1"],
      "severity": "critical",
      "source": "https://example.com/advisory",
      "note": "exfiltrates env to remote host"
    }
  ]
}
```

**Upstream Bumblebee `threat_intel/`** (what Perplexity publishes):

```json
{
  "schema_version": "0.1.0",
  "entries": [
    {
      "id": "mini-shai-hulud-2026-npm-evil-pkg",
      "name": "evil-pkg (May 2026 compromise)",
      "ecosystem": "npm",
      "package": "evil-pkg",
      "versions": ["1.0.0", "1.0.1"],
      "severity": "critical",
      "source": "https://example.com/advisory"
    }
  ]
}
```

Lightbee uses the `package` field as the match key when present, otherwise
falls back to `name`. The `id` (when present) and `severity` are carried
through to the audit log and the UI.

### Version matching

Currently exact equality plus a `"*"` wildcard that matches every version.
No semver ranges (yet). This matches upstream Bumblebee's deliberate "exact
matches only" design — the catalog enumerates the affected versions.

### Field reference

| Field | Required | Meaning |
|---|---|---|
| `ecosystem` | yes | `npm`, `pypi`, `go`, `brew`, `pub`, `cocoapods`, `swiftpm`, `gradle` |
| `package` | one of | upstream's matchable package name |
| `name` | these | matchable name (native) or human label (upstream) |
| `versions` | yes | list of affected versions; `["*"]` matches any |
| `id` | no | advisory identifier (e.g., `socket-2026-05-14-…`); echoed in audit log |
| `severity` | no | `info`, `low`, `medium`, `high`, `critical` |
| `source` | no | URL or text describing the advisory |
| `note` | no | analyst note shown in the UI |

### Top-level metadata

| Field | Notes |
|---|---|
| `name` | display name; defaults to the file basename if omitted |
| `schema_version` | metadata only (upstream uses `"0.1.0"`) |
| `entries` | required, the list of catalog rows |

### Multiple catalogs

Point `--catalog` at a directory and every top-level `*.json` is loaded
(alphabetically, for deterministic "first match wins" semantics). The
combined index lives in memory; each hit's audit record names the
source catalog and entry id, so attribution survives the merge.

```sh
./lightbee scan --catalog ~/bumblebee/threat_intel/
```

---

## Output files

### `inventory.ndjson`

One JSON object per line, one per installed package observed:

```json
{"ts":"2026-05-24T15:14:59.503Z","ecosystem":"npm","name":"@scope/utils","version":"1.0.0","path":"/Users/you/proj/node_modules/@scope/utils"}
```

Useful for:
- Building an offline endpoint inventory: `jq -s '.' inventory.ndjson`
- Ad-hoc queries: `jq 'select(.ecosystem=="npm")' inventory.ndjson | head`
- Shipping to a log aggregator

In `watch` / `serve` modes the file is appended to on every scan.

### `audit.ndjson`

One JSON object per matched hit, with the package fields plus catalog
metadata:

```json
{"ts":"2026-05-24T16:17:39Z","ecosystem":"npm","name":"node-ipc","version":"11.1.0","path":"…","catalog":"node-ipc-credential-stealer","entry_id":"socket-2026-05-14-…","severity":"critical","source":"https://socket.dev/…","note":""}
```

In a clean environment this file is empty. In a compromised environment,
this is the file you act on.

### `state.json` (`serve` only)

The triage UI's source of truth. Holds:

- Per-hit dedup'd records keyed by `ecosystem|name|version|entry_id`
- `first_seen` / `last_seen` timestamps
- `present` flag (was this observed in the most recent scan?)
- `decision` and `decision_note` and `decision_at`
- Last scan timing, per-scanner stats, scan generation counter

Written atomically (`.tmp` + rename) on every triage decision and after every
scan. Safe to commit to a private repo or back up.

---

## The triage UI

Open <http://localhost:7777> while `lightbee serve` is running.

### Status bar

The fixed header shows, left to right:

- **Catalog** — display name + entry count, plus the current git SHA and
  "pulled X ago" if catalog auto-update is enabled. A warning glyph appears
  when the last pull failed; hover for the full git error.
- **Last scan** — relative time since the most recent finished scan.
- **Next in** — relative time until the next scheduled scan, or `running…`
  if a scan is in progress.
- **Packages** — total inventory size from the latest scan.
- **Open hits / Acked / Dismissed** — counts by triage decision (present
  hits only).
- **Scan now** — kicks an immediate scan; greys out while one is running.

### Filters

- **Severity chips** — multi-select. Click to toggle. Empty = all severities.
- **Decision chips** — multi-select. Defaults to `open` only; toggle others
  on to see your already-triaged hits.
- **Ecosystems dropdown** — populated from the currently-loaded hits.
- **Show resolved** — checkbox to include hits that were _not_ present in
  the most recent scan (i.e., the compromised package was removed or
  upgraded). Off by default.
- **Search** — case-insensitive substring against package name, catalog name,
  entry id, and catalog note.

### Hits table

Sortable by every column (click the header to toggle direction). Rows are
greyed-out when the hit is not present in the latest scan.

Click a row to open the side drawer with the full hit record:

- Installed path on disk
- Catalog source and entry id
- Advisory URL (rendered as a link when it's a URL)
- Catalog note
- First / last seen timestamps
- Triage controls: pick `open` / `investigating` / `acknowledged` /
  `dismissed`, add an optional note, hit Save.

The Save call is synchronous; on success, the table updates in place and the
decision counts in the status bar refresh.

### Auto-refresh

The UI polls `/api/status` every 3 seconds. When the `scan_generation`
increments (meaning a fresh scan finished), it transparently refetches the
hits list — so the table stays current without a manual reload.

---

## Catalog auto-update from upstream git

When `--catalog` points at a path inside a git working tree, lightbee will
periodically run `git pull --ff-only --quiet` against that repository and
reload the in-memory catalog when HEAD moves.

### What happens

1. On startup, lightbee walks upward from `--catalog` until it finds a
   `.git` directory. The found path is the "repo" used for git operations.
2. A best-effort pull runs **before the first scan** so you start on the
   latest advisories.
3. Every `--catalog-update-interval` thereafter, the pull runs again.
4. After each pull, lightbee compares the current HEAD SHA to the
   pre-pull SHA. If it moved, the catalog is reloaded and atomically
   swapped into place via `atomic.Pointer`. In-flight scans keep the
   snapshot they started with; the next scan picks up the new one.
5. The current SHA, last attempt time, last success time, and last error
   are surfaced in `GET /api/status` and shown in the UI's status bar.

### Why `--ff-only`

Fast-forward-only pulls keep the update purely additive. If the local
working tree has diverged from upstream — say, you've edited a catalog by
hand — the pull fails loudly instead of attempting a merge or rebase. The
error is captured and shown; lightbee keeps running with the catalog it
already had.

If you want destructive sync semantics ("always match upstream, discard
local changes"), the simplest path is `rm -rf ~/bumblebee && git clone` or
swap to a separate clone you don't touch.

### Disabling

```sh
./lightbee serve --catalog-update-interval 0
```

Or point `--catalog` at a directory that isn't a git working tree; auto-update
is then disabled silently and the startup log says so.

### Tuning

```sh
./lightbee serve --catalog-update-interval 10m     # tighter polling
./lightbee serve --catalog-update-interval 6h      # gentler polling
```

GitHub's anonymous git endpoints allow plenty of headroom even at minute-level
polling, but most operators don't need more than a few times an hour.

---

## Running as a macOS background service

`scripts/com.bumblebee.lighttriage.plist` is a launchd template. Two ways to
use it:

### Option A — `serve` as a daemon

Edit the plist to invoke `lightbee serve`, then drop it in `~/Library/LaunchAgents`:

```sh
cp scripts/com.bumblebee.lighttriage.plist ~/Library/LaunchAgents/
# edit the absolute paths inside the plist
launchctl load -w ~/Library/LaunchAgents/com.bumblebee.lighttriage.plist
```

The UI is then available whenever you're logged in. `serve` handles its own
interval internally, so leave `StartInterval` out (or set `KeepAlive=true`).

### Option B — scheduled one-shot scans

Use the plist as shipped: `StartInterval=900` (15 minutes) invokes
`lightbee scan` and exits. No web UI, just NDJSON appends. Useful if you
want the data flowing without anything listening on a local port.

In both modes the template sets `LowPriorityIO=true` and `Nice=10` so the
scanner stays out of the way of interactive work.

---

## API reference (`serve` mode)

| Method | Path | Body | Returns |
|---|---|---|---|
| `GET` | `/` | — | the SPA |
| `GET` | `/api/status` | — | scan timing, catalog status (incl. updater), per-scanner stats, decision counts |
| `GET` | `/api/hits` | — | filtered hits; query params: `ecosystem`, `severity`, `decision`, `q`, `include_absent=1` |
| `POST` | `/api/triage` | `{"key":"…","decision":"…","note":"…"}` | the updated hit record |
| `POST` | `/api/scan` | — | `{"ok":true}` (202); kicks the scheduler — non-blocking |

All API responses are JSON, no caching headers. The endpoints are intended
for the bundled UI but are stable enough to script against.

---

## Security & privacy

- **Local-only by default.** The HTTP server binds to `localhost:7777` and
  has no authentication. Don't bind it to a public interface; if you must,
  put it behind your own auth proxy.
- **Read-only scanning.** Every scanner only opens and parses files. No
  writes to anything in `--root`. Nothing is sent over the network.
- **One network interaction: catalog `git pull`.** This is the only outbound
  action lightbee takes, and only when `--catalog` is inside a git repo and
  `--catalog-update-interval > 0`. It's a plain `git` invocation; whatever
  credentials and SSH config are already on your system apply.
- **Plaintext on-disk state.** `inventory.ndjson`, `audit.ndjson`, and
  `state.json` are plain files in your working directory. They contain
  package paths inside your home dir and may reveal what you have
  installed. Treat them as semi-sensitive.
- **No telemetry.** Nothing leaves your machine.

---

## Limitations & caveats

- **Exact-version matching only.** A catalog that lists `1.2.3` will not
  match an installed `1.2.4`, even if both are affected by the same
  advisory. This matches upstream Bumblebee; the catalog is expected to
  enumerate every affected version.
- **No semver awareness** for installed packages either — the version
  string is whatever the package manifest says.
- **Walkers honour `--root` (default `$HOME`) only.** Packages installed
  under `/opt` or `/usr/local` outside Homebrew's Cellar are not seen.
- **The Pub scanner skips git-sourced packages** in `~/.pub-cache/git/`
  because there's no clean version string to report.
- **CocoaPods subspecs are collapsed** under their parent pod (which is
  the unit of versioning).
- **Symlinks are not followed**, both for safety (avoid loops) and speed.
- **The triage UI is single-user.** No multi-operator coordination, no
  audit of who acknowledged what — `state.json` is the only history.
- **No TLS.** The web UI is HTTP because it's `localhost`. If you front it
  with a reverse proxy, terminate TLS there.

---

## Differences vs. upstream Bumblebee

| | upstream `bumblebee` | `lightbee` |
|---|---|---|
| Purpose | fleet-wide endpoint scanning, route to org pipeline | single-machine triage workflow |
| Output | NDJSON inventory + audit logs | same, plus persistent `state.json` |
| Triage workflow | external (ingestion pipeline) | built-in (web UI + decisions) |
| Web UI | none | embedded SPA |
| Catalog format | upstream schema | upstream schema + lightbee-native; both accepted |
| Catalog updates | repo PRs + redeploy | hot-reload on `git pull` |
| Ecosystems | (see upstream README) | npm, pypi, brew, go, cargo, rubygems, packagist, pub, cocoapods, swiftpm, gradle, editor-extension — covers every ecosystem currently appearing in upstream `threat_intel/` catalogs |
| Footprint | larger Go module, more scanners | single small binary, eight scanners |

Lightbee is intentionally not a Bumblebee fork — it consumes the same
catalogs, doesn't try to replace the upstream agent, and stops where
operator triage stops.

---

## Project structure

```
.
├── main.go                              # CLI: scan / watch / serve
├── audit/audit.go                       # Sink interface, file writers, MultiSink
├── catalog/                             # exposure catalog loader + sample
│   ├── catalog.go
│   └── mini-shai-hulud.json
├── scanner/                             # per-ecosystem scanners + shared walk
│   ├── scanner.go                       # runner, Scanner interface
│   ├── walk.go                          # shared FS walker with pruning
│   ├── npm.go pip.go brew.go gomod.go cargo.go
│   ├── rubygems.go composer.go editorext.go
│   ├── pub.go cocoapods.go swiftpm.go gradle.go
├── server/                              # serve mode: HTTP, state, updater, SPA
│   ├── server.go                        # routes, scheduler, scan orchestration
│   ├── state.go                         # dedup'd hits, triage decisions, persistence
│   ├── updater.go                       # git-pull-driven catalog updates
│   ├── ui.go                            # //go:embed for the SPA
│   └── ui/index.html                    # the single-page app
└── scripts/
    └── com.bumblebee.lighttriage.plist  # launchd template
```

---

## License

Lightbee is intended as a thin local-triage layer over Perplexity's
public Bumblebee work. Adopt whatever license suits your fork; the upstream
exposure catalogs remain under their original terms.
