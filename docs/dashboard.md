# Dashboard operator guide

The dashboard is a local, single-page operator console served by the enumscan
API server. It renders persisted scan evidence; it never invents assets,
findings, or relationships. Every view belongs to one **scan ID**, so most
"empty" screens mean the selected scan has no recorded evidence yet, not that
the console is broken.

Start it with:

```sh
make dashboard CONFIG=configs/example.yaml          # equivalent: make serve
enumscan -config configs/example.yaml server --port 8080
```

The server binds to `127.0.0.1` by default and refuses a non-loopback listener
without TLS. The dashboard bundle is embedded in the binary, so it needs no
network access, no CDN, and no Node.js at runtime.

## Contents

- [Before data appears](#before-data-appears)
- [Scan context and the header](#scan-context-and-the-header)
- [The 16 views](#the-16-views)
  - [Vision](#1-vision) · [Overview](#2-overview) · [Host Discovery](#3-host-discovery-phase-01) · [Ports & Services](#4-ports--services-phases-0203)
  - [Web & Technology](#5-web--technology-phases-0508) · [Vulnerabilities](#6-vulnerabilities-phases-2021) · [Correlation](#7-correlation-phase-27)
  - [Asset Graph](#8-asset-graph-phase-28) · [Neo4j Graph](#9-neo4j-graph-phase-28) · [Knowledge Graph](#10-knowledge-graph-phase-36)
  - [Reports](#11-reports-phase-29) · [Screenshots](#12-screenshots-phase-26) · [Live Telemetry](#13-live-telemetry)
  - [Scan History](#14-scan-history) · [Search & Saved Queries](#15-search--saved-queries) · [Integrations](#16-integrations)
- [Read-only versus interactive](#read-only-versus-interactive)
- [Troubleshooting](#troubleshooting)

The sidebar groups views as **Product** (Vision), **Console** (Overview),
**Pipeline** (phases 01–36), and **System** (operational views).

## Before data appears

A fresh install shows a working console with empty views. That is expected.
Work through these steps in order; stop when you have what you need.

1. **A configuration and an initialized datastore.** The console reads the same
   database the CLI writes. Run `make init-db CONFIG=<config>` once, and confirm
   `database.path` points at the file you intend to inspect.
2. **An authorized scope in the server configuration.** `Start scan` uses the
   server's configuration, and the server refuses to dispatch without a target
   inside scope and a written `scope.authorization` value. Fill both in the
   configuration, not in the browser.
3. **A scan.** Either press **Start scan** in the header (target and profile
   come from the header fields), use **Upload YAML** to validate and run an
   operator-supplied configuration, or run `make scan CONFIG=<config>
   SCAN_ID=<id>` and enter that ID in the header. Evidence views stay empty
   until a scan records assets.
4. **Vulnerability enrichment (optional).** The Vulnerabilities view shows
   CVSS, EPSS, and CISA KEV columns only for findings matched against a local
   NVD mirror. Import a delta with `enumscan -config <config> import-nvd
   -file <nvd-delta.json>`; without it, scan findings still appear but those
   columns stay empty.
5. **Neo4j (optional).** The Neo4j view needs `neo4j.uri`, `neo4j.username`,
   and `neo4j.password_env` in the server configuration, the named password
   variable exported in the server process, and an explicit `make sync-neo4j
   CONFIG=<config> SCAN_ID=<id>`. Until then the view shows a setup card with
   the exact steps and command.
6. **Screenshots (optional).** The gallery lists only checksum-verified
   artifacts from a configured local renderer. Set the renderer command and
   output directory, and enable captures; the default configuration disables
   them.
7. **Passive-provider checks (optional).** The Integrations view reports
   readiness from configuration and environment variables only. Configure
   sources, then preflight with `make doctor`.

One authentication caveat: when API tokens are configured
(`ENUMSCAN_API_TOKENS` or a static key), every request — including the page
itself — requires `X-API-Key` or a bearer token, and the bundled console has no
token prompt. Use it against a loopback server without tokens, or in front of a
proxy that adds the header. Do not expose an unauthenticated console beyond
loopback.

## Scan context and the header

The header is the console's only global control surface:

| Control | Effect |
| --- | --- |
| **Scan ID** + **Load scan** | Selects the scan every view reads. The ID is mirrored into the URL fragment, so reloading keeps it. Defaults to `default`. Enter also loads. |
| **Target** + profile | Inputs used by `Start scan` (or **New scan** on Overview). Selecting a profile does not change an existing scan. |
| **Start scan** | `POST /api/v1/scans/run`. Dispatches immediately against the configured scope and switches the console to the new scan ID. |
| **Upload YAML** | Opens the upload dialog. The file is parsed and scope-checked by the server before anything runs; it can narrow the authorized scope, never widen it. 512 KiB limit, `.yaml`/`.yml` only. |
| **New engagement** | Opens the engagement wizard. It downloads a generated YAML configuration; nothing is written to the server. |
| **Theme** | Light/dark toggle, stored in browser `localStorage` only. |

The header's status line shows the current phase and completed module count from
`/api/v1/metrics`. The console polls the snapshot every four seconds, so views
update without manual refreshes; streaming views use server-sent events.

## The 16 views

### 1. Vision

**Shows:** the product charter, the four safety rules (scope before packets,
double-gated intrusive checks, evidence not exploitation, local by default), and
the full capability posture — counts and per-category entries with status
(Implemented, Experimental, Gated, Planned, Excluded) read from
`/api/v1/capabilities`, the same manifest behind `enumscan capabilities`.

**Read-only.** The only actions are **New engagement** (downloads a YAML
configuration) and **Open scan overview** (navigation). An empty state here
means the API is unreachable, not that the scan is empty.

### 2. Overview

**Shows:** five headline counters (live hosts, open ports, technologies, secret
indicators, critical findings), pipeline progress (scan status, active workers,
queued events, running modules, queue ETA, completed/failed module runs,
throughput, completion), the findings-by-severity donut, and summary cards for
coordinator agents/jobs, capability counts, and the most recent audit action.
The live findings feed lists the five newest findings.

**Interactive.** This is the only view with scan control: **New scan**,
**Pause**, and **Resume** (`POST /api/v1/scans/run`, `/pause`, `/resume`).
Pause and resume apply to the selected scan ID. **Export report** only navigates
to Reports.

### 3. Host Discovery (phase 01)

**Shows:** the resolved asset table — type, asset value, parent/scope, and
status metadata — with a client-side filter. Long inventories are capped at 500
rendered rows, and the footer says so; use the filter to narrow, or the API for
complete exports.

**Read-only.** **Re-run discovery** only re-reads current evidence; it does not
re-run modules or send traffic.

### 4. Ports & Services (phases 02–03)

**Shows:** counts of service/port records, open TCP, and open UDP, followed by
the service-fingerprint table (host, port, service, version, confidence). UDP
appears only when UDP probing was enabled for the engagement.

**Read-only.**

### 5. Web & Technology (phases 05–08)

**Shows:** detected-stack chips (up to 40 technology/HTTP/TLS evidence records)
and a security-header audit listing header, cookie, CORS, and clickjacking
findings with severity.

**Read-only.** Both panels state explicitly when no HTTP evidence has been
recorded, which usually means the scan had no web targets or the crawler was
disabled.

### 6. Vulnerabilities (phases 20–21)

**Shows:** the findings table with severity, title, asset, CVSS, EPSS, and a KEV
flag. Enrichment columns are populated from the local NVD mirror, so they are
empty until a delta is imported (see [Before data appears](#before-data-appears)).

**Read-only.** **Re-run vuln intel** re-reads current findings; it does not
import data or start an analysis pass.

### 7. Correlation (phase 27)

**Shows:** stored correlation inputs — the findings that correlation can consume
— as a single feed. The view deliberately renders no synthetic or speculative
attack paths; paths exist only when the pipeline recorded them.

**Read-only.** Start with `make correlate CONFIG=<config> SCAN_ID=<id>` to build
exposure relationships before expecting a populated view.

### 8. Asset Graph (phase 28)

**Shows:** an SVG chart of recorded nodes and edges, with a relationship filter
(**All Relationships**, **Attack Surface**, **Attack Path**). Selecting a node
(click or Enter) shows its label and type beneath the chart. Layout is a fixed
grid, not a force simulation, so positions are stable between refreshes; only
the first 48 nodes are drawn.

**Read-only.** This is the local, evidence-backed graph. It works without Neo4j.

### 9. Neo4j Graph (phase 28)

**Shows:** the graph returned by one fixed, scan-scoped server-side query
against the configured Neo4j instance. This view never sends user-supplied
Cypher and has no query box.

**Read-only.** **Refresh graph** re-runs the read. When synchronization is not
configured (HTTP 503, code `neo4j_not_configured`), the view renders a setup card
with the three configuration keys, the sync command, and retry/fallback
buttons. A node-less result means the scan has not been synchronized; run
`make sync-neo4j CONFIG=<config> SCAN_ID=<id>`. **View local graph** switches to
the Asset Graph, which needs no external service.

### 10. Knowledge Graph (phase 36)

**Shows:** a searchable, type-filtered node table (Asset, Service, Technology,
Secret, Identity, Cloud) over `/api/v1/knowledge-graph`, plus the selected
node's ID, type, and label. The query is a server-side filter, not free-form
Cypher or SQL; an empty result means no stored relationship matched.

**Read-only.**

### 11. Reports (phase 29)

**Shows:** a reference panel — available formats (JSON, Markdown, HTML, PDF,
SARIF, Neo4j/Cypher/JSON) and the exact CLI invocation. The console does not
generate or store reports; it intentionally shows no size estimate before a
report exists.

**Read-only.** Generate reports with `make report CONFIG=<config> SCAN_ID=<id>
FORMAT=<format>`; see [Reports, dashboard, and API](reporting-api.md).

### 12. Screenshots (phase 26)

**Shows:** a gallery of browser captures with their target and metadata, served
from `/api/v1/screenshots/<id>/content`. Only artifacts the API has
integrity-checked are listed.

**Read-only.** The empty state is the normal result of a disabled renderer; see
step 6 of [Before data appears](#before-data-appears).

### 13. Live Telemetry

**Shows:** a scrolling log terminal fed by the `/api/v1/logs/stream`
server-sent-event stream for the selected scan, keeping the most recent 100
entries. It shows nothing before a scan produces log events.

**Read-only.**

### 14. Scan History

**Shows:** up to 50 persisted scans with status, start time, and asset, finding,
and event counts. **Open** selects that scan and jumps to Overview; it changes
only the console's context.

**Read-only** with respect to scan data.

### 15. Search & Saved Queries

**Shows:** a search box over the selected scan's assets and findings
(`GET /api/v1/search`) and the list of saved queries, which fill the search box
when clicked. Saved queries store the search text only — never evidence or
credentials.

**Interactive.** **Save current query** writes a named query to the local
database (`POST /api/v1/saved-queries`). This is the only view whose action
persists data.

### 16. Integrations

**Shows:** one card per configured passive-intelligence provider with status,
mode, declared capabilities, API contract version, credential status (never the
value), remaining quota and reset time, update status, and missing environment
variables, plus any configuration warnings.

**Read-only.** No provider is contacted from this view. Use `make doctor` for an
offline preflight and `make doctor-remote` for an explicit, bounded probe.

## Read-only versus interactive

| View | Mutates scan data | Writes anything |
| --- | --- | --- |
| Vision, Host Discovery, Ports & Services, Web & Technology, Vulnerabilities, Correlation, Asset Graph, Neo4j Graph, Knowledge Graph, Reports, Screenshots, Live Telemetry, Scan History, Integrations | No | No |
| Overview | Yes — run, pause, resume a scan | Scan state |
| Search & Saved Queries | No | Saved query only |

Global actions that change state: **Start scan** and **Upload YAML** in the
header; **New engagement** downloads a file and writes nothing. Everything else
is a read of persisted evidence or a client-side filter. The dashboard exposes
no finding review, assignment, or secret-management actions.

## Troubleshooting

| Symptom | Meaning and next step |
| --- | --- |
| Status message "Evidence connection unavailable. Check the local API and selected scan ID." | The snapshot request failed: the server is down, the scan ID does not exist, or a token-protected API rejected the call. Fix the server or the ID; start a scan if the database is empty. |
| Every view is empty, the header shows no scan | No scan is selected or the database has none. Run a scan and enter its ID, or pick one in Scan History. |
| "Neo4j synchronization is not configured" card | Expected until `neo4j.*` is configured, the password variable is exported, and the scan is synchronized. Follow the card's steps, then **Refresh graph**. |
| Neo4j card says the graph is unavailable | The endpoint or credentials are unreachable from the server. Retry after fixing connectivity; the view never accepts custom Cypher. |
| Graph or Knowledge Graph shows no nodes | No evidence of that type is stored for this scan, or the relevant analysis pass has not run. Try the Asset Graph with **All Relationships**, then run the corresponding CLI command. |
| Vulnerability CVSS/EPSS/KEV columns are empty | No NVD mirror data has been imported, or no finding matched a CPE. |
| Screenshot gallery is empty | The renderer is disabled or no integrity-checked artifact exists. |
| Integrations says no sources are configured | `passive_intel` is empty or disabled. Add only sources authorized for the engagement. |
| Views fit at desktop and tablet widths but the table scrolls sideways | Expected: wide tables scroll horizontally below the tablet breakpoint, and the sidebar collapses. |

For the API behind the console, see [API contracts](api_contracts.md) and
[Reports, dashboard, and API](reporting-api.md). For starting, stopping, and
backing up the server, see the [operations guide](operations.md).
