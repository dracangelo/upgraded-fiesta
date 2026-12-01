# CLI reference

General form:

```text
enumscan -config <configuration.yaml> <command> [arguments]
```

## Workflow Groups & Commands

### 1. First-Run & Engagement Setup

| Command | Purpose |
| --- | --- |
| `engagement-wizard [-target target] [-template template] [-authorization ref] [-output path] [-yes] [-passive-sources list]` | Interactive first-run wizard: validates scope and prerequisites, checks database writability, lists every advanced opt-in and passive-intelligence source with its credential variable, displays effective-plan preview with duration/probe estimates, and creates private mode-`0600` scope-locked configuration upon explicit operator confirmation. Unsupported source names are rejected before the config is written. |
| `init-db` | Initialize or migrate the configured datastore |
| `validate-config [-format text\|json]` | Offline validation and effective execution-plan preflight |
| `capabilities [-format text\|json\|markdown]` | Report authoritative feature status without loading a scan configuration |
| `doctor [-remote] [-format text\|json]` | Validate provider configuration; `-remote` performs explicit bounded provider calls |

Supported assessment templates for `engagement-wizard`:
- `quick`: Fast, low-pressure surface check
- `standard`: General Infrastructure Enumeration (host, port, service, banner, and web discovery)
- `web`: Web Application & Surface Discovery (crawling, JS analysis, API endpoints, TLS)
- `network`: Internal Network & Infrastructure (service, banner, protocol capabilities)
- `api`: API & Microservice Assessment (REST, GraphQL, OpenAPI metadata)
- `external`: External Perimeter Reconnaissance (DNS record harvest, external perimeter)
- `cloud`: Cloud Exposure & Asset Mapping (cloud endpoints, certificates, exposure mapping)
- `active_directory`: Active Directory and Windows infrastructure
- `kubernetes`: Kubernetes and container control planes
- `bug_bounty`: Bug-bounty scope with explicit opt-ins
- `compliance`: Evidence-oriented compliance posture run
- `passive`: Passive intelligence and offline-source discovery only
- `all`: All Scan Types (Exhaustive full-surface enumeration across all safe modules)

## Passive intelligence

Passive intelligence is opt-in. `passive_intel.enabled` is the master switch,
and a provider runs only when it appears in `passive_intel.sources` (or is
switched on with `provider_controls`). Credentials are read from the process
environment, never from YAML:

| Source | Credential environment variable |
| --- | --- |
| `virustotal` | `VIRUSTOTAL_API_KEY` |
| `shodan` (IP-only) | `SHODAN_API_KEY` |
| `censys` (IP-only) | `CENSYS_API_ID` and `CENSYS_API_SECRET` |
| `securitytrails` | `SECURITYTRAILS_API_KEY` |
| `fofa` | `FOFA_EMAIL` and `FOFA_API_KEY` |
| `hunter` | `HUNTER_API_KEY` |
| `whoisxml` | `WHOISXML_API_KEY` |
| `hibp` | `HIBP_API_KEY` |
| `github` | `GITHUB_TOKEN` |
| `gitlab` | `GITLAB_TOKEN`; optional `GITLAB_API_URL` for self-hosted |
| `dnsdb` | `DNSDB_API_KEY` |
| `abuseipdb` (IP-only) | `ABUSEIPDB_API_KEY` |
| `greynoise` (IP-only) | `GREYNOISE_API_KEY` |
| `binaryedge` (IP-only) | `BINARYEDGE_API_KEY` |
| `urlscan` | `URLSCAN_API_KEY` |
| `otx` | `OTX_API_KEY` |
| `paste` | `PASTE_MONITOR_URL` (operator endpoint) |
| `circl_cve`, `wayback`, `bucket` | none |

Copy `configs/passive-intel.example.yaml` (or run `make passive-intel-template`)
for a commented configuration covering sources, `provider_controls`,
`provider_versions`, pacing, retry bounds, and response caching. Then run
`doctor` for the offline preflight and `doctor -remote` only when a bounded
provider probe is authorized.

### 2. Scan Execution & Monitoring

| Command | Purpose |
| --- | --- |
| `run <scan-id>` | Run one scope-validated scan |
| `monitor [-prefix name]` | Run the configured bounded monitoring schedule |
| `server [-port 8080]` | Start the local API, dashboard, and SSE/WS stream server |

## Analyze and report

| Command | Purpose |
| --- | --- |
| `report <scan-id> -format <format>` | Generate a report from stored evidence |
| `analyze-vulnerabilities <scan-id>` | Correlate findings with imported intelligence |
| `score-risk <scan-id>` | Calculate deterministic risk scores |
| `correlate <scan-id>` | Build exposure relationships and attack-path narratives |
| `compare-scans <baseline> <current>` | Produce differential results |
| `local-llm-summary <scan-id>` | Request an advisory from a configured loopback Ollama service |
| `sync-neo4j <scan-id>` | Explicitly synchronize evidence to configured Neo4j |

## Import

```sh
enumscan -config configs/my-scan.yaml import-report scan-001 \
  -tool nuclei -file findings.json
enumscan -config configs/my-scan.yaml import-nvd -file nvd-delta.json
enumscan -config configs/my-scan.yaml git-secrets repo-001 \
  -repo /absolute/path/to/authorized/repository
```

Supported report importers are `nuclei`, `openvas`, and `nessus`.

## Notifications

`notify-webhook`, `notify-slack`, and `notify-email` are explicit delivery
commands. Automatic webhook delivery occurs only when the scan-completed
subscription is enabled.

## Storage and secrets

- `backup-encrypted <path> -key-env <name>`
- `restore-encrypted <path> -confirm -key-env <name>`
- `postgres-migrate`
- `secret-check <name>`
- `secret-set <name> -value-env <name>`
- `secret-rotate <name> -value-env <name>`

## Distributed operation

- `distributed-status`
- `distributed-enqueue <scan-id>`
- `distributed-enroll -agent <id> -public-key <base64>`
- `distributed-heartbeat -agent <id>`
- `distributed-lease -agent <id>`
- `distributed-complete -agent <id> -job <id> -status completed|failed`
- `distributed-agent -agent <id> -coordinator <https-url>`

## Plugins

Plugin subcommands include `plugin-search`, `plugin-install`, `plugin-update`,
`plugin-rate`, and `plugin-registry`. Run the binary without a command for the
complete built-in usage output.

## Common Operator Workflow Examples

```bash
# 1. Guided first-run engagement setup:
enumscan engagement-wizard -target 192.168.1.0/24 -template network -authorization AUTH-2026-001 -output configs/corp.yaml -yes

# 2. Offline validation and effective-plan dry-run:
enumscan -config configs/corp.yaml validate-config

# 3. Execute scan and view findings:
enumscan -config configs/corp.yaml run scan-corp-01
enumscan -config configs/corp.yaml report scan-corp-01 -format executive
enumscan -config configs/corp.yaml report scan-corp-01 -format sarif

# 4. Interactive Terminal Console:
enumscan -config configs/corp.yaml tui

# 5. Backup database with key encryption:
enumscan -config configs/corp.yaml backup-encrypted backups/corp-01.enc -key-env BACKUP_KEY
```
