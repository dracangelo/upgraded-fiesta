# Configuration reference

Enumscan uses a deliberately constrained YAML loader. Unknown fields are
rejected; configuration is not arbitrary YAML and does not support anchors or
runtime code. Start from a file in `configs/`.

## Sections

| Section | Purpose |
| --- | --- |
| `database` | SQLite/PostgreSQL selection, pools, and encryption key references |
| `secrets` | Vault, AWS, Azure, GCP, or Kubernetes secret backend |
| `neo4j` | Optional evidence graph synchronization |
| `scope` | Allowed targets and written authorization reference |
| `active_testing` | Separate expiring authorization for intrusive techniques |
| `scheduler` | Worker count, rate limits, and module timeout |
| `discovery` | DNS, liveness, UDP, capture imports, and host limits |
| `portscan` | TCP/UDP ports, profile, raw techniques, and pressure limits |
| `http` | Crawling, APIs, screenshots, cookies, HTTP/3, and gRPC reflection |
| `specialized` | SMB, LDAP, SNMP, cloud, container, database, and protocol checks |
| `passive_intel` | Third-party sources, provider controls, pacing, bounded response caching, and quota checks |
| `scan` | Profile, explicit targets, and optional port overrides |
| `reporting` | Output directory and optional loopback LLM advisory |
| `notifications` | Explicit scan-completed webhook subscription |
| `monitoring` | Bounded recurring runs |
| `api` | Dashboard/API token requirement and token environment variable |

## Scope

```yaml
scope:
  allowed_targets: ["192.0.2.0/24", "example.test"]
  authorization: "CHANGE-1234"
```

Addresses, CIDRs, exact domains, and wildcard domains are supported. A domain
scope includes its subdomains. Redirects and emitted events are checked again
so discovery cannot silently expand the engagement.

## Profiles

Built-in profiles are `quick`, `standard`, `exhaustive`,
`external_infrastructure`, `internal_network`, `web_application`,
`api_assessment`, `active_directory`, `kubernetes`, `cloud_infrastructure`,
`bug_bounty`, and `compliance`.

```yaml
scan:
  profile: "web_application"
  targets: ["app.example.test"]
```

Explicit YAML values override profile defaults. A custom profile can be loaded
with `scan.custom_profile`; see `configs/profiles/http-focused.example.yaml`.

## Scheduler bounds

```yaml
scheduler:
  concurrency: 4
  enable_adaptive_workers: false
  min_concurrency: 1
  global_rate_limit_ms: 100
  per_target_rate_limit_ms: 250
  module_timeout_ms: 15000
```

Adaptive workers never exceed `concurrency`. Per-target and global pacing still
apply. Increase limits only when the engagement and target capacity allow it.

## Opt-in network enumeration

The following capabilities are disabled in the supplied templates unless an
operator deliberately enables them for an authorized scope:

```yaml
discovery:
  # Resolver-only DNSSEC evidence; does not contact discovered authoritative servers.
  enable_dnssec_validation: true
  # More revealing than ordinary DNS collection; bounded to 1–128 names.
  enable_nsec_walking: true
  # Follow an NSEC3 (hashed) denial-of-existence chain in NSEC3-signed zones.
  enable_nsec3_walking: false
  nsec_walk_max_records: 16

specialized:
  # Walks RFC 1213 / HOST-RESOURCES-MIB subtrees for interface, route, ARP,
  # storage, installed-software, and running-process inventory. Requires at
  # least one operator-supplied community string; default communities are never guessed.
  enable_snmp_mib_walk: true
  snmp_communities: ["REPLACE_WITH_AUTHORIZED_COMMUNITY"]
  # Candidate-name object-storage checks (AWS S3, Azure Blob, GCS, DigitalOcean).
  enable_cloud_bucket_discovery: true
  # Non-intrusive handshake and version extraction for MySQL, PostgreSQL, Redis,
  # Cassandra, ClickHouse, InfluxDB, Oracle TNS, and MSSQL.
  enable_database: true
  enable_protocol_enumeration: true

portscan:
  # Enables only the listed UDP ports. Include just authorized services.
  enable_udp: true
  udp_ports: [53, 69, 111, 123, 137, 500, 161, 1812, 1813, 1900, 5060, 5353]
  # Requires raw-socket privileges. FIN, NULL, XMAS, and ACK are explicit;
  # if privileges are unavailable, Enumscan records its connect-probe fallback.
  enable_raw_scanning: true
  raw_techniques: ["FIN", "NULL", "XMAS", "ACK"]
```

NSEC walking never attempts a zone transfer and uses only the configured
resolver. Raw TCP techniques are supported on Linux and macOS only; decoy and
idle scanning are intentionally rejected. Keep these settings `false` or empty
until the engagement authorization covers them.

## Credentials

YAML stores environment-variable or secret-manager references, never secret
values. Examples include `database.postgres_dsn_env`, `http.auth_cookie_env`,
`neo4j.password_env`, and `api.tokens_env`.

## Templates

List the assessment-specific templates and create a private working copy:

```sh
make scan-templates
make new-scan-config TEMPLATE=web OUTPUT_CONFIG=configs/acme-web.yaml
```

The copier refuses to overwrite an existing file and sets the new file to mode
`0600`. Available template names are:

| Name | Wizard id | Intended starting point |
| --- | --- | --- |
| `quick` | `quick` | Fast top-port surface pass |
| `standard` | `standard` | Balanced discovery, service, and web review |
| `external` | `external` | Public perimeter, DNS, TLS, HTTP, and services |
| `internal` | `network` | Internal host and read-only service inventory |
| `web` | `web` | Bounded unauthenticated web application review |
| `api` | `api` | REST, GraphQL, OpenAPI, SOAP, and optional gRPC discovery |
| `active-directory` | `active_directory` | Unauthenticated AD endpoint fingerprinting |
| `kubernetes` | `kubernetes` | Kubernetes API and node metadata enumeration |
| `cloud` | `cloud` | Cloud-facing endpoint inventory |
| `bug-bounty` | `bug_bounty` | Conservative program-scoped surface discovery |
| `compliance` | `compliance` | Evidence-oriented service and web hardening review |
| `passive` | `passive` | Provider-assisted discovery, initially disabled |
| `exhaustive` | `all` | Full-port sweep with specialized protocols, opt-in gated |
| `active-testing` | - | Separate Tier 4 authorization workflow |

Every shipped template in `configs/templates/` is reachable from the wizard
catalog, and every catalog entry has a shipped file — a test enforces both
directions. The catalog is served read-only from
`GET /api/v1/engagement/templates` (id, name, description, profile, focus
areas, modules, and recommended opt-ins), which is what the dashboard's
**New engagement** picker renders.

Additional infrastructure templates remain available directly:
`configs/scan.template.yaml`, `configs/production.yaml`,
`configs/postgres.template.yaml`, `configs/secrets.template.yaml`, and
`configs/monitor.template.yaml`.

For the exhaustive field list and defaults, see
[configuration_reference.html](configuration_reference.html) and the annotated
templates.
