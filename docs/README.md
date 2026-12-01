# Enumscan documentation

This directory is the documentation home for operators, administrators, and
contributors. Start with the path matching what you need:

The Markdown files are canonical. Matching HTML pages are generated with
`make docs`; open [index.html](index.html) for the styled offline manual.

## Use enumscan

- [Getting started](getting-started.md) — prerequisites, build, first scan, and first report.
- [Configuration reference](configuration.md) — configuration sections, profiles, scope, and validation.
- [CLI reference](cli.md) — commands and common invocations.
- [Generated capability manifest](capabilities.md) — authoritative implementation and gating status.
- [Scanning and modules](scanning.md) — discovery, port, HTTP, specialized, passive, and active modules.
- [Reports, dashboard, and API](reporting-api.md) — outputs, local UI, authentication, and integrations.
- [Dashboard operator guide](dashboard.md) — every console view, read-only versus interactive, and what a fresh install needs before data appears.

## Operate enumscan

- [Operations guide](operations.md) — storage, encryption, secrets, monitoring, distributed agents, backup, and release artifacts.
- [Observability and alerting](observability.md) — metric exports, tracing, and alert-routing architecture.
- [Field validation](field_validation.md) — release thresholds and the safe authorized-validation record.
- [PostgreSQL recovery](postgres_recovery.md) — separate-database backup and restore drill.
- [Data lifecycle](data_lifecycle.md) — retention tiers, legal holds, classification, and purge audit.
- [Security model](security.md) — trust boundaries, safe defaults, credential handling, and threat model.
- [Tier 4 active testing](tier4_active_testing.md) — the separate authorization gate and current implementation status.

## Extend enumscan

- [Architecture](architecture.md) — event flow, packages, persistence, and extension points.
- [Plugins and marketplace](plugins.md) — manifests, permissions, signing, installation, Lua, and gRPC.
- [Marketplace governance](marketplace_governance.md) — trust architecture, cryptographic verification, and abuse controls.
- [Make targets](make_targets.md) — every `Makefile` target, what it does, and the variables it reads.
- [Development guide](development.md) — tests, formatting, verification, and contribution workflow.

## Positioning

- [Demonstrations and positioning](demonstrations_and_positioning.md) — intended operators, safe demonstration boundaries, and operational limits.

## Passive intelligence configuration

The runnable example `configs/passive-intel.example.yaml` documents the
`passive_intel` block, every supported source, and the credential environment
variable each provider reads. Start from it, then run `make doctor` for an
offline preflight before any provider is contacted.

## Stable legacy links

Older documentation URLs remain available and are regenerated from the
maintained guides so bookmarks and external links continue to work:

- [API reference](api_reference.html)
- [Operator guide](operator_guide.html)
- [Configuration reference](configuration_reference.html)
- [System architecture](architecture.html)
- [Authorized-use guidance](authorized_use.html)
- [Threat model](threat_model.html)
- [Performance tuning](performance_tuning.html)
- [Module developer guide](module_developer_guide.html)
- [Plugin SDK](plugin_sdk.html)

# Advanced DNS discovery

DNSSEC signature checks and NSEC traversal are disabled by default. Set
`discovery.enable_dnssec_validation: true` to record resolver-visible DNSKEY
and RRSIG validation evidence. NSEC traversal additionally requires
`discovery.enable_nsec_walking: true`; it is bounded by
`discovery.nsec_walk_max_records` (1–128, default 16), uses only the
operator-configured resolver, and never attempts AXFR.

For zones signed with NSEC3, set `discovery.enable_nsec3_walking: true` to
follow the hashed denial-of-existence chain instead. NSEC3 owners are salted
hashes, so the walk recovers chain structure and opt-out posture rather than
host names; it uses the same record bound and configured resolver.
