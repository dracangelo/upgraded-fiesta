# Make targets

The repository `Makefile` is the supported shorthand for the `enumscan` CLI and
the release/test tooling. Running `make` with no target prints the build's
built-in summary (`make help`). This page documents every target, what it does,
and the variables it reads.

All targets run from the repository root. Most delegate to
`go run ./cmd/enumscan -config <CONFIG> <command>`, so they behave exactly like
the corresponding CLI command; see the [CLI reference](cli.md) for command
details.

## Common variables

Pass variables after the target, for example
`make scan CONFIG=configs/acme.yaml SCAN_ID=acme-001`.

| Variable | Default | Used by | Meaning |
| --- | --- | --- | --- |
| `CONFIG` | `configs/example.yaml` | Most targets | Scan or server configuration file. |
| `SCAN_ID` | _(empty)_ | Scan, report, analyze, and delivery targets | Existing or new scan identifier. Required where noted. |
| `FORMAT` | `markdown` | `report` | Report format passed to `report -format`. |
| `VALIDATE_FORMAT` | `text` | `validate-config` | Output format for validation (`text` or `json`). |
| `TEMPLATE` | _(empty)_ | `new-scan-config` | Assessment template name; list them with `make scan-templates`. |
| `OUTPUT_CONFIG` | `configs/my-scan.yaml` | `new-scan-config` | Destination file for a generated configuration. |
| `ENGAGEMENT_CONFIG` | `configs/engagement.yaml` | `engagement-wizard` | Destination file for the wizard's private configuration. |
| `ACTIVE_CONFIG` | `configs/my-active-scan.yaml` | `active-scan-template` | Destination file for the Tier 4 template copy. |
| `WEB_CONFIG` | `configs/my-web-scan.yaml` | `web-template` | Destination file for the web template copy. |
| `QUICK_CONFIG` | `configs/my-quick-scan.yaml` | `quick-template` | Destination file for the quick template copy. |
| `STANDARD_CONFIG` | `configs/my-standard-scan.yaml` | `standard-template` | Destination file for the standard template copy. |
| `EXHAUSTIVE_CONFIG` | `configs/my-exhaustive-scan.yaml` | `exhaustive-template` | Destination file for the exhaustive template copy. |
| `PASSIVE_CONFIG` | `configs/my-passive-scan.yaml` | `passive-intel-template` | Destination file for the passive-intelligence example copy. |
| `BASELINE_SCAN` | _(empty)_ | `compare-scans` | Earlier scan used as the comparison baseline. |
| `CURRENT_SCAN` | _(empty)_ | `compare-scans` | Later scan compared against the baseline. |
| `BACKUP_PATH` | _(empty)_ | `backup-encrypted` | Destination path for the encrypted backup archive. |
| `BACKUP_KEY_ENV` | `ENUMSCAN_BACKUP_KEY` | `backup-encrypted` | Environment variable holding the AES-256 key. |
| `VERSION` | `dev` | Release packaging targets | Version stamped into archive, package, and manifest names. |
| `BIN` | `dist/enumscan` | `build`, `reproducible` | Output path for the local binary. |
| `GO`, `GOCACHE`, `GOFLAGS` | `go`, `/tmp/enumscan-go-build`, `-trimpath -buildvcs=true` | Build and test targets | Toolchain overrides for constrained or CI environments. |

Some targets read additional variables that have no Makefile default and must
be supplied: `AGENT_ID` and `COORDINATOR_URL` (`distributed-agent`), `REPO`
(`git-secrets`), `WEBHOOK_URL` (`notify-webhook`), `SLACK_WEBHOOK_URL`
(`notify-slack`), and `SMTP_SERVER`, `EMAIL_FROM`, `EMAIL_TO`, plus the optional
`SMTP_USERNAME` (`notify-email`).

## Help and documentation

| Target | Purpose |
| --- | --- |
| `help` | Print the built-in summary of operator targets and example invocations. This is also the default goal, so bare `make` prints it. |
| `docs` | Regenerate the HTML manual from the canonical Markdown in `docs/` using `scripts/build_docs.sh` (requires Pandoc). |
| `feature-status-check` | Run `scripts/check_feature_status.py` to verify the generated capability manifest still matches the implementation. |
| `field-validation` | Run the network-free field-validation gate: unit-tests the evaluator, then records benchmarks, the capability manifest, and checksums under `dist/field-validation/`. |

## Build and release

| Target | Purpose |
| --- | --- |
| `build` | Compile the local binary to `$(BIN)` (`dist/enumscan`). |
| `build-cross` | Cross-compile pure-Go binaries for Linux amd64, macOS arm64, and Windows amd64 into `dist/`. |
| `release-archives` | Package already-built binaries into versioned, self-contained archives in `dist/` via `scripts/package_release.sh`. |
| `system-packages` | Build local Debian/RPM packages plus versioned Homebrew and Scoop manifests. |
| `verify-system-packages` | Verify the generated system packages before release. |
| `checksums` | Generate the release checksum manifest over `dist/` for artifact verification. |
| `image` | Build the local non-root container image tagged `enumscan:local`. Publication is a separate release action. |
| `reproducible` | Build twice under `dist/repro-a` and `dist/repro-b`, compare the binaries byte-for-byte, and copy the verified build to `$(BIN)`. |
| `sbom` | Write a machine-readable dependency inventory to `dist/dependencies.json`. |
| `clean` | Remove the `dist/` directory. |

## Verification and quality

| Target | Purpose |
| --- | --- |
| `test` | Run the full Go test suite (`go test ./...`). |
| `test-compile` | Compile all tests without running them; useful where loopback socket binds are prohibited. Not a substitute for `test`. |
| `vet` | Run `go vet ./...`. |
| `fmt-check` | Fail if any Go file is not `gofmt`-clean, listing the files to fix. |
| `verify` | Run `fmt-check`, `vet`, and `test` in sequence. The pre-commit gate. |
| `vulncheck` | Run `govulncheck` against the module graph for release-sensitive dependency changes. |
| `threat-intel-test` | Unit-test the threat-intelligence sync script with `scripts/test_sync_threat_intel.py`. |
| `dashboard-check` | Lint, typecheck, and check the JSX dashboard bundle (`npm --prefix _frontend run check`). |
| `dashboard-build` | Rebuild the embedded dashboard bundle after editing `_frontend/`. The generated file must be committed. |

## Configuration and engagement setup

| Target | Purpose |
| --- | --- |
| `init-db` | Initialize or migrate the configured datastore for `$(CONFIG)`. |
| `validate-config` | Offline validation plus effective-plan preflight in `$(VALIDATE_FORMAT)`; makes no network requests. |
| `engagement-wizard` | Guided first-run engagement: validates scope and prerequisites, previews the effective plan, and writes a private mode-`0600` configuration to `$(ENGAGEMENT_CONFIG)` without overwriting files. |
| `interactive-scan` | One-off guided scan: prompts for an authorized IP/CIDR, profile, and authorization reference, runs only against the entered scope, and removes its temporary configuration afterward. |
| `scan-templates` | List the available assessment templates: `external`, `internal`, `web`, `api`, `active-directory`, `kubernetes`, `cloud`, `bug-bounty`, `compliance`, `passive`, `active-testing`, `quick`, `standard`, `exhaustive`. |
| `new-scan-config` | Create a configuration from a named template: `make new-scan-config TEMPLATE=web OUTPUT_CONFIG=configs/acme.yaml`. |
| `scan-template` | Copy the comprehensive general-purpose `configs/scan.template.yaml` to `configs/my-scan.yaml`; refuses to overwrite. |
| `web-template` | Copy the web template to `$(WEB_CONFIG)`; refuses to overwrite. |
| `quick-template` | Copy the quick template to `$(QUICK_CONFIG)`; refuses to overwrite. |
| `standard-template` | Copy the standard template to `$(STANDARD_CONFIG)`; refuses to overwrite. |
| `exhaustive-template` | Copy the exhaustive template to `$(EXHAUSTIVE_CONFIG)`; refuses to overwrite. |
| `passive-intel-template` | Copy `configs/passive-intel.example.yaml` to `$(PASSIVE_CONFIG)`; refuses to overwrite. The copy documents every supported source and its credential environment variable. |
| `active-scan-template` | Copy the Tier 4 active-testing template to `$(ACTIVE_CONFIG)`; read [Tier 4 active testing](tier4_active_testing.md) and replace every `REPLACE_` value. |
| `doctor` | Report local passive-intelligence provider configuration and environment-variable presence without contacting providers or printing credentials. Start from `configs/passive-intel.example.yaml` or `make passive-intel-template`. |
| `doctor-remote` | Explicitly probe configured credentialed providers with a bounded `example.invalid` query; may consume API quota. |

## Scanning and monitoring

| Target | Purpose |
| --- | --- |
| `scan` (alias `run`) | Run one scan with a required `SCAN_ID`. No target or scan ID is inferred; both come from the authorized configuration and the argument. |
| `active-scan` | Alias of `scan` for a Tier 4 configuration. Configuration validation performs the active authorization preflight before the engine starts. |
| `monitor` | Run the configured bounded recurring scan schedule. |
| `distributed-status` | Inspect the local coordinator ledger. It does not dispatch work. |
| `distributed-agent` | Start a distributed agent with `AGENT_ID` and `COORDINATOR_URL`. |
| `serve` (alias `dashboard`) | Start the local API, dashboard, and SSE/WebSocket server on `127.0.0.1:8080` for `$(CONFIG)`. |

## Reporting, analysis, and delivery

| Target | Purpose |
| --- | --- |
| `report` | Generate a report for `SCAN_ID` in `$(FORMAT)` (for example `markdown`, `json`, `sarif`, `executive`). |
| `analyze-vulnerabilities` | Correlate stored findings with imported vulnerability intelligence. |
| `score-risk` | Compute deterministic risk scores for a scan. |
| `correlate` | Build exposure relationships and attack-path narratives. |
| `compare-scans` | Produce differential results between `BASELINE_SCAN` and `CURRENT_SCAN`. |
| `local-llm-summary` | Request an advisory summary from the configured loopback Ollama service. |
| `sync-neo4j` | Explicitly synchronize a scan's evidence to the configured Neo4j instance. |
| `git-secrets` | Inspect an explicitly named local worktree (`REPO`) for repository secrets, storing redacted fingerprints; never contacts a remote. |
| `notify-webhook` | Explicitly deliver scan results to `WEBHOOK_URL`; HTTPS is required except for localhost test endpoints. |
| `notify-slack` | Explicitly deliver scan results to `SLACK_WEBHOOK_URL`. |
| `notify-email` | Explicitly deliver scan results by SMTP using `SMTP_SERVER`, `EMAIL_FROM`, `EMAIL_TO`, and optional `SMTP_USERNAME`. |
| `tui` | Open the interactive terminal console for `$(CONFIG)`. |

## Storage and recovery

| Target | Purpose |
| --- | --- |
| `backup-encrypted` | Write an AES-256 encrypted backup to `BACKUP_PATH`, reading the key from the environment variable named by `BACKUP_KEY_ENV`. |
| `postgres-migrate` | Run the explicit PostgreSQL core-schema preflight and migration. |
| `postgres-recovery-drill` | Run the separate-database backup and restore drill; requires a recovery DSN and explicit restore confirmation. See [PostgreSQL recovery](postgres_recovery.md). |

## Typical sequences

```sh
# Build and verify a change
make fmt-check vet test
make dashboard-check

# Start from a template, validate, scan, report
make new-scan-config TEMPLATE=web OUTPUT_CONFIG=configs/acme.yaml
make validate-config CONFIG=configs/acme.yaml
make scan CONFIG=configs/acme.yaml SCAN_ID=acme-001
make report CONFIG=configs/acme.yaml SCAN_ID=acme-001 FORMAT=sarif

# Open the operator console
make dashboard CONFIG=configs/acme.yaml
```
