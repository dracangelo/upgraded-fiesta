GO ?= go
GOCACHE ?= /tmp/enumscan-go-build
GOFLAGS ?= -trimpath -buildvcs=true
CONFIG ?= configs/example.yaml
ACTIVE_CONFIG ?= configs/my-active-scan.yaml
WEB_CONFIG ?= configs/my-web-scan.yaml
QUICK_CONFIG ?= configs/my-quick-scan.yaml
STANDARD_CONFIG ?= configs/my-standard-scan.yaml
EXHAUSTIVE_CONFIG ?= configs/my-exhaustive-scan.yaml
PASSIVE_CONFIG ?= configs/my-passive-scan.yaml
TEMPLATE ?=
OUTPUT_CONFIG ?= configs/my-scan.yaml
ENGAGEMENT_CONFIG ?= configs/engagement.yaml
SCAN_ID ?=
FORMAT ?= markdown
VALIDATE_FORMAT ?= text
OUTPUT_DIR ?= reports
BIN ?= dist/enumscan
NVD_FILE ?=
BASELINE_SCAN ?=
CURRENT_SCAN ?=
BACKUP_PATH ?=
BACKUP_KEY_ENV ?= ENUMSCAN_BACKUP_KEY
VERSION ?= dev

.DEFAULT_GOAL := help

.PHONY: help init-db backup-encrypted postgres-migrate postgres-recovery-drill serve dashboard dashboard-build dashboard-check run scan validate-config monitor distributed-status distributed-agent engagement-wizard interactive-scan scan-template web-template quick-template standard-template exhaustive-template passive-intel-template scan-templates new-scan-config active-scan-template active-scan docs feature-status-check field-validation doctor doctor-remote report notify-webhook notify-slack notify-email local-llm-summary sync-neo4j analyze-vulnerabilities score-risk correlate compare-scans \
	build build-cross release-archives system-packages verify-system-packages checksums image test test-compile vet fmt-check verify reproducible sbom vulncheck threat-intel-test git-secrets tui clean


help:
	@printf '%s\n' \
	  'enumscan development and operator targets (every supported make target):' \
	  '  make help                           # this summary' \
	  '' \
	  'SETUP AND VALIDATION' \
	  '  make engagement-wizard ENGAGEMENT_CONFIG=configs/acme.yaml  # guided scope-locked config; lists every opt-in and passive source' \
	  '  make interactive-scan                    # one-off authorized scan from a temporary config' \
	  '  make init-db CONFIG=configs/example.yaml' \
	  '  make validate-config CONFIG=configs/my-scan.yaml  # offline effective-plan preflight' \
	  '  make scan-templates                      # list assessment templates' \
	  '  make new-scan-config TEMPLATE=web OUTPUT_CONFIG=configs/acme.yaml' \
	  '  make scan-template | quick-template | standard-template | exhaustive-template | web-template' \
	  '  make passive-intel-template              # copy configs/passive-intel.example.yaml to configs/my-passive-scan.yaml' \
	  '  make active-scan-template ACTIVE_CONFIG=configs/my-active-scan.yaml' \
	  '' \
	  'PASSIVE INTELLIGENCE (credentials come only from the environment, never YAML)' \
	  '  make doctor CONFIG=configs/my-passive-scan.yaml         # offline provider preflight; no network requests' \
	  '  make doctor-remote CONFIG=configs/my-passive-scan.yaml  # explicit bounded provider probe; may consume quota' \
	  '  sources: virustotal shodan censys securitytrails fofa hunter whoisxml hibp github gitlab dnsdb circl_cve' \
	  '           abuseipdb greynoise binaryedge urlscan otx wayback bucket paste' \
	  '  env:     SHODAN_API_KEY, CENSYS_API_ID/CENSYS_API_SECRET, SECURITYTRAILS_API_KEY, FOFA_EMAIL/FOFA_API_KEY,' \
	  '           VIRUSTOTAL_API_KEY, HUNTER_API_KEY, WHOISXML_API_KEY, HIBP_API_KEY, GITHUB_TOKEN, GITLAB_TOKEN,' \
	  '           DNSDB_API_KEY, ABUSEIPDB_API_KEY, GREYNOISE_API_KEY, BINARYEDGE_API_KEY, URLSCAN_API_KEY, OTX_API_KEY' \
	  '  extras:  PASTE_MONITOR_URL (paste only); GITLAB_API_URL (optional self-hosted GitLab)' \
	  '  example: configs/passive-intel.example.yaml' \
	  '' \
	  'SCAN EXECUTION' \
	  '  make scan CONFIG=configs/example.yaml SCAN_ID=authorized-scan' \
	  '  make run CONFIG=configs/example.yaml SCAN_ID=authorized-scan   # alias of scan' \
	  '  make monitor CONFIG=configs/monitor.template.yaml  # bounded recurring authorized scans' \
	  '  make active-scan CONFIG=configs/my-active-scan.yaml SCAN_ID=authorized-active-scan' \
	  '  make tui CONFIG=configs/example.yaml' \
	  '' \
	  'DASHBOARD AND API' \
	  '  make dashboard CONFIG=configs/example.yaml  # local console on http://127.0.0.1:8080/' \
	  '  make serve CONFIG=configs/example.yaml      # alias of dashboard' \
	  '  make dashboard-build                        # rebuild the embedded console bundle after editing _frontend/' \
	  '  make dashboard-check                        # lint and typecheck the console bundle' \
	  '' \
	  'DISTRIBUTED OPERATIONS' \
	  '  make distributed-status CONFIG=configs/example.yaml  # local coordinator ledger only; does not dispatch work' \
	  '  make distributed-agent CONFIG=configs/agent.yaml AGENT_ID=agent-east COORDINATOR_URL=https://coordinator:8080' \
	  '' \
	  'ANALYSIS AND DELIVERY' \
	  '  make report CONFIG=configs/example.yaml SCAN_ID=authorized-scan FORMAT=markdown' \
	  '  make analyze-vulnerabilities CONFIG=configs/example.yaml SCAN_ID=authorized-scan' \
	  '  make score-risk CONFIG=configs/example.yaml SCAN_ID=authorized-scan' \
	  '  make correlate CONFIG=configs/example.yaml SCAN_ID=authorized-scan' \
	  '  make compare-scans CONFIG=configs/example.yaml BASELINE_SCAN=scan-a CURRENT_SCAN=scan-b' \
	  '  make git-secrets CONFIG=configs/example.yaml SCAN_ID=repo-a REPO=/absolute/path/to/repo' \
	  '  make local-llm-summary CONFIG=configs/my-scan.yaml SCAN_ID=authorized-scan  # configured loopback Ollama only' \
	  '  make sync-neo4j CONFIG=configs/my-scan.yaml SCAN_ID=authorized-scan  # explicit configured evidence sync' \
	  '  make notify-webhook CONFIG=configs/my-scan.yaml SCAN_ID=authorized-scan WEBHOOK_URL=https://...' \
	  '  make notify-slack CONFIG=configs/my-scan.yaml SCAN_ID=authorized-scan SLACK_WEBHOOK_URL=https://...' \
	  '  make notify-email CONFIG=configs/my-scan.yaml SCAN_ID=authorized-scan SMTP_SERVER=smtp.example:587 EMAIL_FROM=... EMAIL_TO=...' \
	  '' \
	  'STORAGE AND RECOVERY' \
	  '  make backup-encrypted CONFIG=configs/my-scan.yaml BACKUP_PATH=/secure/path/enumscan.esb  # key from ENUMSCAN_BACKUP_KEY' \
	  '  make postgres-migrate CONFIG=configs/postgres.template.yaml  # explicit PostgreSQL core-schema preflight' \
	  '  make postgres-recovery-drill  # requires separate recovery DSN and explicit restore confirmation' \
	  '' \
	  'DOCUMENTATION AND QUALITY' \
	  '  make docs                          # regenerate HTML documentation from Markdown (requires pandoc)' \
	  '  make feature-status-check          # verify the capability manifest matches the implementation' \
	  '  make field-validation              # network-free release validation record under dist/field-validation' \
	  '  make test | test-compile | vet | fmt-check | verify' \
	  '  make vulncheck | threat-intel-test | sbom' \
	  '' \
	  'BUILD, PACKAGE, AND RELEASE' \
	  '  make build | build-cross | reproducible' \
	  '  make release-archives | system-packages | verify-system-packages | checksums VERSION=v1.2.3' \
	  '  make image | clean'

init-db:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) init-db

backup-encrypted:
	@test -n "$(BACKUP_PATH)" || (echo 'BACKUP_PATH is required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) backup-encrypted "$(BACKUP_PATH)" -key-env "$(BACKUP_KEY_ENV)"

postgres-migrate:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) postgres-migrate

postgres-recovery-drill:
	sh scripts/postgres_recovery_drill.sh

# Starts the local operator dashboard at http://127.0.0.1:8080/.
serve dashboard:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) server

dashboard-build:
	npm --prefix _frontend run build

dashboard-check:
	npm --prefix _frontend run check

# No target or scan ID is inferred: both must be present in the authorized config.
run scan:
	@test -n "$(SCAN_ID)" || (echo 'SCAN_ID is required, e.g. make scan SCAN_ID=authorized-scan'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) run $(SCAN_ID)

validate-config:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) validate-config -format $(VALIDATE_FORMAT)

monitor:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) monitor

distributed-status:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) distributed-status

distributed-agent:
	@test -n "$(AGENT_ID)" && test -n "$(COORDINATOR_URL)" || (echo 'AGENT_ID and COORDINATOR_URL are required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) distributed-agent -agent "$(AGENT_ID)" -coordinator "$(COORDINATOR_URL)"

# Creates an editable passive-intelligence copy that documents every source and
# the credential environment variable each provider reads. Never overwrites.
passive-intel-template:
	@test ! -e "$(PASSIVE_CONFIG)" || (echo '$(PASSIVE_CONFIG) already exists; choose another PASSIVE_CONFIG or edit it directly'; exit 2)
	cp configs/passive-intel.example.yaml "$(PASSIVE_CONFIG)"
	@echo 'Created $(PASSIVE_CONFIG). Set provider credentials in the environment, replace the target and authorization, then run make validate-config CONFIG=$(PASSIVE_CONFIG) and make doctor CONFIG=$(PASSIVE_CONFIG).'

# Creates an editable, engagement-specific copy without overwriting an existing file.
scan-template:
	@test ! -e configs/my-scan.yaml || (echo 'configs/my-scan.yaml already exists; choose another filename or edit it directly'; exit 2)
	cp configs/scan.template.yaml configs/my-scan.yaml
	@echo 'Created configs/my-scan.yaml. Replace the REPLACE_ values before running make scan CONFIG=configs/my-scan.yaml SCAN_ID=<id>.'

web-template:
	@test ! -e "$(WEB_CONFIG)" || (echo '$(WEB_CONFIG) already exists; choose another WEB_CONFIG or edit it directly'; exit 2)
	cp configs/web.template.yaml "$(WEB_CONFIG)"
	@echo 'Created $(WEB_CONFIG). Replace the REPLACE_ values before running make scan CONFIG=$(WEB_CONFIG) SCAN_ID=<id>.'

quick-template:
	@test ! -e "$(QUICK_CONFIG)" || (echo '$(QUICK_CONFIG) already exists; choose another QUICK_CONFIG or edit it directly'; exit 2)
	cp configs/quick.template.yaml "$(QUICK_CONFIG)"
	@echo 'Created $(QUICK_CONFIG). Replace the REPLACE_ values before running make scan CONFIG=$(QUICK_CONFIG) SCAN_ID=<id>.'

standard-template:
	@test ! -e "$(STANDARD_CONFIG)" || (echo '$(STANDARD_CONFIG) already exists; choose another STANDARD_CONFIG or edit it directly'; exit 2)
	cp configs/standard.template.yaml "$(STANDARD_CONFIG)"
	@echo 'Created $(STANDARD_CONFIG). Replace the REPLACE_ values before running make scan CONFIG=$(STANDARD_CONFIG) SCAN_ID=<id>.'

exhaustive-template:
	@test ! -e "$(EXHAUSTIVE_CONFIG)" || (echo '$(EXHAUSTIVE_CONFIG) already exists; choose another EXHAUSTIVE_CONFIG or edit it directly'; exit 2)
	cp configs/exhaustive.template.yaml "$(EXHAUSTIVE_CONFIG)"
	@echo 'Created $(EXHAUSTIVE_CONFIG). Replace the REPLACE_ values before running make scan CONFIG=$(EXHAUSTIVE_CONFIG) SCAN_ID=<id>.'

scan-templates:
	@printf '%s\n' external internal web api active-directory kubernetes cloud bug-bounty compliance passive active-testing quick standard exhaustive

new-scan-config:
	@test -n "$(TEMPLATE)" || (echo 'TEMPLATE is required; run make scan-templates'; exit 2)
	sh scripts/new_scan_config.sh "$(TEMPLATE)" "$(OUTPUT_CONFIG)"

# Creates a private Tier 4 engagement config without overwriting an existing file.
active-scan-template:
	@test ! -e "$(ACTIVE_CONFIG)" || (echo '$(ACTIVE_CONFIG) already exists; choose another ACTIVE_CONFIG'; exit 2)
	cp configs/active-testing.template.yaml "$(ACTIVE_CONFIG)"
	@echo 'Created $(ACTIVE_CONFIG). Read docs/tier4_active_testing.md and replace every REPLACE_ value.'

# Configuration validation performs the active authorization preflight before
# the engine starts. Individual probe runners may only execute allowlisted names.
active-scan: scan

docs:
	sh scripts/build_docs.sh

feature-status-check:
	GOCACHE=$(GOCACHE) python3 scripts/check_feature_status.py

field-validation:
	python3 -m unittest scripts/test_evaluate_field_validation.py
	GOCACHE=$(GOCACHE) sh scripts/run_field_validation.sh

# Reports only local passive-intelligence configuration and environment-variable
# presence. It never contacts providers or displays credential values.
doctor:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) doctor

# An explicit, bounded provider probe. This sends a non-target example.invalid
# query only to configured credentialed providers and may consume API quota.
doctor-remote:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) doctor -remote

# Guided first-run workflow. The CLI validates authorization and emits a new
# mode-0600 configuration, never overwriting an existing engagement file.
engagement-wizard:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan engagement-wizard -output "$(ENGAGEMENT_CONFIG)"

# Guided one-off workflow. It writes a 0600 temporary config, runs only against
# the entered scope, and removes that temporary config at the end.
interactive-scan:
	@set -eu; \
	printf 'Authorized IP or CIDR: ' >&2; read -r target; \
	case "$$target" in ''|*[!0-9A-Fa-f:./]*) echo 'Target must be an IPv4/IPv6 address or CIDR.' >&2; exit 2;; esac; \
	printf 'Scan type [quick|standard|exhaustive] (standard): ' >&2; read -r profile; \
	profile=$${profile:-standard}; \
	case "$$profile" in quick|standard|exhaustive) ;; *) echo 'Scan type must be quick, standard, or exhaustive.' >&2; exit 2;; esac; \
	printf 'Written authorization reference: ' >&2; read -r authorization; \
	case "$$authorization" in ''|*[![:alnum:]_.:/-]*) echo 'Authorization reference may contain only letters, numbers, ., _, :, /, and -.' >&2; exit 2;; esac; \
	scan_id=interactive-$$(date +%Y%m%d%H%M%S); \
	tmp_config=$$(mktemp "$${TMPDIR:-/tmp}/enumscan-scan.XXXXXX"); \
	trap 'rm -f "$$tmp_config"' EXIT HUP INT TERM; \
	umask 077; \
	printf '%s\n' \
	  'database:' '  path: "data/enumscan-interactive.sqlite"' \
	  'scope:' "  allowed_targets: [\"$$target\"]" "  authorization: \"$$authorization\"" \
	  'scheduler:' '  concurrency: 4' '  global_rate_limit_ms: 100' '  per_target_rate_limit_ms: 250' '  module_timeout_ms: 15000' \
	  'discovery:' '  cidr_max_hosts: 256' '  enable_dns_discovery: true' '  enable_dns_records: true' '  enable_reverse_dns: true' '  enable_wildcard_dns: true' '  enable_rdap: false' '  enable_icmp_sweep: false' '  enable_tcp_host_probes: true' '  tcp_probe_ports: [22, 80, 443]' '  enable_udp_live_probes: false' '  udp_probe_ports: []' '  passive_dns_files: []' '  certificate_transparency_files: []' '  passive_capture_files: []' \
	  'portscan:' "  profile: \"$$profile\"" '  tcp_ports: []' '  udp_ports: []' '  enable_tcp: true' '  enable_udp: false' '  enable_banner: true' '  enable_raw_syn: false' '  enable_raw_scanning: false' '  max_concurrent_ports: 8' '  record_closed_ports: false' '  base_timeout_ms: 750' '  max_timeout_ms: 3000' \
	  'http:' '  max_depth: 1' '  max_pages_per_host: 25' '  enable_tls: true' '  enable_crawler: true' '  enable_js_analysis: true' '  enable_api_discovery: true' '  enable_screenshots: false' '  enable_directory_api: true' '  enable_secret_intelligence: true' '  enable_web_manifest: true' '  enable_redirect_tracking: true' '  enable_method_enumeration: true' '  enable_source_map_analysis: true' '  max_directory_paths: 80' '  directory_wordlist: []' '  api_paths: []' \
	  'specialized:' '  enable_protocol_enumeration: true' '  enable_smb: false' '  enable_ldap: false' '  enable_snmp: false' '  enable_cloud: false' '  enable_container: false' '  enable_database: false' '  snmp_communities: []' \
	  'passive_intel:' '  enabled: false' '  sources: []' \
	  'scan:' "  profile: \"$$profile\"" "  targets: [\"$$target\"]" '  ports: []' \
	  'reporting:' '  output_dir: "reports"' > "$$tmp_config"; \
	echo "Starting $$profile scan $$scan_id for $$target"; \
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config "$$tmp_config" run "$$scan_id"

report:
	@test -n "$(SCAN_ID)" || (echo 'SCAN_ID is required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) report $(SCAN_ID) -format $(FORMAT)

# Explicit delivery only. HTTPS is required by enumscan except for localhost
# test endpoints; delivery never happens automatically during a scan.
notify-webhook:
	@test -n "$(SCAN_ID)" && test -n "$(WEBHOOK_URL)" || (echo 'SCAN_ID and WEBHOOK_URL are required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) notify-webhook $(SCAN_ID) -url "$(WEBHOOK_URL)"

notify-slack:
	@test -n "$(SCAN_ID)" && test -n "$(SLACK_WEBHOOK_URL)" || (echo 'SCAN_ID and SLACK_WEBHOOK_URL are required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) notify-slack $(SCAN_ID) -url "$(SLACK_WEBHOOK_URL)"

notify-email:
	@test -n "$(SCAN_ID)" && test -n "$(SMTP_SERVER)" && test -n "$(EMAIL_FROM)" && test -n "$(EMAIL_TO)" || (echo 'SCAN_ID, SMTP_SERVER, EMAIL_FROM, and EMAIL_TO are required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) notify-email $(SCAN_ID) -server "$(SMTP_SERVER)" -from "$(EMAIL_FROM)" -to "$(EMAIL_TO)" $(if $(SMTP_USERNAME),-username "$(SMTP_USERNAME)")

local-llm-summary:
	@test -n "$(SCAN_ID)" || (echo 'SCAN_ID is required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) local-llm-summary $(SCAN_ID)

sync-neo4j:
	@test -n "$(SCAN_ID)" || (echo 'SCAN_ID is required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) sync-neo4j $(SCAN_ID)

analyze-vulnerabilities:
	@test -n "$(SCAN_ID)" || (echo 'SCAN_ID is required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) analyze-vulnerabilities $(SCAN_ID)

score-risk:
	@test -n "$(SCAN_ID)" || (echo 'SCAN_ID is required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) score-risk $(SCAN_ID)

correlate:
	@test -n "$(SCAN_ID)" || (echo 'SCAN_ID is required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) correlate $(SCAN_ID)

compare-scans:
	@test -n "$(BASELINE_SCAN)" && test -n "$(CURRENT_SCAN)" || (echo 'BASELINE_SCAN and CURRENT_SCAN are required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) compare-scans $(BASELINE_SCAN) $(CURRENT_SCAN)

# Inspects only an explicitly named local worktree. The command never contacts
# a remote and stores redacted fingerprints instead of raw credential values.
git-secrets:
	@test -n "$(SCAN_ID)" && test -n "$(REPO)" || (echo 'SCAN_ID and REPO are required'; exit 2)
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) git-secrets $(SCAN_ID) -repo "$(REPO)"

tui:
	GOCACHE=$(GOCACHE) $(GO) run ./cmd/enumscan -config $(CONFIG) tui

build:
	mkdir -p dist
	GOCACHE=$(GOCACHE) $(GO) build $(GOFLAGS) -o $(BIN) ./cmd/enumscan

# Cross-compilation is pure Go and produces operator binaries without running
# them. This is also the artifact set used by the release workflow.
build-cross:
	mkdir -p dist
	GOCACHE=$(GOCACHE) GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o dist/enumscan-linux-amd64 ./cmd/enumscan
	GOCACHE=$(GOCACHE) GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o dist/enumscan-darwin-arm64 ./cmd/enumscan
	GOCACHE=$(GOCACHE) GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o dist/enumscan-windows-amd64.exe ./cmd/enumscan

# Package already-built binaries into self-contained archives. Signing and
# publication remain explicit release actions.
release-archives:
	bash scripts/package_release.sh "$(VERSION)" dist

# Build local Debian/RPM packages plus versioned Homebrew and Scoop manifests.
# Release CI signs and publishes these only after all candidate checks pass.
system-packages:
	bash scripts/package_system_packages.sh "$(VERSION)" dist

verify-system-packages:
	bash scripts/verify_system_packages.sh dist

# Release CI invokes this only after reproducible and cross-platform builds.
# The manifest is signed with the accompanying binaries, so operators can
# verify their downloaded artifact before execution.
checksums:
	bash scripts/generate_release_checksums.sh dist

# Build only: image publication is intentionally a separate, release-approved
# action outside this Make target.
image:
	docker build --pull --tag enumscan:local .

test:
	GOCACHE=$(GOCACHE) $(GO) test ./...

# Fast compile-only check for restricted CI environments that prohibit local socket binds.
test-compile:
	GOCACHE=$(GOCACHE) $(GO) test ./... -run '^$$'

vet:
	GOCACHE=$(GOCACHE) $(GO) vet ./...

fmt-check:
	@test -z "$$($(GO)fmt -l $$(find . -name '*.go' -not -path './vendor/*'))" || (echo 'Run gofmt on the files above.'; exit 1)

verify: fmt-check vet test

reproducible:
	mkdir -p dist/repro-a dist/repro-b
	GOCACHE=$(GOCACHE) $(GO) build $(GOFLAGS) -o dist/repro-a/enumscan ./cmd/enumscan
	GOCACHE=$(GOCACHE) $(GO) build $(GOFLAGS) -o dist/repro-b/enumscan ./cmd/enumscan
	cmp dist/repro-a/enumscan dist/repro-b/enumscan
	cp dist/repro-a/enumscan $(BIN)

# Produces a machine-readable dependency inventory. Use syft in release CI for CycloneDX.
sbom:
	mkdir -p dist
	$(GO) list -m -json all > dist/dependencies.json

vulncheck:
	GOCACHE=$(GOCACHE) $(GO) run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...

threat-intel-test:
	python3 -m unittest scripts/test_sync_threat_intel.py

clean:
	rm -rf dist
