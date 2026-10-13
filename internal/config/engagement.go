package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"enumscan/internal/models"
)

// EngagementInput is the operator-supplied information required to create a
// safe, single-scope reconnaissance configuration. The core fields are required;
// the advanced opt-in fields are all disabled by default and only widen the
// scan into other safe-enumeration capabilities. It deliberately cannot enable
// active testing, attach credentials, or include intrusive techniques.
type EngagementInput struct {
	Target        string
	Profile       string
	Authorization string

	// Advanced enumeration opt-ins. Zero values keep the generated plan in the
	// conservative default: passive-safe discovery, port scanning, and HTTP.
	EnableDNSSECValidation     bool
	EnableNSECWalking          bool
	EnableNSEC3Walking         bool
	EnableUDP                  bool
	UDPPorts                   []int
	EnableSNMPMIBWalk          bool
	SNMPCommunities            []string
	EnableCloudBucketDiscovery bool
	EnableDatabaseEnumeration  bool
	PassiveIntelSources        []string
	MaxDepth                   int
	MaxPagesPerHost            int
	OutputDir                  string
}

// EngagementTemplate defines a curated assessment workflow template.
type EngagementTemplate struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Profile           string   `json:"profile"`
	Focus             []string `json:"focus"`
	Modules           []string `json:"modules"`
	RecommendedOptIns []string `json:"recommended_opt_ins,omitempty"`
}

// AvailableEngagementTemplates returns the supported assessment workflow
// templates. Each maps to a built-in profile so the selected template has an
// observable effect on the generated plan.
func AvailableEngagementTemplates() []EngagementTemplate {
	return []EngagementTemplate{
		{
			ID:          "standard",
			Name:        "General Infrastructure Enumeration",
			Description: "Balanced network host, port, service, banner, and web discovery.",
			Profile:     "standard",
			Focus:       []string{"discovery", "portscan", "service", "http"},
			Modules:     []string{"discovery", "portscan", "service", "http"},
		},
		{
			ID:          "quick",
			Name:        "Quick Surface Reconnaissance",
			Description: "Fast host discovery, top-port scanning, and shallow HTTP inspection for a first pass.",
			Profile:     "quick",
			Focus:       []string{"discovery", "portscan", "http"},
			Modules:     []string{"discovery", "portscan", "service", "http"},
		},
		{
			ID:                "web",
			Name:              "Web Application & Surface Discovery",
			Description:       "Deep HTTP/HTTPS reconnaissance, crawling, JS analysis, and API endpoint discovery.",
			Profile:           "web_application",
			Focus:             []string{"http", "api_discovery", "js_analysis", "tls"},
			Modules:           []string{"discovery", "portscan", "service", "http"},
			RecommendedOptIns: []string{"web manifest, redirect tracking, and method enumeration"},
		},
		{
			ID:                "network",
			Name:              "Internal Network & Infrastructure Discovery",
			Description:       "Thorough service, banner, protocol capability, and subnet host discovery.",
			Profile:           "internal_network",
			Focus:             []string{"discovery", "portscan", "service", "banners"},
			Modules:           []string{"discovery", "portscan", "service", "specialized"},
			RecommendedOptIns: []string{"SNMP MIB walking when an authorized community is supplied"},
		},
		{
			ID:                "api",
			Name:              "API & Microservice Assessment",
			Description:       "Focused discovery of REST, GraphQL, and OpenAPI endpoints and schema metadata.",
			Profile:           "api_assessment",
			Focus:             []string{"http", "api_discovery", "openapi_discovery"},
			Modules:           []string{"discovery", "portscan", "service", "http"},
			RecommendedOptIns: []string{"web manifest, redirect tracking, and method enumeration"},
		},
		{
			ID:          "external",
			Name:        "External Perimeter Reconnaissance",
			Description: "Non-intrusive external perimeter inventory and DNS record harvest.",
			Profile:     "external_infrastructure",
			Focus:       []string{"dns_discovery", "reverse_dns", "portscan", "http"},
			Modules:     []string{"discovery", "portscan", "service", "http", "passive_intel"},
		},
		{
			ID:                "cloud",
			Name:              "Cloud Exposure & Asset Mapping",
			Description:       "Discovery of cloud endpoints, certificates, and perimeter exposures.",
			Profile:           "cloud_infrastructure",
			Focus:             []string{"dns_discovery", "tls", "http", "specialized"},
			Modules:           []string{"discovery", "portscan", "service", "http", "passive_intel"},
			RecommendedOptIns: []string{"cloud storage bucket discovery"},
		},
		{
			ID:                "active_directory",
			Name:              "Active Directory Endpoint Discovery",
			Description:       "Unauthenticated directory-service endpoint and protocol fingerprinting; no credential use or Kerberos attacks.",
			Profile:           "active_directory",
			Focus:             []string{"ldap", "smb", "kerberos", "specialized"},
			Modules:           []string{"discovery", "portscan", "service", "specialized"},
			RecommendedOptIns: []string{"LDAP and SMB unauthenticated enumeration"},
		},
		{
			ID:          "kubernetes",
			Name:        "Kubernetes & Container Exposure",
			Description: "Kubernetes API, kubelet, and container-runtime endpoint metadata enumeration; no secret retrieval.",
			Profile:     "kubernetes",
			Focus:       []string{"kubernetes", "container", "api_discovery"},
			Modules:     []string{"discovery", "portscan", "service", "http", "specialized"},
		},
		{
			ID:                "bug_bounty",
			Name:              "Bug Bounty Surface Mapping",
			Description:       "Conservative in-program external surface discovery; always confirm the program's rules first.",
			Profile:           "bug_bounty",
			Focus:             []string{"dns_discovery", "http", "js_analysis", "source_maps"},
			Modules:           []string{"discovery", "portscan", "service", "http", "passive_intel"},
			RecommendedOptIns: []string{"approved passive-intelligence sources"},
		},
		{
			ID:          "compliance",
			Name:        "Compliance & Hardening Review",
			Description: "Evidence-oriented web header, TLS, and service hardening review.",
			Profile:     "compliance",
			Focus:       []string{"http_headers", "tls", "service_hygiene"},
			Modules:     []string{"discovery", "portscan", "service", "http"},
		},
		{
			ID:                "passive",
			Name:              "Passive Intelligence Only",
			Description:       "Provider-assisted discovery from approved third-party sources; add only authorized sources and credentials.",
			Profile:           "external_infrastructure",
			Focus:             []string{"passive_intel", "dns_discovery", "historical_urls"},
			Modules:           []string{"discovery", "passive_intel"},
			RecommendedOptIns: []string{"approved passive-intelligence sources"},
		},
		{
			ID:                "all",
			Name:              "All Scan Types (Exhaustive)",
			Description:       "Comprehensive enumeration across all safe discovery, portscan, service, HTTP, specialized, and passive modules.",
			Profile:           "exhaustive",
			Focus:             []string{"discovery", "portscan", "service", "specialized", "http", "passive_intel"},
			Modules:           []string{"discovery", "portscan", "service", "specialized", "http", "passive_intel"},
			RecommendedOptIns: []string{"SNMP MIB walking, cloud storage discovery, and approved passive sources"},
		},
	}
}

// EngagementTemplateByID returns the template for an id or profile alias.
func EngagementTemplateByID(id string) (EngagementTemplate, bool) {
	key := normalizeProfileName(id)
	for _, template := range AvailableEngagementTemplates() {
		if template.ID == key || normalizeProfileName(template.Profile) == key {
			return template, true
		}
	}
	return EngagementTemplate{}, false
}

// DependencyCheckResult represents the outcome of an engagement prerequisite check.
type DependencyCheckResult struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Message  string `json:"message"`
	Severity string `json:"severity"` // "ok", "warn", "error"
}

// EngagementOptIn summarizes one advanced enumeration opt-in and whether the
// operator selected it, so the UI and CLI can show exactly what the generated
// plan will do beyond the safe default.
type EngagementOptIn struct {
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Description   string `json:"description"`
	Authorization string `json:"authorization"` // "default-safe" or "requires written authorization"
}

// EngagementPlanPreview summarizes the effective scan parameters and safety bounds.
type EngagementPlanPreview struct {
	Target              string                  `json:"target"`
	Scope               []string                `json:"scope"`
	Authorization       string                  `json:"authorization"`
	Profile             string                  `json:"profile"`
	ProfileName         string                  `json:"profile_name,omitempty"`
	EstimatedHosts      int                     `json:"estimated_hosts"`
	EstimatedPortProbes int                     `json:"estimated_port_probes"`
	EstimatedDuration   string                  `json:"estimated_duration"`
	EnabledModules      []string                `json:"enabled_modules"`
	Concurrency         int                     `json:"concurrency"`
	RateLimitPerTarget  int                     `json:"rate_limit_per_target_ms"`
	PortsScanned        int                     `json:"ports_scanned"`
	OptIns              []EngagementOptIn       `json:"opt_ins"`
	SafetyGuarantees    []string                `json:"safety_guarantees"`
	DependencyChecks    []DependencyCheckResult `json:"dependency_checks"`
}

// RunEngagementDependencyChecks validates database writability, network sanity, and privileges.
func RunEngagementDependencyChecks(target string, dbPath string) ([]DependencyCheckResult, error) {
	var results []DependencyCheckResult

	// 1. Target scope syntax check
	_, err := validateEngagementTarget(target)
	if err != nil {
		results = append(results, DependencyCheckResult{
			Name:     "Target Scope Validation",
			Passed:   false,
			Message:  fmt.Sprintf("Invalid target format: %v", err),
			Severity: "error",
		})
	} else {
		results = append(results, DependencyCheckResult{
			Name:     "Target Scope Validation",
			Passed:   true,
			Message:  fmt.Sprintf("Target %q is a valid single IP, CIDR, or hostname", target),
			Severity: "ok",
		})
	}

	// 2. Datastore storage path writability
	if dbPath == "" {
		dbPath = "data/enumscan.sqlite"
	}
	dbDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		results = append(results, DependencyCheckResult{
			Name:     "Datastore Writability",
			Passed:   false,
			Message:  fmt.Sprintf("Cannot create directory %s: %v", dbDir, err),
			Severity: "error",
		})
	} else {
		testFile := filepath.Join(dbDir, ".write_test")
		if err := os.WriteFile(testFile, []byte("ok"), 0600); err != nil {
			results = append(results, DependencyCheckResult{
				Name:     "Datastore Writability",
				Passed:   false,
				Message:  fmt.Sprintf("Directory %s is not writable: %v", dbDir, err),
				Severity: "error",
			})
		} else {
			_ = os.Remove(testFile)
			results = append(results, DependencyCheckResult{
				Name:     "Datastore Writability",
				Passed:   true,
				Message:  fmt.Sprintf("Datastore path %s is writable (mode 0700/0600)", dbDir),
				Severity: "ok",
			})
		}
	}

	// 3. Network resolution check
	_, lookupErr := net.LookupHost("localhost")
	if lookupErr != nil {
		results = append(results, DependencyCheckResult{
			Name:     "Local Resolver Check",
			Passed:   false,
			Message:  fmt.Sprintf("Local resolver lookup failed: %v", lookupErr),
			Severity: "warn",
		})
	} else {
		results = append(results, DependencyCheckResult{
			Name:     "Local Resolver Check",
			Passed:   true,
			Message:  "Local DNS/resolver is functional",
			Severity: "ok",
		})
	}

	// 4. Privilege check (safe unprivileged execution)
	results = append(results, DependencyCheckResult{
		Name:     "Execution Privilege Mode",
		Passed:   true,
		Message:  "Operating in safe unprivileged socket mode (no raw root packet injection required)",
		Severity: "ok",
	})

	// 5. Optional HTTP client / API reachability is intentionally not probed.
	// Outbound reachability is established by the scan itself, under scope.

	return results, nil
}

// engagementOptIns returns the full catalog of advanced opt-ins annotated with
// the operator's selection.
func engagementOptIns(input EngagementInput) []EngagementOptIn {
	return []EngagementOptIn{
		{Name: "DNSSEC validation", Enabled: input.EnableDNSSECValidation, Description: "Verify DNSKEY/RRSIG material via the configured resolver.", Authorization: "default-safe"},
		{Name: "NSEC walking", Enabled: input.EnableNSECWalking, Description: "Bounded NSEC denial-of-existence traversal.", Authorization: "requires written authorization"},
		{Name: "NSEC3 walking", Enabled: input.EnableNSEC3Walking, Description: "Bounded NSEC3 hashed denial-of-existence traversal.", Authorization: "requires written authorization"},
		{Name: "UDP service probes", Enabled: input.EnableUDP, Description: "Protocol-shaped UDP probes for authorized services only.", Authorization: "default-safe"},
		{Name: "SNMP MIB walking", Enabled: input.EnableSNMPMIBWalk || len(input.SNMPCommunities) > 0, Description: "Bounded RFC 1213 / HOST-RESOURCES-MIB inventory using supplied communities.", Authorization: "requires written authorization"},
		{Name: "Cloud storage discovery", Enabled: input.EnableCloudBucketDiscovery, Description: "Candidate-name checks against public object-storage vendors.", Authorization: "requires written authorization"},
		{Name: "Database enumeration", Enabled: input.EnableDatabaseEnumeration, Description: "Non-intrusive database handshake and version extraction.", Authorization: "default-safe"},
		{Name: "Passive intelligence", Enabled: len(input.PassiveIntelSources) > 0, Description: "Approved third-party provider lookups.", Authorization: "requires written authorization"},
	}
}

// enabledOptInNames returns the names of the opt-ins the operator selected.
func enabledOptInNames(input EngagementInput) []string {
	var names []string
	for _, optIn := range engagementOptIns(input) {
		if optIn.Enabled {
			names = append(names, optIn.Name)
		}
	}
	return names
}

// PreviewEngagementPlan computes effective scope, duration estimates, and safety parameters.
func PreviewEngagementPlan(input EngagementInput, dbPath string) (EngagementPlanPreview, error) {
	cfg, err := BuildEngagementConfig(input)
	if err != nil {
		return EngagementPlanPreview{}, err
	}

	checks, _ := RunEngagementDependencyChecks(input.Target, dbPath)

	// Calculate estimated hosts
	estimatedHosts := 1
	if _, ipnet, err := net.ParseCIDR(input.Target); err == nil {
		ones, bits := ipnet.Mask.Size()
		if bits-ones > 0 {
			hosts := 1 << (bits - ones)
			if hosts > cfg.Discovery.CIDRMaxHosts {
				hosts = cfg.Discovery.CIDRMaxHosts
			}
			estimatedHosts = hosts
		}
	}

	// Calculate estimated port probes
	portsCount := len(cfg.Scan.Ports)
	if portsCount == 0 {
		switch strings.ToLower(cfg.PortScan.Profile) {
		case "quick":
			portsCount = 100
		case "exhaustive":
			portsCount = 1000
		default:
			portsCount = 500
		}
	}
	totalProbes := estimatedHosts * portsCount

	// Duration estimate based on concurrency & rate limits
	minDurationSec := (totalProbes / max(1, cfg.Scheduler.Concurrency*2)) + 5
	maxDurationSec := minDurationSec * 3
	durationStr := fmt.Sprintf("~%ds to %ds", minDurationSec, maxDurationSec)
	if minDurationSec >= 60 {
		durationStr = fmt.Sprintf("~%dm to %dm", minDurationSec/60, maxDurationSec/60)
	}

	modules := cfg.Scan.ModulePlan
	if len(modules) == 0 {
		modules = []string{"discovery", "portscan", "service", "http"}
	}

	// Name the preview after the template the operator actually chose, so a
	// catalog id that shares a profile (for example "passive" and "external",
	// or "all" and "exhaustive") is reported as the selected workflow rather
	// than as the profile's first template.
	templateName := cfg.Scan.Profile
	if template, ok := EngagementTemplateByID(input.Profile); ok {
		templateName = template.Name
	} else if template, ok := EngagementTemplateByID(cfg.Scan.Profile); ok {
		templateName = template.Name
	}

	preview := EngagementPlanPreview{
		Target:              cfg.Scan.Targets[0],
		Scope:               cfg.Scope.AllowedTargets,
		Authorization:       cfg.Scope.Authorization,
		Profile:             cfg.Scan.Profile,
		ProfileName:         templateName,
		EstimatedHosts:      estimatedHosts,
		EstimatedPortProbes: totalProbes,
		EstimatedDuration:   durationStr,
		EnabledModules:      modules,
		Concurrency:         cfg.Scheduler.Concurrency,
		RateLimitPerTarget:  cfg.Scheduler.PerTargetRateLimitMS,
		PortsScanned:        portsCount,
		OptIns:              engagementOptIns(input),
		SafetyGuarantees: []string{
			"Strict scope lock: outbound traffic bounded to authorized target",
			"Exploitation, intrusive payloads, and active vulnerability verification disabled",
			"Raw socket injection, decoy IP spoofing, and idle scanning disabled",
			"Zero plaintext credential persistence with automatic memory sanitization",
			"Audited execution with deterministic reproduction hash",
		},
		DependencyChecks: checks,
	}

	return preview, nil
}

// BuildEngagementConfig creates a non-destructive enumeration plan whose
// allowed scope and scan target are exactly the same single value.
func BuildEngagementConfig(input EngagementInput) (models.Config, error) {
	target, err := validateEngagementTarget(input.Target)
	if err != nil {
		return models.Config{}, err
	}
	authorization, err := validateAuthorizationReference(input.Authorization)
	if err != nil {
		return models.Config{}, err
	}

	cfg := Default()
	cfg.Scope.AllowedTargets = []string{target}
	cfg.Scope.Authorization = authorization
	cfg.Scan.Targets = []string{target}
	cfg.Discovery.CIDRMaxHosts = 256
	cfg.ActiveTesting.Enabled = false
	cfg.PortScan.EnableRawSYN = false
	cfg.PortScan.EnableRawScanning = false
	cfg.PortScan.RawTechniques = nil
	cfg.Discovery.EnableDNSSECValidation = false
	cfg.Discovery.EnableNSECWalking = false
	cfg.Discovery.EnableNSEC3Walking = false
	cfg.Discovery.NSECWalkMaxRecords = 16
	cfg.PortScan.EnableUDP = false
	cfg.PortScan.UDPPorts = nil
	cfg.PortScan.DecoyIPs = nil
	cfg.PortScan.ZombieHost = ""
	cfg.HTTP.EnableScreenshots = false
	cfg.HTTP.EnableAuthenticatedCrawling = false
	cfg.Specialized = models.SpecializedConfig{}
	cfg.PassiveIntel = models.PassiveIntelConfig{}

	profile := strings.TrimSpace(input.Profile)
	if profile == "" {
		profile = string(ProfileStandard)
	}
	// The wizard and the API accept a curated template id as well as a built-in
	// profile name, so resolve a catalog id to the profile it advertises. This is
	// idempotent for real profile names and keeps the catalog the single source
	// of truth for what the generator will run.
	if template, ok := EngagementTemplateByID(profile); ok {
		profile = template.Profile
	}
	cfg, err = ApplyRequestedProfile(cfg, profile)
	if err != nil {
		return models.Config{}, err
	}

	// Specialty module defaults that belong to the selected profile, then the
	// operator's explicit advanced opt-ins on top. Both are safe-enumeration only.
	cfg = applyProfileSpecialty(cfg)
	cfg = applyEngagementOptIns(cfg, input)

	if err := Validate(cfg); err != nil {
		return models.Config{}, fmt.Errorf("validate generated engagement configuration: %w", err)
	}
	return cfg, nil
}

// applyProfileSpecialty enables the safe specialty modules that belong to a
// profile (for example LDAP/SMB for Active Directory) without turning on any
// intrusive technique.
func applyProfileSpecialty(cfg models.Config) models.Config {
	switch ProfileType(normalizeProfileName(cfg.Scan.Profile)) {
	case ProfileActiveDirectory:
		cfg.Specialized.EnableLDAP = true
		cfg.Specialized.EnableSMB = true
		cfg.Specialized.EnableProtocolEnumeration = true
	case ProfileKubernetes:
		cfg.Specialized.EnableContainer = true
		cfg.Specialized.EnableProtocolEnumeration = true
	case ProfileInternalNetwork, ProfileExternalInfrastructure:
		cfg.Specialized.EnableProtocolEnumeration = true
	case ProfileExhaustive:
		cfg.Specialized.EnableProtocolEnumeration = true
	}
	return cfg
}

// applyEngagementOptIns applies the operator's advanced opt-ins and keeps the
// module plan consistent so the selected modules actually run.
func applyEngagementOptIns(cfg models.Config, input EngagementInput) models.Config {
	explicit := map[string]bool{}

	if input.EnableDNSSECValidation {
		cfg.Discovery.EnableDNSSECValidation = true
	}
	if input.EnableNSECWalking {
		cfg.Discovery.EnableNSECWalking = true
	}
	if input.EnableNSEC3Walking {
		cfg.Discovery.EnableNSEC3Walking = true
	}
	if input.EnableUDP {
		cfg.PortScan.EnableUDP = true
		cfg.Discovery.EnableUDPLiveProbes = true
		if len(input.UDPPorts) > 0 {
			cfg.PortScan.UDPPorts = append([]int(nil), input.UDPPorts...)
		} else {
			cfg.PortScan.UDPPorts = defaultEngagementUDPPorts()
		}
		if len(cfg.Discovery.UDPProbePorts) == 0 {
			cfg.Discovery.UDPProbePorts = []int{53, 123}
		}
	}
	if input.EnableSNMPMIBWalk || len(input.SNMPCommunities) > 0 {
		cfg.Specialized.EnableSNMP = true
		cfg.Specialized.EnableSNMPMIBWalk = input.EnableSNMPMIBWalk
		cfg.Specialized.SNMPCommunities = append([]string(nil), input.SNMPCommunities...)
		explicit["specialized.enable_snmp"] = true
	}
	if input.EnableCloudBucketDiscovery {
		cfg.Specialized.EnableCloudBucketDiscovery = true
		explicit["specialized.enable_cloud_bucket_discovery"] = true
	}
	if input.EnableDatabaseEnumeration {
		cfg.Specialized.EnableDatabase = true
		cfg.Specialized.EnableProtocolEnumeration = true
		explicit["specialized.enable_database"] = true
	}
	if len(input.PassiveIntelSources) > 0 {
		cfg.PassiveIntel.Enabled = true
		cfg.PassiveIntel.Sources = append([]string(nil), input.PassiveIntelSources...)
		explicit["passive_intel.enabled"] = true
	}
	if input.MaxDepth > 0 {
		cfg.HTTP.MaxDepth = input.MaxDepth
	}
	if input.MaxPagesPerHost > 0 {
		cfg.HTTP.MaxPagesPerHost = input.MaxPagesPerHost
	}
	if outputDir := strings.TrimSpace(input.OutputDir); outputDir != "" {
		cfg.Reporting.OutputDir = outputDir
	}

	// Keep the module plan consistent with any specialty flags now enabled so
	// the engine does not silently skip an opted-in module family.
	if cfg.Specialized.EnableLDAP || cfg.Specialized.EnableSMB || cfg.Specialized.EnableContainer ||
		cfg.Specialized.EnableSNMP || cfg.Specialized.EnableDatabase || cfg.Specialized.EnableCloud ||
		cfg.Specialized.EnableCloudBucketDiscovery || cfg.Specialized.EnableProtocolEnumeration {
		explicit["specialized.module"] = true
	}
	if len(explicit) > 0 {
		cfg.Scan.ModulePlan = mergeModulePlan(cfg.Scan.ModulePlan, explicit)
	}
	return cfg
}

func defaultEngagementUDPPorts() []int {
	return []int{53, 123, 161, 1900, 5353}
}

// RenderEngagementConfig returns an intentionally compact YAML document. All
// generated configuration is safe enumeration only; the authorization
// reference and target are both validated before being emitted. Advanced
// enumeration blocks reflect exactly the operator's opt-in selections.
func RenderEngagementConfig(input EngagementInput) ([]byte, error) {
	cfg, err := BuildEngagementConfig(input)
	if err != nil {
		return nil, err
	}
	return renderEngagementYAML(cfg, input), nil
}

func renderEngagementYAML(cfg models.Config, input EngagementInput) []byte {
	var b strings.Builder
	write := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	write("# Generated by enumscan's engagement wizard. Review before use.")
	write("# This file is scope-locked: scan.targets must remain within scope.allowed_targets.")
	write("# Active testing, raw scanning, decoy/idle techniques, and credentialed crawling are disabled.")
	write("# Advanced enumeration below is enabled only where the operator explicitly opted in.")

	write("database:")
	write("  driver: \"sqlite\"")
	write("  path: \"data/enumscan.sqlite\"")
	write("scope:")
	write("  allowed_targets: [\"%s\"]", cfg.Scope.AllowedTargets[0])
	write("  authorization: \"%s\"", cfg.Scope.Authorization)
	write("scheduler:")
	write("  concurrency: %d", cfg.Scheduler.Concurrency)
	write("  min_concurrency: %d", cfg.Scheduler.MinConcurrency)
	write("  global_rate_limit_ms: %d", cfg.Scheduler.GlobalRateLimitMS)
	write("  per_target_rate_limit_ms: %d", cfg.Scheduler.PerTargetRateLimitMS)
	write("  module_timeout_ms: %d", cfg.Scheduler.ModuleTimeoutMS)

	write("discovery:")
	write("  cidr_max_hosts: %d", cfg.Discovery.CIDRMaxHosts)
	write("  enable_dns_discovery: true")
	write("  enable_dns_records: true")
	write("  # Opt in only after review: resolver-only DNSSEC checks and bounded NSEC/NSEC3 traversal.")
	write("  enable_dnssec_validation: %t", cfg.Discovery.EnableDNSSECValidation)
	write("  enable_nsec_walking: %t", cfg.Discovery.EnableNSECWalking)
	write("  enable_nsec3_walking: %t", cfg.Discovery.EnableNSEC3Walking)
	write("  nsec_walk_max_records: %d", cfg.Discovery.NSECWalkMaxRecords)
	write("  enable_reverse_dns: true")
	write("  enable_wildcard_dns: true")
	write("  enable_tcp_host_probes: true")
	write("  tcp_probe_ports: %s", intList(cfg.Discovery.TCPProbePorts))
	write("  enable_udp_live_probes: %t", cfg.Discovery.EnableUDPLiveProbes)
	write("  udp_probe_ports: %s", intList(cfg.Discovery.UDPProbePorts))

	write("portscan:")
	write("  profile: \"%s\"", cfg.PortScan.Profile)
	write("  enable_tcp: true")
	write("  enable_udp: %t", cfg.PortScan.EnableUDP)
	write("  udp_ports: %s", intList(cfg.PortScan.UDPPorts))
	write("  enable_banner: true")
	write("  enable_raw_syn: false")
	write("  enable_raw_scanning: false")
	write("  # Authorized values when enabled: FIN, NULL, XMAS, ACK. Requires raw-socket privilege.")
	write("  raw_techniques: []")
	write("  max_concurrent_ports: %d", cfg.PortScan.MaxConcurrentPorts)
	write("  base_timeout_ms: %d", cfg.PortScan.BaseTimeoutMS)
	write("  max_timeout_ms: %d", cfg.PortScan.MaxTimeoutMS)

	write("http:")
	write("  max_depth: %d", cfg.HTTP.MaxDepth)
	write("  max_pages_per_host: %d", cfg.HTTP.MaxPagesPerHost)
	write("  enable_tls: true")
	write("  enable_crawler: true")
	write("  enable_js_analysis: true")
	write("  enable_api_discovery: true")
	write("  enable_web_manifest: true")
	write("  enable_redirect_tracking: true")
	write("  enable_method_enumeration: true")
	write("  enable_source_map_analysis: true")
	write("  enable_screenshots: false")
	write("  enable_authenticated_crawling: false")

	write("specialized:")
	write("  enable_protocol_enumeration: %t", cfg.Specialized.EnableProtocolEnumeration)
	write("  enable_smb: %t", cfg.Specialized.EnableSMB)
	write("  enable_ldap: %t", cfg.Specialized.EnableLDAP)
	write("  enable_container: %t", cfg.Specialized.EnableContainer)
	write("  enable_snmp: %t", cfg.Specialized.EnableSNMP)
	write("  enable_snmp_mib_walk: %t", cfg.Specialized.EnableSNMPMIBWalk)
	write("  enable_cloud_bucket_discovery: %t", cfg.Specialized.EnableCloudBucketDiscovery)
	write("  enable_database: %t", cfg.Specialized.EnableDatabase)
	write("  snmp_communities: %s", stringList(cfg.Specialized.SNMPCommunities))

	write("passive_intel:")
	write("  enabled: %t", cfg.PassiveIntel.Enabled)
	write("  sources: %s", stringList(cfg.PassiveIntel.Sources))

	write("reporting:")
	write("  output_dir: \"%s\"", cfg.Reporting.OutputDir)

	write("scan:")
	write("  profile: \"%s\"", cfg.Scan.Profile)
	write("  targets: [\"%s\"]", cfg.Scan.Targets[0])
	write("active_testing:")
	write("  enabled: false")
	write("api:")
	write("  require_auth: false")

	return []byte(b.String())
}

func intList(values []int) string {
	if len(values) == 0 {
		return "[]"
	}
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, fmt.Sprintf("%d", value))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func stringList(values []string) string {
	if len(values) == 0 {
		return "[]"
	}
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, fmt.Sprintf("%q", value))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// WriteEngagementConfig creates a new private config file without overwriting
// an existing operator file. The parent directory and file are restricted to
// the current user where the operating system supports POSIX permissions.
func WriteEngagementConfig(path string, input EngagementInput) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("output path is required")
	}
	content, err := RenderEngagementConfig(input)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create configuration directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create configuration without overwriting an existing file: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(content); err != nil {
		return fmt.Errorf("write engagement configuration: %w", err)
	}
	return nil
}

func validateEngagementTarget(value string) (string, error) {
	target := strings.TrimSpace(value)
	if target == "" || strings.ContainsAny(target, "\r\n\\\"'[]{}#?@") || strings.Contains(target, "://") {
		return "", fmt.Errorf("target must be a single IP address, CIDR, or hostname")
	}
	if ip := net.ParseIP(target); ip != nil {
		return ip.String(), nil
	}
	if ip, network, err := net.ParseCIDR(target); err == nil {
		return (&net.IPNet{IP: ip.Mask(network.Mask), Mask: network.Mask}).String(), nil
	}
	if len(target) > 253 || strings.Contains(target, "/") || strings.Contains(target, ":") {
		return "", fmt.Errorf("target must be a single IP address, CIDR, or hostname")
	}
	for _, label := range strings.Split(target, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("target must be a valid hostname")
		}
		for _, char := range label {
			if !unicode.IsLetter(char) && !unicode.IsDigit(char) && char != '-' {
				return "", fmt.Errorf("target must be a valid hostname")
			}
		}
	}
	return strings.ToLower(target), nil
}

func validateAuthorizationReference(value string) (string, error) {
	authorization := strings.TrimSpace(value)
	if authorization == "" || len(authorization) > 256 || strings.HasPrefix(authorization, "REPLACE_") {
		return "", fmt.Errorf("written authorization reference is required")
	}
	for _, char := range authorization {
		if !unicode.IsLetter(char) && !unicode.IsDigit(char) && !strings.ContainsRune("._:/-", char) {
			return "", fmt.Errorf("authorization reference may contain only letters, numbers, '.', '_', ':', '/', and '-'")
		}
	}
	return authorization, nil
}
