package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"enumscan/internal/models"
)

// templateFiles maps each catalog template id to the shipped template file an
// operator would copy. The catalog is what the wizard and the API advertise, so
// every entry must have a real file an operator can read and adapt.
var templateFiles = map[string]string{
	"quick":            "quick.yaml",
	"standard":         "standard.yaml",
	"web":              "web-application.yaml",
	"network":          "internal-network.yaml",
	"api":              "api-assessment.yaml",
	"external":         "external-infrastructure.yaml",
	"cloud":            "cloud-infrastructure.yaml",
	"active_directory": "active-directory.yaml",
	"kubernetes":       "kubernetes.yaml",
	"bug_bounty":       "bug-bounty.yaml",
	"compliance":       "compliance.yaml",
	"passive":          "passive-intelligence.yaml",
	"all":              "exhaustive.yaml",
}

// loadTemplateFile applies the documented placeholder substitutions and loads a
// shipped template exactly the way the template tests do.
func loadTemplateFile(t *testing.T, name string) models.Config {
	t.Helper()
	source := filepath.Join("..", "..", "configs", "templates", name)
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	content := strings.ReplaceAll(string(raw), "REPLACE_WITH_AUTHORIZED_TARGET", "127.0.0.1")
	content = strings.ReplaceAll(content, "REPLACE_WITH_AUTHORIZED_IP_OR_CIDR", "127.0.0.1")
	content = strings.ReplaceAll(content, "REPLACE_WITH_WRITTEN_AUTHORIZATION_REFERENCE", "TEST-AUTH-123")
	content = strings.ReplaceAll(content, "data/REPLACE_", filepath.Join(t.TempDir(), "data-"))
	path := filepath.Join(t.TempDir(), "scan.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("template %s rejected: %v", name, err)
	}
	return cfg
}

func TestEngagementTemplateCatalogCoversEveryShippedTemplateFile(t *testing.T) {
	catalog := AvailableEngagementTemplates()
	if len(catalog) == 0 {
		t.Fatal("expected a non-empty engagement template catalog")
	}

	covered := map[string]bool{}
	shipped := map[string]bool{}
	matches, err := filepath.Glob(filepath.Join("..", "..", "configs", "templates", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range matches {
		shipped[filepath.Base(match)] = true
	}

	for _, template := range catalog {
		if template.ID == "" || template.Name == "" || template.Profile == "" || template.Description == "" {
			t.Fatalf("template is missing id, name, profile, or description: %+v", template)
		}
		if len(template.Modules) == 0 {
			t.Fatalf("template %q advertises no modules", template.ID)
		}
		fileName, ok := templateFiles[template.ID]
		if !ok {
			t.Fatalf("template %q has no shipped configs/templates file", template.ID)
		}
		if !shipped[fileName] {
			t.Fatalf("template %q points at missing file %s", template.ID, fileName)
		}
		if covered[fileName] {
			t.Fatalf("file %s is claimed by more than one template", fileName)
		}
		covered[fileName] = true

		cfg := loadTemplateFile(t, fileName)
		if cfg.Scan.Profile != template.Profile {
			t.Fatalf("template %s: shipped file profile %q does not match catalog profile %q", fileName, cfg.Scan.Profile, template.Profile)
		}
		// A shipped template must be safe-enumeration only, whatever its profile.
		if cfg.ActiveTesting.Enabled {
			t.Fatalf("template %s enables active testing", fileName)
		}
		if len(cfg.Scope.AllowedTargets) != 1 || cfg.Scope.AllowedTargets[0] != cfg.Scan.Targets[0] {
			t.Fatalf("template %s does not keep scope and target identical: %+v / %+v", fileName, cfg.Scope.AllowedTargets, cfg.Scan.Targets)
		}
		if cfg.PortScan.EnableRawSYN || cfg.PortScan.EnableRawScanning || len(cfg.PortScan.RawTechniques) > 0 {
			t.Fatalf("template %s enables raw scanning", fileName)
		}
		if len(cfg.PortScan.DecoyIPs) > 0 || strings.TrimSpace(cfg.PortScan.ZombieHost) != "" {
			t.Fatalf("template %s sets decoy or idle-scan options", fileName)
		}
		if cfg.HTTP.EnableAuthenticatedCrawling {
			t.Fatalf("template %s enables authenticated crawling", fileName)
		}
		if cfg.Discovery.EnableLiveCapture {
			t.Fatalf("template %s enables live packet capture by default", fileName)
		}
	}

	for fileName := range shipped {
		if !covered[fileName] {
			t.Fatalf("shipped template %s is not reachable from the wizard catalog", fileName)
		}
	}
}

func TestEngagementTemplatesRenderLoadableAndScopeLockedYAML(t *testing.T) {
	for _, template := range AvailableEngagementTemplates() {
		t.Run(template.ID, func(t *testing.T) {
			input := EngagementInput{
				Target:        "192.0.2.10",
				Profile:       template.ID,
				Authorization: "ENG-WIZARD-1",
			}
			content, err := RenderEngagementConfig(input)
			if err != nil {
				t.Fatalf("render %s: %v", template.ID, err)
			}
			path := filepath.Join(t.TempDir(), "engagement.yaml")
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("generated %s config must load: %v\n%s", template.ID, err, content)
			}
			if cfg.Scan.Profile != template.Profile {
				t.Fatalf("generated %s profile = %q, want %q", template.ID, cfg.Scan.Profile, template.Profile)
			}
			if len(cfg.Scope.AllowedTargets) != 1 || cfg.Scope.AllowedTargets[0] != "192.0.2.10" {
				t.Fatalf("generated %s is not scope-locked: %+v", template.ID, cfg.Scope.AllowedTargets)
			}
			if cfg.ActiveTesting.Enabled {
				t.Fatalf("generated %s enables active testing", template.ID)
			}
			// The conservative default: no advanced opt-in is switched on for the
			// operator, whatever template they chose.
			if cfg.Discovery.EnableNSECWalking || cfg.Discovery.EnableNSEC3Walking {
				t.Fatalf("generated %s enables NSEC walking without an opt-in", template.ID)
			}
			if cfg.PortScan.EnableUDP || cfg.Discovery.EnableUDPLiveProbes {
				t.Fatalf("generated %s enables UDP probes without an opt-in", template.ID)
			}
			if cfg.Specialized.EnableSNMPMIBWalk || cfg.Specialized.EnableCloudBucketDiscovery {
				t.Fatalf("generated %s enables a specialized opt-in without one", template.ID)
			}
			if cfg.PassiveIntel.Enabled || len(cfg.PassiveIntel.Sources) > 0 {
				t.Fatalf("generated %s contacts third-party providers without an opt-in", template.ID)
			}
			// Exactly one scan target, and it is the same value as the allowed scope.
			if got := strings.Count(string(content), "\n  targets: ["); got != 1 {
				t.Fatalf("generated %s should declare exactly one scan target, found %d", template.ID, got)
			}
			if !strings.Contains(string(content), "\n  allowed_targets: [\"192.0.2.10\"]") {
				t.Fatalf("generated %s is missing the allowed-target lock", template.ID)
			}
		})
	}
}

func TestEngagementOptInsAreReflectedInGeneratedConfig(t *testing.T) {
	input := EngagementInput{
		Target:                     "192.0.2.11",
		Profile:                    "network",
		Authorization:              "ENG-OPTIN-1",
		EnableDNSSECValidation:     true,
		EnableNSEC3Walking:         true,
		EnableUDP:                  true,
		UDPPorts:                   []int{53, 161},
		EnableSNMPMIBWalk:          true,
		SNMPCommunities:            []string{"authorized-only"},
		EnableCloudBucketDiscovery: true,
		EnableDatabaseEnumeration:  true,
		PassiveIntelSources:        []string{"wayback"},
		MaxDepth:                   5,
		MaxPagesPerHost:            77,
	}
	content, err := RenderEngagementConfig(input)
	if err != nil {
		t.Fatalf("render with opt-ins: %v", err)
	}
	path := filepath.Join(t.TempDir(), "engagement.yaml")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("generated opt-in config must load: %v\n%s", err, content)
	}
	if !cfg.Discovery.EnableDNSSECValidation || !cfg.Discovery.EnableNSEC3Walking {
		t.Fatalf("DNS opt-ins were not carried into the generated config: %+v", cfg.Discovery)
	}
	if !cfg.PortScan.EnableUDP || len(cfg.PortScan.UDPPorts) != 2 || cfg.PortScan.UDPPorts[1] != 161 {
		t.Fatalf("UDP opt-in was not carried into the generated config: %+v", cfg.PortScan)
	}
	if !cfg.Specialized.EnableSNMPMIBWalk || len(cfg.Specialized.SNMPCommunities) != 1 {
		t.Fatalf("SNMP opt-in was not carried into the generated config: %+v", cfg.Specialized)
	}
	if !cfg.Specialized.EnableCloudBucketDiscovery || !cfg.Specialized.EnableDatabase {
		t.Fatalf("specialized opt-ins were not carried into the generated config: %+v", cfg.Specialized)
	}
	if !cfg.PassiveIntel.Enabled || len(cfg.PassiveIntel.Sources) != 1 {
		t.Fatalf("passive-intelligence opt-in was not carried into the generated config: %+v", cfg.PassiveIntel)
	}
	if cfg.HTTP.MaxDepth != 5 || cfg.HTTP.MaxPagesPerHost != 77 {
		t.Fatalf("HTTP overrides were not carried into the generated config: %+v", cfg.HTTP)
	}

	// A conservative rendering of the same template must stay opt-in free, so the
	// opt-ins above are the only reason the generated plan widened.
	plain, err := RenderEngagementConfig(EngagementInput{Target: "192.0.2.11", Profile: "network", Authorization: "ENG-OPTIN-2"})
	if err != nil {
		t.Fatalf("render conservative plan: %v", err)
	}
	plainPath := filepath.Join(t.TempDir(), "plain.yaml")
	if err := os.WriteFile(plainPath, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	plainCfg, err := Load(plainPath)
	if err != nil {
		t.Fatalf("conservative plan must load: %v", err)
	}
	if plainCfg.PortScan.EnableUDP || plainCfg.Specialized.EnableSNMPMIBWalk || plainCfg.PassiveIntel.Enabled {
		t.Fatalf("conservative plan unexpectedly enabled an opt-in: %+v", plainCfg)
	}
}
