package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAdvancedEnumerationOptionsLoadAndDefaultOff(t *testing.T) {
	defaults := Default()
	if defaults.Discovery.EnableNSEC3Walking || defaults.Specialized.EnableSNMPMIBWalk || defaults.Specialized.EnableCloudBucketDiscovery {
		t.Fatalf("advanced enumeration options must default off: %#v %#v", defaults.Discovery, defaults.Specialized)
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `scope:
  allowed_targets: ["127.0.0.1"]
  authorization: "TEST-123"
discovery:
  enable_nsec3_walking: true
  nsec_walk_max_records: 32
specialized:
  enable_snmp_mib_walk: true
  enable_cloud_bucket_discovery: true
  enable_database: true
  snmp_communities: ["REPLACE_ME"]
scan:
  targets: ["127.0.0.1"]
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Discovery.EnableNSEC3Walking || cfg.Discovery.NSECWalkMaxRecords != 32 {
		t.Fatalf("NSEC3 discovery options did not load: %#v", cfg.Discovery)
	}
	if !cfg.Specialized.EnableSNMPMIBWalk || !cfg.Specialized.EnableCloudBucketDiscovery || !cfg.Specialized.EnableDatabase {
		t.Fatalf("specialized options did not load: %#v", cfg.Specialized)
	}
	if len(cfg.Specialized.SNMPCommunities) != 1 || cfg.Specialized.SNMPCommunities[0] != "REPLACE_ME" {
		t.Fatalf("SNMP communities did not load: %#v", cfg.Specialized.SNMPCommunities)
	}
}
