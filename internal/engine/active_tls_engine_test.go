package engine

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"enumscan/internal/config"
	"enumscan/internal/models"
	"enumscan/internal/store"
)

func TestEngineActiveTestingTier4TLSRunnerRegistration(t *testing.T) {
	db, err := store.OpenSQLiteCLI(filepath.Join(t.TempDir(), "active_tls.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Scope.Authorization = "ENG-2026-ACTIVE-TLS"
	cfg.Scan.Targets = []string{"127.0.0.1"}
	cfg.Scope.AllowedTargets = []string{"127.0.0.1"}
	cfg.Scheduler.Concurrency = 1
	cfg.Scheduler.GlobalRateLimitMS = 0
	cfg.Scheduler.PerTargetRateLimitMS = 0
	cfg.Scheduler.ModuleTimeoutMS = 1000
	cfg.Discovery.EnableTCPHostProbes = false
	cfg.PortScan = models.PortScanConfig{
		Profile: "test", TCPPorts: []int{443}, EnableTCP: false, MaxConcurrentPorts: 1, BaseTimeoutMS: 500, MaxTimeoutMS: 1000,
	}
	cfg.ActiveTesting = models.ActiveTestingConfig{
		Enabled:               true,
		AuthorizationExpires:  time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		Operator:              "sec-operator@example.com",
		AcknowledgementEnv:    "TEST_ACTIVE_ACK",
		AllowedTechniques:     []string{"tls_heartbleed", "tls_robot", "tls_crime", "tls_breach"},
		MaxRequestsPerHost:    10,
		MaxConcurrency:        1,
		MinimumRequestDelayMS: 50,
	}

	t.Setenv("TEST_ACTIVE_ACK", "I_ACKNOWLEDGE_ACTIVE_TESTING_IS_AUTHORIZED")

	eng := New(cfg, db)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = eng.Run(ctx, "scan-active-tls-test")
	if err != nil {
		t.Logf("eng.Run returned: %v", err)
	}

	// Verify that active testing audit log was recorded as an asset
	assets, err := db.Assets(context.Background(), "scan-active-tls-test")
	if err != nil {
		t.Fatalf("fetch assets error: %v", err)
	}
	found := false
	for _, asset := range assets {
		if asset.Type == "audit_log_entry" && asset.Value == "sec-operator@example.com:active_testing_authorized" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected active_testing_authorized audit record in assets, got: %+v", assets)
	}
}
