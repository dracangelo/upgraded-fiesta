package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"enumscan/internal/config"
	"enumscan/internal/store"
)

const uploadScanYAML = `scope:
  allowed_targets: ["127.0.0.1"]
  authorization: "TEST-APPROVED-SCOPE"
scan:
  profile: "quick"
  targets: ["127.0.0.1"]
portscan:
  enable_tcp: false
  enable_udp: false
`

func uploadScanTestServer(t *testing.T) *Server {
	t.Helper()
	db, err := store.OpenSQLiteCLI(filepath.Join(t.TempDir(), "scan.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Scope.AllowedTargets = []string{"127.0.0.1"}
	cfg.Scope.Authorization = "SERVER-APPROVED-SCOPE"
	srv := NewServer(db, 0)
	srv.SetConfig(cfg)
	return srv
}

func postUpload(t *testing.T, srv *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/scans/upload", strings.NewReader(body))
	rec := httptest.NewRecorder()
	srv.handleUploadScan(rec, req)
	return rec
}

func TestUploadScanValidatesConfiguration(t *testing.T) {
	srv := uploadScanTestServer(t)
	payload, _ := json.Marshal(map[string]any{"config": uploadScanYAML, "validate_only": true})
	rec := postUpload(t, srv, string(payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected validated upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Status        string   `json:"status"`
		Targets       []string `json:"targets"`
		Profile       string   `json:"profile"`
		Authorization string   `json:"authorization"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "validated" || len(result.Targets) != 1 || result.Targets[0] != "127.0.0.1" || result.Profile != "quick" || result.Authorization != "TEST-APPROVED-SCOPE" {
		t.Fatalf("unexpected validation summary: %#v", result)
	}
}

func TestUploadScanRejectsTargetsOutsideServerScope(t *testing.T) {
	srv := uploadScanTestServer(t)
	yaml := strings.ReplaceAll(uploadScanYAML, `allowed_targets: ["127.0.0.1"]`, `allowed_targets: ["198.51.100.0/24"]`)
	yaml = strings.ReplaceAll(yaml, `targets: ["127.0.0.1"]`, `targets: ["198.51.100.10"]`)
	payload, _ := json.Marshal(map[string]any{"config": yaml, "validate_only": true})
	rec := postUpload(t, srv, string(payload))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected out-of-scope upload to be rejected, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUploadScanRejectsInvalidOrUnsupportedConfiguration(t *testing.T) {
	srv := uploadScanTestServer(t)
	cases := []struct {
		name string
		yaml string
	}{
		{name: "malformed", yaml: "scope: [\n"},
		{name: "missing authorization", yaml: strings.ReplaceAll(uploadScanYAML, `authorization: "TEST-APPROVED-SCOPE"`, `authorization: ""`)},
		{name: "custom profile", yaml: strings.ReplaceAll(uploadScanYAML, `profile: "quick"`, `custom_profile: "profiles/local.yaml"`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload, _ := json.Marshal(map[string]any{"config": tc.yaml, "validate_only": true})
			rec := postUpload(t, srv, string(payload))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected rejected configuration, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestUploadScanDispatchesValidatedConfiguration(t *testing.T) {
	srv := uploadScanTestServer(t)
	payload, _ := json.Marshal(map[string]any{"config": uploadScanYAML})
	rec := postUpload(t, srv, string(payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected dispatched upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Status string `json:"status"`
		ScanID string `json:"scan_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "dispatched" || !strings.HasPrefix(result.ScanID, "scan-") {
		t.Fatalf("unexpected dispatch response: %#v", result)
	}
}
