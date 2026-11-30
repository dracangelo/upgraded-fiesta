package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"enumscan/internal/models"
)

type neo4jGraphErrorBody struct {
	Error       string   `json:"error"`
	Code        string   `json:"code"`
	ConfigKeys  []string `json:"config_keys"`
	SyncCommand string   `json:"sync_command"`
}

func loadNeo4jGraphErrorBody(t *testing.T, srv *Server, scanID string) (int, string, neo4jGraphErrorBody) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/neo4j/graph?scan_id="+scanID, nil)
	rec := httptest.NewRecorder()
	srv.handleNeo4jGraph(rec, req)
	var body neo4jGraphErrorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("expected JSON error body, got %q: %v", rec.Body.String(), err)
	}
	return rec.Code, rec.Header().Get("Content-Type"), body
}

func TestNeo4jGraphReportsMissingSynchronizationConfig(t *testing.T) {
	srv := NewServer(nil, 0)
	srv.SetConfig(models.Config{})

	status, contentType, body := loadNeo4jGraphErrorBody(t, srv, "scan-a")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for an unconfigured Neo4j target, got %d", status)
	}
	if contentType != "application/json" {
		t.Fatalf("expected JSON content type, got %q", contentType)
	}
	if body.Code != "neo4j_not_configured" {
		t.Fatalf("expected neo4j_not_configured, got %q", body.Code)
	}
	if !strings.Contains(body.SyncCommand, "SCAN_ID=scan-a") {
		t.Fatalf("expected scan-scoped sync command, got %q", body.SyncCommand)
	}
	keys := strings.Join(body.ConfigKeys, ",")
	for _, key := range []string{"neo4j.uri", "neo4j.username", "neo4j.password_env"} {
		if !strings.Contains(keys, key) {
			t.Fatalf("expected config key %q in guidance, got %q", key, keys)
		}
	}
}

func TestNeo4jGraphReportsUnavailablePasswordVariable(t *testing.T) {
	const passwordEnv = "ENUMSCAN_NEO4J_TEST_PASSWORD"
	t.Setenv(passwordEnv, "")
	srv := NewServer(nil, 0)
	srv.SetConfig(models.Config{Neo4j: models.Neo4jConfig{
		URI:         "http://127.0.0.1:7474",
		Username:    "neo4j",
		PasswordEnv: passwordEnv,
	}})

	status, _, body := loadNeo4jGraphErrorBody(t, srv, "scan-b")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when the password variable is unset, got %d", status)
	}
	if body.Code != "neo4j_password_unavailable" {
		t.Fatalf("expected neo4j_password_unavailable, got %q", body.Code)
	}
	if len(body.ConfigKeys) != 1 || body.ConfigKeys[0] != passwordEnv {
		t.Fatalf("expected the missing variable name in guidance, got %v", body.ConfigKeys)
	}
}
