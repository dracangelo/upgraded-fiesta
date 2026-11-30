package modules

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

func TestTier4TLSRunnerDisabled(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := store.OpenSQLiteCLI(dbPath)
	if err != nil {
		t.Fatalf("failed to create db: %v", err)
	}
	defer db.Close()

	activeCfg := models.ActiveTestingConfig{
		Enabled: false,
	}

	runner := NewTier4TLSRunner(db, scope.New([]string{"127.0.0.1"}), activeCfg)
	if runner.Name() != "tier4_tls_runner" {
		t.Fatalf("unexpected name %s", runner.Name())
	}
	events, err := runner.Handle(context.Background(), models.Event{
		ScanID: "test-scan",
		Type:   "port.open",
		Target: "127.0.0.1:443",
	})
	if err != nil || len(events) != 0 {
		t.Fatalf("expected nil when active testing is disabled")
	}
}

func TestTier4TLSRunnerOutOfScope(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := store.OpenSQLiteCLI(dbPath)
	if err != nil {
		t.Fatalf("failed to create db: %v", err)
	}
	defer db.Close()

	activeCfg := models.ActiveTestingConfig{
		Enabled:           true,
		AllowedTechniques: []string{"tls_heartbleed", "tls_robot", "tls_crime", "tls_breach"},
	}

	runner := NewTier4TLSRunner(db, scope.New([]string{"10.0.0.1"}), activeCfg)
	events, err := runner.Handle(context.Background(), models.Event{
		ScanID: "test-scan",
		Type:   "port.open",
		Target: "127.0.0.1:443",
	})
	if err != nil || len(events) != 0 {
		t.Fatalf("expected nil when target out of scope")
	}
}

func TestTier4TLSRunnerBreachDetection(t *testing.T) {
	// Setup test server that serves gzipped responses containing a CSRF token
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)

		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write([]byte(`<html><body><input type="hidden" name="csrf_token" value="secret123"/></body></html>`))
		_ = gz.Close()

		_, _ = w.Write(buf.Bytes())
	}))
	defer ts.Close()

	hostPort := strings.TrimPrefix(ts.URL, "https://")
	host, _, _ := net.SplitHostPort(hostPort)

	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := store.OpenSQLiteCLI(dbPath)
	if err != nil {
		t.Fatalf("failed to create db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	_ = db.Migrate(ctx)
	_ = db.StartScan(ctx, "scan-breach")

	activeCfg := models.ActiveTestingConfig{
		Enabled:           true,
		AllowedTechniques: []string{"tls_breach"},
	}

	runner := NewTier4TLSRunner(db, scope.New([]string{host, "127.0.0.1"}), activeCfg)
	runner.httpClient = ts.Client()

	_, err = runner.Handle(ctx, models.Event{
		ScanID: "scan-breach",
		Type:   "port.open",
		Target: hostPort,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	findings, err := db.Findings(ctx, "scan-breach")
	if err != nil {
		t.Fatalf("failed to fetch findings: %v", err)
	}
	found := false
	for _, f := range findings {
		if f.CVE == "CVE-2013-3587" {
			found = true
			if !strings.Contains(f.Title, "BREACH") {
				t.Fatalf("unexpected title: %s", f.Title)
			}
		}
	}
	if !found {
		t.Fatalf("expected BREACH finding to be recorded, got %+v", findings)
	}
}

func TestTier4TLSRunnerHeartbleedMock(t *testing.T) {
	// Setup a mock TCP listener simulating OpenSSL Heartbleed vulnerable behavior
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen error: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil || n < 5 {
			return
		}

		// Reply with fake ServerHello + ServerHelloDone
		serverHello := []byte{
			0x16, 0x03, 0x03, 0x00, 0x2a,
			0x02, 0x00, 0x00, 0x26,
			0x03, 0x03,
		}
		padding := make([]byte, 36)
		serverHello = append(serverHello, padding...)
		_, _ = conn.Write(serverHello)

		// Now read the heartbeat probe
		hbBuf := make([]byte, 1024)
		hn, err := conn.Read(hbBuf)
		if err != nil || hn < 5 {
			return
		}
		if hbBuf[0] == 0x18 { // Heartbeat
			// Reply with heartbeat response (ContentType 0x18)
			hbResp := []byte{
				0x18, 0x03, 0x03, 0x00, 0x20, // Record header
				0x02, // HeartbeatResponse
				0x00, 0x1d, // length
			}
			hbResp = append(hbResp, make([]byte, 29)...)
			_, _ = conn.Write(hbResp)
		}
	}()

	addr := ln.Addr().String()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := store.OpenSQLiteCLI(dbPath)
	if err != nil {
		t.Fatalf("failed to create db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	_ = db.Migrate(ctx)
	_ = db.StartScan(ctx, "scan-hb")

	activeCfg := models.ActiveTestingConfig{
		Enabled:           true,
		AllowedTechniques: []string{"tls_heartbleed"},
	}

	runner := NewTier4TLSRunner(db, scope.New([]string{"127.0.0.1"}), activeCfg)
	// Force port target
	runner.checkHeartbleed(ctx, models.Event{
		ScanID: "scan-hb",
		Target: addr,
	})

	findings, err := db.Findings(ctx, "scan-hb")
	if err != nil {
		t.Fatalf("failed to get findings: %v", err)
	}
	found := false
	for _, f := range findings {
		if f.CVE == "CVE-2014-0160" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected Heartbleed finding to be recorded")
	}
}

func TestTier4TLSRunnerCrimeMock(t *testing.T) {
	// Setup a mock TCP listener simulating a TLS server accepting DEFLATE compression
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen error: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 1024)
		n, err := conn.Read(buf)
		if err != nil || n < 10 {
			return
		}

		// ServerHello layout:
		// 0:5 Record Header (Handshake, 0x03, 0x01, len)
		// 5:9 Handshake Header (0x02, len)
		// 9:11 Server Version (0x03, 0x03)
		// 11:43 Random (32 bytes)
		// 43 Session ID len (0)
		// 44:46 Cipher suite (0x00, 0x2f)
		// 46 Comp method (0x01)
		// Total len = 47.
		sh := make([]byte, 47)
		sh[0] = 0x16 // Handshake
		sh[1] = 0x03
		sh[2] = 0x01
		sh[3] = 0x00
		sh[4] = 42 // Record length (47 - 5 = 42)
		sh[5] = 0x02 // ServerHello
		sh[6] = 0x00
		sh[7] = 0x00
		sh[8] = 38 // Handshake length (42 - 4 = 38)
		sh[9] = 0x03
		sh[10] = 0x03
		// Random: 32 bytes (11..42)
		sh[43] = 0x00 // Session ID len: 0
		sh[44] = 0x00 // Cipher suite
		sh[45] = 0x2f
		sh[46] = 0x01 // Compression method: 0x01 (DEFLATE)!

		_, _ = conn.Write(sh)
	}()

	addr := ln.Addr().String()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := store.OpenSQLiteCLI(dbPath)
	if err != nil {
		t.Fatalf("failed to create db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	_ = db.Migrate(ctx)
	_ = db.StartScan(ctx, "scan-crime")

	activeCfg := models.ActiveTestingConfig{
		Enabled:           true,
		AllowedTechniques: []string{"tls_crime"},
	}

	runner := NewTier4TLSRunner(db, scope.New([]string{"127.0.0.1"}), activeCfg)
	runner.checkCRIME(ctx, models.Event{
		ScanID: "scan-crime",
		Target: addr,
	})

	findings, err := db.Findings(ctx, "scan-crime")
	if err != nil {
		t.Fatalf("failed to get findings: %v", err)
	}
	found := false
	for _, f := range findings {
		if f.CVE == "CVE-2012-4929" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected CRIME finding to be recorded")
	}
}

func generateTestCert(t *testing.T) ([]byte, *rsa.PrivateKey) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test Co"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return certDER, priv
}
