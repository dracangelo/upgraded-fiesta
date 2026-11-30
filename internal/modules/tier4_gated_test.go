package modules

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

func tier4TestStore(t *testing.T, scanID string) store.RuntimeStore {
	t.Helper()
	db, err := store.OpenSQLiteCLI(filepath.Join(t.TempDir(), "tier4.db"))
	if err != nil {
		t.Fatalf("failed to create db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := db.StartScan(context.Background(), scanID); err != nil {
		t.Fatalf("start scan: %v", err)
	}
	return db
}

func tier4FindingsContain(t *testing.T, db store.RuntimeStore, scanID, titleFragment string) bool {
	t.Helper()
	findings, err := db.Findings(context.Background(), scanID)
	if err != nil {
		t.Fatalf("findings: %v", err)
	}
	for _, finding := range findings {
		if strings.Contains(finding.Title, titleFragment) {
			return true
		}
	}
	return false
}

func TestTier4GateRequiresTechniqueScopeAndBudget(t *testing.T) {
	gate := newTier4Gate(scope.New([]string{"example.test"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"web_xss"},
		MaxRequestsPerHost:    2,
		MinimumRequestDelayMS: 50,
	})
	if !gate.allows("web_xss") || gate.allows("web_sqli") {
		t.Fatal("technique allowlist not enforced")
	}
	if !gate.inScope("app.example.test") || gate.inScope("outside.test") {
		t.Fatal("scope not enforced by the gate")
	}
	if !gate.claim("one") || gate.claim("one") {
		t.Fatal("claim must deduplicate one technique/target pair")
	}
	ctx := context.Background()
	if !gate.acquire(ctx, "example.test") || !gate.acquire(ctx, "example.test") {
		t.Fatal("expected two probes within the budget")
	}
	if gate.acquire(ctx, "example.test") {
		t.Fatal("per-host request budget was not enforced")
	}
	if gate.requestsFor("example.test") != 2 {
		t.Fatalf("expected 2 requests, got %d", gate.requestsFor("example.test"))
	}
}

func TestTier4WebRunnerDetectsReflectedMarkup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<html><body>%s</body></html>", r.URL.Query().Get("q"))
	}))
	defer server.Close()

	db := tier4TestStore(t, "tier4-xss")
	runner := NewTier4WebRunner(db, scope.New([]string{"127.0.0.1"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"web_xss"},
		MaxRequestsPerHost:    5,
		MinimumRequestDelayMS: 50,
	})
	if _, err := runner.Handle(context.Background(), models.Event{
		ScanID: "tier4-xss",
		Type:   EventHTTPURL,
		Target: server.URL + "/search?q=hello",
	}); err != nil {
		t.Fatal(err)
	}
	if !tier4FindingsContain(t, db, "tier4-xss", "Reflected HTML injection") {
		t.Fatal("expected a reflected markup finding")
	}
}

func TestTier4WebRunnerDetectsTemplateEvaluation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.URL.Query().Get("q"), "{{7*7}}") {
			fmt.Fprint(w, "rendered 49")
			return
		}
		fmt.Fprint(w, "rendered nothing")
	}))
	defer server.Close()

	db := tier4TestStore(t, "tier4-ssti")
	runner := NewTier4WebRunner(db, scope.New([]string{"127.0.0.1"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"web_ssti"},
		MaxRequestsPerHost:    5,
		MinimumRequestDelayMS: 50,
	})
	if _, err := runner.Handle(context.Background(), models.Event{
		ScanID: "tier4-ssti",
		Type:   EventHTTPURL,
		Target: server.URL + "/render?q=hello",
	}); err != nil {
		t.Fatal(err)
	}
	if !tier4FindingsContain(t, db, "tier4-ssti", "server-side template injection") {
		t.Fatal("expected a template injection lead")
	}
}

func TestTier4WebRunnerHonorsScopeAndBudget(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "<html>ok</html>")
	}))
	defer server.Close()

	db := tier4TestStore(t, "tier4-budget")
	outOfScope := NewTier4WebRunner(db, scope.New([]string{"example.test"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"web_xss", "web_sqli"},
		MaxRequestsPerHost:    5,
		MinimumRequestDelayMS: 50,
	})
	_, _ = outOfScope.Handle(context.Background(), models.Event{
		ScanID: "tier4-budget",
		Type:   EventHTTPURL,
		Target: server.URL + "/?q=1",
	})
	if hits.Load() != 0 {
		t.Fatalf("out-of-scope target received %d requests", hits.Load())
	}

	budgeted := NewTier4WebRunner(db, scope.New([]string{"127.0.0.1"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"web_sqli", "web_xss"},
		MaxRequestsPerHost:    1,
		MinimumRequestDelayMS: 50,
	})
	_, _ = budgeted.Handle(context.Background(), models.Event{
		ScanID: "tier4-budget",
		Type:   EventHTTPURL,
		Target: server.URL + "/?q=1",
	})
	if got := hits.Load(); got != 1 {
		t.Fatalf("per-host budget allowed %d requests, want 1", got)
	}
}

func TestTier4WebRunnerDisabledIssuesNoRequests(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer server.Close()

	db := tier4TestStore(t, "tier4-disabled")
	runner := NewTier4WebRunner(db, scope.New([]string{"127.0.0.1"}), models.ActiveTestingConfig{
		Enabled:           false,
		AllowedTechniques: []string{"web_xss"},
	})
	_, _ = runner.Handle(context.Background(), models.Event{
		ScanID: "tier4-disabled",
		Type:   EventHTTPURL,
		Target: server.URL + "/?q=1",
	})
	if hits.Load() != 0 {
		t.Fatal("disabled active testing must not generate requests")
	}
}

func TestTier4SMTPRelayAudit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		writer := bufio.NewWriter(conn)
		fmt.Fprint(writer, "220 test.invalid ESMTP\r\n")
		_ = writer.Flush()
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO"):
				fmt.Fprint(writer, "250-test.invalid\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL FROM"):
				fmt.Fprint(writer, "250 OK\r\n")
			case strings.HasPrefix(upper, "RCPT TO"):
				fmt.Fprint(writer, "251 Forwarding\r\n")
			case strings.HasPrefix(upper, "VRFY"):
				fmt.Fprint(writer, "250 User exists\r\n")
			case strings.HasPrefix(upper, "QUIT"):
				fmt.Fprint(writer, "221 Bye\r\n")
				_ = writer.Flush()
				return
			default:
				fmt.Fprint(writer, "250 OK\r\n")
			}
			_ = writer.Flush()
		}
	}()

	host, port, _ := net.SplitHostPort(listener.Addr().String())
	db := tier4TestStore(t, "tier4-smtp")
	runner := NewTier4SMTPRunner(db, scope.New([]string{"127.0.0.1"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"smtp_relay_audit"},
		MaxRequestsPerHost:    5,
		MinimumRequestDelayMS: 50,
	})
	runner.audit(context.Background(), models.Event{
		ScanID: "tier4-smtp",
		Type:   EventPort,
		Target: listener.Addr().String(),
	}, host, port)

	if !tier4FindingsContain(t, db, "tier4-smtp", "accepted relay") {
		t.Fatal("expected an open relay finding")
	}
}

func TestTier4KerberosASREPDetection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		prefix := make([]byte, 4)
		if _, err := io.ReadFull(conn, prefix); err != nil {
			return
		}
		length := binary.BigEndian.Uint32(prefix)
		request := make([]byte, length)
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		reply := []byte{0x6b, 0x20, 0x30, 0x1e} // minimal AS-REP application tag
		out := make([]byte, 4)
		binary.BigEndian.PutUint32(out, uint32(len(reply)))
		_, _ = conn.Write(append(out, reply...))
	}()

	db := tier4TestStore(t, "tier4-asrep")
	ctx := context.Background()
	_ = db.AddAsset(ctx, models.Asset{ScanID: "tier4-asrep", Type: "ldap_naming_context", Value: "DC=example,DC=test"})
	_ = db.AddAsset(ctx, models.Asset{ScanID: "tier4-asrep", Type: "ldap_user", Value: "alice"})

	runner := NewTier4KerberosRunner(db, scope.New([]string{"127.0.0.1"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"kerberos_asrep"},
		MaxRequestsPerHost:    5,
		MinimumRequestDelayMS: 50,
	})
	runner.checkASREP(ctx, models.Event{
		ScanID: "tier4-asrep",
		Type:   EventPort,
		Target: listener.Addr().String(),
	}, "")

	if !tier4FindingsContain(t, db, "tier4-asrep", "AS-REP roastable") {
		t.Fatal("expected an AS-REP roastable finding")
	}
}

func TestTier4KerberosSPNDiscovery(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		buffer := make([]byte, 0, 4096)
		if _, err := tier4TestReadLDAPMessage(conn, &buffer); err != nil {
			return
		}
		bindResponse := tier4LDAPMessage(1, tier4BER(0x61, tier4Concat(
			tier4BER(0x0a, []byte{0}),
			tier4BER(0x04, nil),
			tier4BER(0x04, nil),
		)))
		_, _ = conn.Write(bindResponse)
		if _, err := tier4TestReadLDAPMessage(conn, &buffer); err != nil {
			return
		}
		entry := tier4LDAPMessage(2, tier4BER(0x64, tier4Concat(
			tier4BER(0x04, []byte("CN=svc-sql,DC=example,DC=test")),
			tier4BER(0x30, tier4Concat(
				tier4LDAPTestAttribute("sAMAccountName", "svc-sql"),
				tier4LDAPTestAttribute("servicePrincipalName", "MSSQLSvc/db.example.test:1433"),
				tier4LDAPTestAttribute("userAccountControl", "4194304"),
			)),
		)))
		done := tier4LDAPMessage(2, tier4BER(0x65, tier4Concat(
			tier4BER(0x0a, []byte{0}),
			tier4BER(0x04, nil),
			tier4BER(0x04, nil),
		)))
		_, _ = conn.Write(append(entry, done...))
	}()

	db := tier4TestStore(t, "tier4-spn")
	ctx := context.Background()
	_ = db.AddAsset(ctx, models.Asset{ScanID: "tier4-spn", Type: "ldap_naming_context", Value: "DC=example,DC=test"})

	runner := NewTier4KerberosRunner(db, scope.New([]string{"127.0.0.1"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"kerberos_roast_discovery", "kerberos_asrep"},
		MaxRequestsPerHost:    5,
		MinimumRequestDelayMS: 50,
	})
	runner.discoverSPNs(ctx, models.Event{
		ScanID: "tier4-spn",
		Type:   EventPort,
		Target: listener.Addr().String(),
	}, listener.Addr().String(), "389")

	assets, err := db.Assets(ctx, "tier4-spn")
	if err != nil {
		t.Fatal(err)
	}
	foundAccount := false
	for _, asset := range assets {
		if asset.Type == "kerberos_spn_account" && asset.Value == "svc-sql" && strings.Contains(asset.Metadata, "MSSQLSvc") {
			foundAccount = true
		}
	}
	if !foundAccount {
		t.Fatalf("expected a discovered SPN account asset, got %#v", assets)
	}
	if !tier4FindingsContain(t, db, "tier4-spn", "Service accounts publish SPNs") {
		t.Fatal("expected a Kerberoasting candidate finding")
	}
	if !tier4FindingsContain(t, db, "tier4-spn", "without Kerberos preauthentication") {
		t.Fatal("expected a preauthentication-disabled finding")
	}
}

func tier4LDAPTestAttribute(name, value string) []byte {
	return tier4BER(0x30, tier4Concat(
		tier4BER(0x04, []byte(name)),
		tier4BER(0x31, tier4BER(0x04, []byte(value))),
	))
}

func tier4TestReadLDAPMessage(conn net.Conn, buffer *[]byte) ([]byte, error) {
	for {
		if length, ok := tier4BERMessageLength(*buffer); ok {
			message := make([]byte, length)
			copy(message, (*buffer)[:length])
			*buffer = (*buffer)[length:]
			return message, nil
		}
		chunk := make([]byte, 4096)
		n, err := conn.Read(chunk)
		if n > 0 {
			*buffer = append(*buffer, chunk[:n]...)
		}
		if err != nil {
			return nil, err
		}
	}
}

func TestTier4DNSZoneNameAndRealmHelpers(t *testing.T) {
	if _, ok := tier4DNSZoneName("192.168.56.1"); ok {
		t.Fatal("address must not be treated as a DNS zone")
	}
	if _, ok := tier4DNSZoneName("https://example.test"); ok {
		t.Fatal("URL must not be treated as a DNS zone")
	}
	zone, ok := tier4DNSZoneName("Example.Test.")
	if !ok || zone != "example.test" {
		t.Fatalf("unexpected zone normalization: %q %t", zone, ok)
	}
	if realm := tier4RealmFromDN("DC=example,DC=test"); realm != "EXAMPLE.TEST" {
		t.Fatalf("unexpected realm %q", realm)
	}
	request := tier4ASREQ("EXAMPLE.TEST", "alice", 42)
	if len(request) == 0 || request[0] != 0x30 {
		t.Fatal("AS-REQ must be a DER SEQUENCE")
	}
	if !strings.Contains(string(request), "EXAMPLE.TEST") {
		t.Fatal("AS-REQ must carry the realm")
	}
}
