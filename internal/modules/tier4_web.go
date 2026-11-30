package modules

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

const (
	tier4WebMaxBodyBytes = 128 << 10
	tier4WebMaxParams    = 3
)

var tier4WebTechniques = []string{
	"web_sqli",
	"web_xss",
	"web_ssrf",
	"web_lfi_rfi",
	"web_xxe",
	"web_ssti",
	"web_host_header",
	"web_request_smuggling",
	"web_prototype_pollution",
}

// Tier4WebRunner performs the explicitly authorized Tier 4 web payload checks.
// Every probe is bounded, single-request where possible, and scoped; detection
// relies on canaries and error signatures rather than exploitation or data
// extraction. Findings state what was observed and never claim compromise.
type Tier4WebRunner struct {
	db     store.RuntimeStore
	gate   *tier4Gate
	client *http.Client
}

// NewTier4WebRunner creates the gated web runner. The HTTP client refuses to
// leave the configured scope on redirect and accepts test-injected clients.
func NewTier4WebRunner(db store.RuntimeStore, guard scope.Guard, cfg models.ActiveTestingConfig) *Tier4WebRunner {
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
	}
	return &Tier4WebRunner{
		db:     db,
		gate:   newTier4Gate(guard, cfg),
		client: scopedHTTPClient(guard, 10*time.Second, transport),
	}
}

func (r *Tier4WebRunner) Name() string { return "tier4_web_runner" }

func (r *Tier4WebRunner) Subscriptions() []string {
	return []string{EventHTTPURL, EventPort}
}

func (r *Tier4WebRunner) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	base, ok := tier4WebBaseURL(evt)
	if !ok || !r.gate.inScope(base.Hostname()) {
		return nil, nil
	}

	for _, technique := range tier4WebTechniques {
		if !r.gate.allows(technique) {
			continue
		}
		if !r.gate.claim("web:" + technique + ":" + base.Scheme + "://" + base.Host + base.Path) {
			continue
		}
		switch technique {
		case "web_sqli":
			r.checkSQLi(ctx, evt, base)
		case "web_xss":
			r.checkXSS(ctx, evt, base)
		case "web_ssrf":
			r.checkSSRF(ctx, evt, base)
		case "web_lfi_rfi":
			r.checkLFI(ctx, evt, base)
		case "web_xxe":
			r.checkXXE(ctx, evt, base)
		case "web_ssti":
			r.checkSSTI(ctx, evt, base)
		case "web_host_header":
			r.checkHostHeader(ctx, evt, base)
		case "web_request_smuggling":
			r.checkRequestSmuggling(ctx, evt, base)
		case "web_prototype_pollution":
			r.checkPrototypePollution(ctx, evt, base)
		}
	}
	return nil, nil
}

// tier4WebBaseURL derives an in-scope HTTP base URL from a crawled URL or an
// open web port. Other open ports are never probed with HTTP payloads.
func tier4WebBaseURL(evt models.Event) (*url.URL, bool) {
	switch evt.Type {
	case EventHTTPURL:
		parsed, err := url.Parse(strings.TrimSpace(evt.Target))
		if err != nil || parsed.Hostname() == "" {
			return nil, false
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, false
		}
		return parsed, true
	case EventPort:
		host, port, err := net.SplitHostPort(evt.Target)
		if err != nil {
			return nil, false
		}
		scheme := ""
		switch port {
		case "80", "8000", "8080", "8081", "8888":
			scheme = "http"
		case "443", "8443", "9443":
			scheme = "https"
		default:
			return nil, false
		}
		return &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: "/"}, true
	}
	return nil, false
}

type tier4HTTPResponse struct {
	status      int
	contentType string
	location    string
	body        string
}

var errTier4Budget = fmt.Errorf("tier 4 per-host request budget exhausted")

func (r *Tier4WebRunner) clientFor() *http.Client {
	if r.client != nil {
		return r.client
	}
	return scopedHTTPClient(scope.New(nil), 10*time.Second, nil)
}

func (r *Tier4WebRunner) do(ctx context.Context, method, rawURL, contentType, body, hostHeader string) (*tier4HTTPResponse, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return nil, fmt.Errorf("invalid tier 4 URL")
	}
	if !r.gate.inScope(parsed.Hostname()) {
		return nil, fmt.Errorf("target outside configured scope")
	}
	if !r.gate.acquire(ctx, parsed.Hostname()) {
		return nil, errTier4Budget
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Enumscan-Security-Auditor/1.0 (Tier-4 Active Web)")
	req.Header.Set("Accept", "*/*")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if hostHeader != "" {
		req.Host = hostHeader
	}
	resp, err := r.clientFor().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, tier4WebMaxBodyBytes))
	return &tier4HTTPResponse{
		status:      resp.StatusCode,
		contentType: strings.ToLower(resp.Header.Get("Content-Type")),
		location:    resp.Header.Get("Location"),
		body:        string(data),
	}, nil
}

func (r *Tier4WebRunner) get(ctx context.Context, rawURL string) (*tier4HTTPResponse, error) {
	return r.do(ctx, http.MethodGet, rawURL, "", "", "")
}

type tier4Param struct {
	name  string
	value string
}

func tier4Params(base *url.URL) []tier4Param {
	query := base.Query()
	params := make([]tier4Param, 0, len(query))
	for name, values := range query {
		value := ""
		if len(values) > 0 {
			value = values[0]
		}
		params = append(params, tier4Param{name: name, value: value})
	}
	if len(params) == 0 {
		params = append(params, tier4Param{name: "enumscan_probe", value: "1"})
	}
	return params
}

func tier4WithValue(base *url.URL, name, value string) string {
	cloned := *base
	query := cloned.Query()
	query.Set(name, value)
	cloned.RawQuery = query.Encode()
	return cloned.String()
}

func tier4Token(prefix string) string {
	buffer := make([]byte, 6)
	_, _ = rand.Read(buffer)
	return prefix + hex.EncodeToString(buffer)
}

func (r *Tier4WebRunner) record(ctx context.Context, evt models.Event, title, severity, confidence, verification, cwe, evidence, remediation string) {
	_ = r.db.AddFinding(ctx, models.Finding{
		ScanID:       evt.ScanID,
		Severity:     severity,
		Confidence:   confidence,
		Verification: verification,
		Asset:        evt.Target,
		Title:        title,
		Evidence:     evidence,
		Remediation:  remediation,
		CWE:          cwe,
	})
}

var tier4SQLErrorSignatures = []string{
	"you have an error in your sql syntax",
	"warning: mysql",
	"unclosed quotation mark",
	"quoted string not properly terminated",
	"pg_query",
	"postgresql query failed",
	"sqlite error",
	"sqlstate",
	"ora-0",
	"microsoft ole db provider",
	"microsoft odbc",
	"odbc sql server driver",
}

func tier4SQLErrorSignature(body string) string {
	lower := strings.ToLower(body)
	for _, signature := range tier4SQLErrorSignatures {
		if strings.Contains(lower, signature) {
			return signature
		}
	}
	return ""
}

func (r *Tier4WebRunner) checkSQLi(ctx context.Context, evt models.Event, base *url.URL) {
	params := tier4Params(base)
	for index, param := range params {
		if index >= tier4WebMaxParams {
			return
		}
		baseline, err := r.get(ctx, tier4WithValue(base, param.name, param.value))
		if err != nil {
			if err == errTier4Budget {
				return
			}
			continue
		}
		injected, err := r.get(ctx, tier4WithValue(base, param.name, param.value+"'"))
		if err != nil {
			if err == errTier4Budget {
				return
			}
			continue
		}
		signature := tier4SQLErrorSignature(injected.body)
		if signature == "" || strings.Contains(strings.ToLower(baseline.body), signature) {
			continue
		}
		r.record(ctx, evt,
			"Potential SQL injection: database error disclosed by a single-quote probe",
			"high", "medium", "observed", "CWE-89",
			fmt.Sprintf("parameter=%s;probe=single_quote;error_signature=%q;status=%d", param.name, signature, injected.status),
			"Use bound parameterized queries and suppress database error details in responses. Manually confirm the injection point before treating this as exploitable.")
		return
	}
}

func (r *Tier4WebRunner) checkXSS(ctx context.Context, evt models.Event, base *url.URL) {
	params := tier4Params(base)
	marker := tier4Token("escanxss")
	payload := "<" + marker + ">"
	for index, param := range params {
		if index >= tier4WebMaxParams {
			return
		}
		resp, err := r.get(ctx, tier4WithValue(base, param.name, payload))
		if err != nil {
			if err == errTier4Budget {
				return
			}
			continue
		}
		if strings.Contains(resp.contentType, "html") && strings.Contains(resp.body, payload) {
			r.record(ctx, evt,
				"Reflected HTML injection: probe markup returned unencoded",
				"medium", "medium", "observed", "CWE-79",
				fmt.Sprintf("parameter=%s;reflection=unencoded_markup;status=%d", param.name, resp.status),
				"Encode reflected values for the output context (HTML, attribute, script) and apply a restrictive Content-Security-Policy. Confirm script execution manually before treating this as cross-site scripting.")
			return
		}
	}
}

func (r *Tier4WebRunner) checkSSRF(ctx context.Context, evt models.Event, base *url.URL) {
	params := tier4Params(base)
	token := tier4Token("escanssrf")
	external := "http://example.invalid/" + token
	loopback := "http://127.0.0.1:1/" + token
	for index, param := range params {
		if index >= 2 {
			return
		}
		baseline, err := r.get(ctx, tier4WithValue(base, param.name, external))
		if err != nil {
			if err == errTier4Budget {
				return
			}
			continue
		}
		probe, err := r.get(ctx, tier4WithValue(base, param.name, loopback))
		if err != nil {
			if err == errTier4Budget {
				return
			}
			continue
		}
		lower := strings.ToLower(probe.body)
		mentionsLoopback := strings.Contains(lower, "127.0.0.1") || strings.Contains(lower, "localhost") || strings.Contains(lower, "connection refused")
		baselineMentions := strings.Contains(strings.ToLower(baseline.body), token)
		if mentionsLoopback && !baselineMentions {
			r.record(ctx, evt,
				"Possible server-side request forgery: loopback URL changes the response",
				"medium", "low", "observed", "CWE-918",
				fmt.Sprintf("parameter=%s;probe=loopback_url;status=%d;baseline_status=%d", param.name, probe.status, baseline.status),
				"Validate and allowlist outbound destinations, block link-local and loopback ranges, and return generic errors. This is a lead, not a confirmed SSRF.")
			return
		}
	}
}

func (r *Tier4WebRunner) checkLFI(ctx context.Context, evt models.Event, base *url.URL) {
	params := tier4Params(base)
	traversal := "../../../../../../../../etc/passwd"
	for index, param := range params {
		if index >= tier4WebMaxParams {
			return
		}
		resp, err := r.get(ctx, tier4WithValue(base, param.name, param.value+traversal))
		if err != nil {
			if err == errTier4Budget {
				return
			}
			continue
		}
		if strings.Contains(resp.body, "root:x:0:0:") {
			r.record(ctx, evt,
				"Local file inclusion: bounded traversal probe returned the passwd marker",
				"high", "high", "verified", "CWE-22",
				fmt.Sprintf("parameter=%s;probe=traversal_passwd;status=%d;content_recorded=false", param.name, resp.status),
				"Resolve file paths against an allowlisted base directory, reject traversal sequences, and never accept client-supplied paths. Only a boolean marker was recorded; file contents were not stored.")
			return
		}
	}
}

func (r *Tier4WebRunner) checkXXE(ctx context.Context, evt models.Event, base *url.URL) {
	marker := tier4Token("ESCANXXE")
	document := `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE r [<!ENTITY escanxxe "` + marker + `">]><r><value>&escanxxe;</value></r>`
	resp, err := r.do(ctx, http.MethodPost, base.String(), "application/xml", document, "")
	if err != nil {
		return
	}
	if strings.Contains(resp.body, marker) {
		r.record(ctx, evt,
			"XML entity expansion enabled: internal entity resolved by the server",
			"low", "medium", "observed", "CWE-611",
			fmt.Sprintf("probe=internal_entity_canary;status=%d;external_entity_used=false", resp.status),
			"Disable DTD and external entity processing in the XML parser. Only an internal entity was used; external-entity file access requires separate manual confirmation.")
	}
}

func (r *Tier4WebRunner) checkSSTI(ctx context.Context, evt models.Event, base *url.URL) {
	params := tier4Params(base)
	if len(params) == 0 {
		return
	}
	param := params[0]
	token := tier4Token("escanssti")
	baseline, err := r.get(ctx, tier4WithValue(base, param.name, token))
	if err != nil {
		return
	}
	if strings.Contains(baseline.body, "49") {
		return
	}
	for _, expression := range []string{"{{7*7}}", "${7*7}", "<%= 7*7 %>"} {
		resp, err := r.get(ctx, tier4WithValue(base, param.name, token+expression))
		if err != nil {
			if err == errTier4Budget {
				return
			}
			continue
		}
		if strings.Contains(resp.body, "49") {
			r.record(ctx, evt,
				"Possible server-side template injection: arithmetic expression evaluated",
				"high", "medium", "observed", "CWE-1336",
				fmt.Sprintf("parameter=%s;probe=%s;result_marker=49;status=%d", param.name, expression, resp.status),
				"Render user input as data, not template source, and sandbox template evaluation. Confirm the evaluation context manually before treating this as exploitable.")
			return
		}
	}
}

func (r *Tier4WebRunner) checkHostHeader(ctx context.Context, evt models.Event, base *url.URL) {
	marker := tier4Token("escanhost") + ".invalid"
	resp, err := r.do(ctx, http.MethodGet, base.String(), "", "", marker)
	if err != nil {
		return
	}
	if strings.Contains(resp.body, marker) || strings.Contains(resp.location, marker) {
		r.record(ctx, evt,
			"Host header value reflected in the response",
			"medium", "medium", "observed", "CWE-644",
			fmt.Sprintf("probe=unique_host_header;reflected=true;status=%d", resp.status),
			"Use a fixed canonical host for absolute URLs and password-reset links, validate the Host header against an allowlist, and never reflect it unencoded.")
	}
}

func (r *Tier4WebRunner) checkRequestSmuggling(ctx context.Context, evt models.Event, base *url.URL) {
	hostPort := base.Host
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		port := "80"
		if base.Scheme == "https" {
			port = "443"
		}
		hostPort = net.JoinHostPort(base.Hostname(), port)
	}
	if !r.gate.inScope(base.Hostname()) || !r.gate.acquire(ctx, base.Hostname()) {
		return
	}

	dialer := &net.Dialer{Timeout: 4 * time.Second}
	var conn net.Conn
	var err error
	if base.Scheme == "https" {
		conn, err = tls.DialWithDialer(dialer, "tcp", hostPort, &tls.Config{InsecureSkipVerify: true, ServerName: base.Hostname()})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", hostPort)
	}
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	path := base.RequestURI()
	if path == "" {
		path = "/"
	}
	// The chunked body is fully terminated ("0\r\n\r\n"); no second request is
	// pipelined, so an ambiguous backend read cannot smuggle a follow-up.
	request := "POST " + path + " HTTP/1.1\r\nHost: " + base.Host + "\r\nUser-Agent: Enumscan-Security-Auditor/1.0 (Tier-4 Active Web)\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		return
	}
	response := make([]byte, 4096)
	n, err := conn.Read(response)
	if err != nil || n < 12 {
		return
	}
	statusLine := string(response[:n])
	firstLine, _, _ := strings.Cut(statusLine, "\r\n")
	fields := strings.Fields(firstLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[1], "2") && !strings.HasPrefix(fields[1], "3") {
		return
	}
	r.record(ctx, evt,
		"Request framing ambiguity: Content-Length and Transfer-Encoding both accepted",
		"low", "low", "observed", "CWE-444",
		fmt.Sprintf("probe=cl_te_single_request;status=%s;follow_up_request_sent=false", fields[1]),
		"Reject requests that carry both Content-Length and Transfer-Encoding at the edge and normalize framing between proxies and origins. This probe does not confirm a desynchronization attack.")
}

func (r *Tier4WebRunner) checkPrototypePollution(ctx context.Context, evt models.Event, base *url.URL) {
	token := tier4Token("escanpp")
	baseline, err := r.get(ctx, base.String())
	if err != nil {
		return
	}
	if strings.Contains(baseline.body, token) {
		return
	}
	for _, name := range []string{"__proto__[enumscan]", "constructor[prototype][enumscan]"} {
		resp, err := r.get(ctx, tier4WithValue(base, name, token))
		if err != nil {
			if err == errTier4Budget {
				return
			}
			continue
		}
		if strings.Contains(resp.body, token) {
			r.record(ctx, evt,
				"Prototype-pollution lead: bracketed property name reflected by the application",
				"info", "low", "observed", "CWE-1321",
				fmt.Sprintf("parameter=%s;reflection=true;status=%d", name, resp.status),
				"Reject __proto__, constructor, and prototype keys in request parsing and avoid recursive merges of untrusted input. This is a lead requiring manual confirmation.")
			return
		}
	}
}
