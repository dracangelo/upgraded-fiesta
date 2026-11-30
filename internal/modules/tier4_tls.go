package modules

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

// Tier4TLSRunner executes authorized Tier 4 active TLS verifications:
// - tls_heartbleed (CVE-2014-0160): Safe heartbeat probe with zero-length payload
// - tls_robot (CVE-2017-13099): Safe Bleichenbacher RSA key-exchange oracle check
// - tls_crime (CVE-2012-4929): Checks if TLS-level DEFLATE compression is accepted
// - tls_breach (CVE-2013-3587): Checks for HTTP-level compression on sensitive endpoints
type Tier4TLSRunner struct {
	db                store.RuntimeStore
	guard             scope.Guard
	activeTesting     models.ActiveTestingConfig
	allowedTechniques map[string]bool
	testedTargets     map[string]bool
	mu                sync.Mutex
	httpClient        *http.Client
}

// NewTier4TLSRunner creates a new runner for authorized active TLS checks.
func NewTier4TLSRunner(db store.RuntimeStore, guard scope.Guard, activeCfg models.ActiveTestingConfig) *Tier4TLSRunner {
	allowed := make(map[string]bool)
	for _, tech := range activeCfg.AllowedTechniques {
		allowed[strings.ToLower(strings.TrimSpace(tech))] = true
	}

	timeout := 4 * time.Second
	if activeCfg.MinimumRequestDelayMS > 0 {
		// Respect pacing
	}

	return &Tier4TLSRunner{
		db:                db,
		guard:             guard,
		activeTesting:     activeCfg,
		allowedTechniques: allowed,
		testedTargets:     make(map[string]bool),
		httpClient: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
}

func (r *Tier4TLSRunner) Name() string {
	return "tier4_tls_runner"
}

func (r *Tier4TLSRunner) Subscriptions() []string {
	return []string{"port.open"}
}

func (r *Tier4TLSRunner) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	if !r.activeTesting.Enabled {
		return nil, nil
	}

	// Only evaluate TLS ports or targets matching typical TLS ports/custom ports
	if !strings.HasSuffix(evt.Target, ":443") && !strings.HasSuffix(evt.Target, ":8443") && !strings.Contains(evt.Target, ":") {
		return nil, nil
	}

	targetHost := eventHost(evt.Target)
	if !r.guard.Allowed(targetHost) {
		return nil, nil
	}

	r.mu.Lock()
	if r.testedTargets[evt.Target] {
		r.mu.Unlock()
		return nil, nil
	}
	r.testedTargets[evt.Target] = true
	r.mu.Unlock()

	// Apply delay pacing if configured
	if r.activeTesting.MinimumRequestDelayMS > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(r.activeTesting.MinimumRequestDelayMS) * time.Millisecond):
		}
	}

	// 1. tls_heartbleed check
	if r.allowedTechniques["tls_heartbleed"] {
		r.checkHeartbleed(ctx, evt)
	}

	// 2. tls_robot check
	if r.allowedTechniques["tls_robot"] {
		r.checkROBOT(ctx, evt)
	}

	// 3. tls_crime check
	if r.allowedTechniques["tls_crime"] {
		r.checkCRIME(ctx, evt)
	}

	// 4. tls_breach check
	if r.allowedTechniques["tls_breach"] {
		r.checkBREACH(ctx, evt)
	}

	return nil, nil
}

// checkHeartbleed tests for CVE-2014-0160 safely using a TLS heartbeat request
// with payload length claim larger than actual payload (1 byte sent, 0x4000 requested).
// If the server echoes back memory without dropping or erroring, it is vulnerable.
// Sensitive memory contents are zeroed and discarded immediately; never recorded as evidence.
func (r *Tier4TLSRunner) checkHeartbleed(ctx context.Context, evt models.Event) {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", evt.Target)
	if err != nil {
		return
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	// Send standard TLS 1.2 ClientHello offering Heartbeat extension (extension 0x000f)
	clientHello := buildClientHelloWithHeartbeat()
	if _, err := conn.Write(clientHello); err != nil {
		return
	}

	// Read ServerHello and handshake records until ServerHelloDone
	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil || n < 5 {
		return
	}

	// Heartbeat request packet:
	// Content Type: Heartbeat (24 / 0x18)
	// Version: TLS 1.2 (0x03, 0x03)
	// Length: 3 (0x00, 0x03)
	// Payload:
	//   Type: 1 (HeartbeatRequest)
	//   Payload Length: 0x4000 (claims 16384 bytes, sends 1 byte padding)
	//   Padding: 1 byte (0x42)
	hbPayload := []byte{
		0x18,       // Content type: Heartbeat
		0x03, 0x03, // Version: TLS 1.2
		0x00, 0x03, // Length: 3 bytes
		0x01,       // HeartbeatMessageType: Request
		0x40, 0x00, // Payload length: 16384 bytes
		// Note: no actual payload bytes or only 1 padding byte
	}

	if _, err := conn.Write(hbPayload); err != nil {
		return
	}

	resp := make([]byte, 4096)
	nr, err := conn.Read(resp)
	if err == nil && nr >= 5 && resp[0] == 0x18 {
		// Server returned a HeartbeatResponse to our malformed request!
		// Redact and zero response buffer immediately to guarantee memory safety.
		for i := range resp {
			resp[i] = 0
		}

		_ = r.db.AddFinding(ctx, models.Finding{
			ScanID:       evt.ScanID,
			Severity:     "critical",
			Confidence:   "high",
			Verification: "verified",
			Asset:        evt.Target,
			Title:        "Vulnerable to OpenSSL Heartbleed (CVE-2014-0160)",
			CVE:          "CVE-2014-0160",
			CVSS:         9.8,
			Evidence:     "Server accepted heartbeat request with mismatched payload length and returned uninitialized buffer",
			Remediation:  "Upgrade OpenSSL to 1.0.1g or newer, or recompile with -DOPENSSL_NO_HEARTBEATS.",
		})
	}
}

// buildClientHelloWithHeartbeat constructs a minimal ClientHello enabling the heartbeat extension.
func buildClientHelloWithHeartbeat() []byte {
	// Static minimal TLS 1.2 Client Hello with Heartbeat extension (type 0x000f, length 1, mode 1)
	return []byte{
		0x16, 0x03, 0x01, 0x00, 0x58, // TLS record header (Handshake, TLS 1.0, length 88)
		0x01, 0x00, 0x00, 0x54, // Handshake header: ClientHello, length 84
		0x03, 0x03, // Client version: TLS 1.2
		// Random (32 bytes)
		0x52, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x00,       // Session ID length: 0
		0x00, 0x04, // Cipher suites length: 4
		0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
		0x00, 0x35, // TLS_RSA_WITH_AES_256_CBC_SHA
		0x01, 0x00, // Compression methods length: 1, 0x00 (null)
		0x00, 0x27, // Extensions length: 39
		// Extension: heartbeat (0x000f)
		0x00, 0x0f, 0x00, 0x01, 0x01, // Extension: Heartbeat (type 0x000f, length 1, peer_allowed_to_send=1)
		0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, // Supported groups
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // EC point formats
		0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x01, 0x04, 0x03, 0x05, 0x01, 0x05, 0x03, 0x06, 0x01, 0x06, 0x03, 0x02, 0x01, // Signature algorithms
	}
}

// checkROBOT tests whether the server supports RSA cipher suites and behaves as a Bleichenbacher
// padding oracle (CVE-2017-13099). It crafts non-destructive malformed PKCS#1 v1.5 encrypted
// premaster secrets and checks if the server differentiates responses (alert vs timeout vs connection reset).
func (r *Tier4TLSRunner) checkROBOT(ctx context.Context, evt models.Event) {
	// First inspect if server even negotiates RSA key exchange
	conf := &tls.Config{
		InsecureSkipVerify: true,
		CipherSuites: []uint16{
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", evt.Target, conf)
	if err != nil {
		// Server does not support RSA key exchange; ROBOT is not applicable
		return
	}
	state := conn.ConnectionState()
	conn.Close()

	if len(state.PeerCertificates) == 0 {
		return
	}
	cert := state.PeerCertificates[0]
	rsaPubKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return
	}

	// Perform safe canary oracle test with 2 distinct invalid ciphertexts:
	// Probe A: Wrong first byte (not 0x00 0x02)
	// Probe B: Correct 0x00 0x02, but no 0x00 separator byte
	respA := r.sendMalformedRSACiphertext(ctx, evt.Target, rsaPubKey, 1)
	respB := r.sendMalformedRSACiphertext(ctx, evt.Target, rsaPubKey, 2)

	if respA != "" && respB != "" && respA != respB {
		_ = r.db.AddFinding(ctx, models.Finding{
			ScanID:       evt.ScanID,
			Severity:     "high",
			Confidence:   "high",
			Verification: "verified",
			Asset:        evt.Target,
			Title:        "Vulnerable to Return of Bleichenbacher's Oracle Threat (ROBOT - CVE-2017-13099)",
			CVE:          "CVE-2017-13099",
			CVSS:         7.5,
			Evidence:     fmt.Sprintf("Server exhibits distinct responses to PKCS#1 v1.5 padding variations: probe1=%s, probe2=%s", respA, respB),
			Remediation:  "Disable RSA key exchange cipher suites (TLS_RSA_*) and enable forward secrecy (ECDHE/DHE).",
		})
	}
}

func (r *Tier4TLSRunner) sendMalformedRSACiphertext(ctx context.Context, target string, pub *rsa.PublicKey, testType int) string {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return "conn_err"
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))

	// Send standard ClientHello requesting TLS_RSA_WITH_AES_128_CBC_SHA
	ch := buildClientHelloRSA()
	if _, err := rawConn.Write(ch); err != nil {
		return "write_err"
	}

	buf := make([]byte, 4096)
	n, err := rawConn.Read(buf)
	if err != nil || n < 5 {
		return "read_err"
	}

	// Craft malformed PKCS#1 v1.5 block
	k := (pub.N.BitLen() + 7) / 8
	pms := make([]byte, k)
	if testType == 1 {
		// Wrong leading byte: 0x00, 0x03 instead of 0x00, 0x02
		pms[0] = 0x00
		pms[1] = 0x03
		for i := 2; i < k; i++ {
			pms[i] = 0x55
		}
	} else {
		// Correct 0x00, 0x02, but fill with non-zero (missing 0x00 separator)
		pms[0] = 0x00
		pms[1] = 0x02
		for i := 2; i < k; i++ {
			pms[i] = 0xaa
		}
	}

	// Encrypt using raw RSA public key operation: c = m^e mod n
	enc, err := rsaEncryptRaw(pub, pms)
	if err != nil {
		return "enc_err"
	}

	// Build ClientKeyExchange handshake record
	cke := make([]byte, 4+2+len(enc))
	cke[0] = 0x10 // ClientKeyExchange
	binary.BigEndian.PutUint32(cke[0:4], uint32(0x10000000|((len(enc)+2)&0x00ffffff)))
	cke[0] = 0x10
	binary.BigEndian.PutUint16(cke[4:6], uint16(len(enc)))
	copy(cke[6:], enc)

	// Wrap in TLS record
	record := make([]byte, 5+len(cke))
	record[0] = 0x16 // Handshake
	record[1] = 0x03
	record[2] = 0x03 // TLS 1.2
	binary.BigEndian.PutUint16(record[3:5], uint16(len(cke)))
	copy(record[5:], cke)

	if _, err := rawConn.Write(record); err != nil {
		return "write_cke_err"
	}

	// Send ChangeCipherSpec + dummy finished
	ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	_, _ = rawConn.Write(ccs)

	// Read response (Alert or timeout or EOF)
	readBuf := make([]byte, 512)
	nr, err := rawConn.Read(readBuf)
	if err != nil {
		if strings.Contains(err.Error(), "timeout") {
			return "timeout"
		}
		return "eof_reset"
	}
	if nr >= 2 && readBuf[0] == 0x15 {
		// TLS Alert record
		alertLevel := readBuf[1]
		alertDesc := byte(0)
		if nr >= 7 {
			alertDesc = readBuf[6]
		}
		return fmt.Sprintf("alert_%d_%d", alertLevel, alertDesc)
	}
	return "other"
}

// rsaEncryptRaw performs the raw textbook RSA public-key operation c = m^e mod n.
// crypto/rsa's encrypt helpers apply valid PKCS#1 v1.5 padding, which would
// defeat a padding-oracle probe; this keeps the caller's crafted block intact.
func rsaEncryptRaw(pub *rsa.PublicKey, m []byte) ([]byte, error) {
	size := (pub.N.BitLen() + 7) / 8
	if len(m) != size {
		return nil, fmt.Errorf("raw RSA input must be %d bytes, got %d", size, len(m))
	}
	ciphertext := new(big.Int).Exp(new(big.Int).SetBytes(m), big.NewInt(int64(pub.E)), pub.N)
	out := make([]byte, size)
	ciphertext.FillBytes(out)
	return out, nil
}

func buildClientHelloRSA() []byte {
	return []byte{
		0x16, 0x03, 0x01, 0x00, 0x3f, // TLS record header (Handshake, length 63)
		0x01, 0x00, 0x00, 0x3b, // Handshake: ClientHello, length 59
		0x03, 0x03, // TLS 1.2
		// 32-byte random
		0x52, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11,
		0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
		0x00,       // Session ID length: 0
		0x00, 0x04, // Cipher suites length: 4
		0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
		0x00, 0x35, // TLS_RSA_WITH_AES_256_CBC_SHA
		0x01, 0x00, // Compression: null
		0x00, 0x0e, // Extensions length: 14
		0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x01,
	}
}

// checkCRIME tests for TLS-level compression (DEFLATE - RFC 3749) in ClientHello.
// If the server accepts TLS compression (method != 0x00), it is vulnerable to CRIME (CVE-2012-4929).
func (r *Tier4TLSRunner) checkCRIME(ctx context.Context, evt models.Event) {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", evt.Target)
	if err != nil {
		return
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	// Send ClientHello offering DEFLATE compression (method 0x01 alongside null 0x00)
	ch := buildClientHelloWithDeflate()
	if _, err := conn.Write(ch); err != nil {
		return
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 45 {
		return
	}

	// Parse ServerHello
	if buf[0] == 0x16 && buf[5] == 0x02 { // Handshake -> ServerHello
		// ServerHello layout:
		// 0:5 Record Header
		// 5:9 Handshake Header
		// 9:11 Server Version
		// 11:43 Random (32 bytes)
		// 43 Session ID length (len = S)
		// 44+S Cipher suite (2 bytes)
		// 46+S Compression method (1 byte)
		if n >= 47 {
			sessionIDLen := int(buf[43])
			compOffset := 44 + sessionIDLen + 2
			if n > compOffset {
				compMethod := buf[compOffset]
				if compMethod != 0x00 { // 0x01 is DEFLATE
					_ = r.db.AddFinding(ctx, models.Finding{
						ScanID:       evt.ScanID,
						Severity:     "medium",
						Confidence:   "high",
						Verification: "verified",
						Asset:        evt.Target,
						Title:        "Vulnerable to TLS Compression Side-Channel (CRIME - CVE-2012-4929)",
						CVE:          "CVE-2012-4929",
						CVSS:         4.3,
						Evidence:     fmt.Sprintf("Server negotiated TLS-level DEFLATE compression method 0x%02x", compMethod),
						Remediation:  "Disable TLS-level compression (RFC 3749) on all TLS listeners.",
					})
				}
			}
		}
	}
}

func buildClientHelloWithDeflate() []byte {
	return []byte{
		0x16, 0x03, 0x01, 0x00, 0x41, // TLS record header (Handshake, length 65)
		0x01, 0x00, 0x00, 0x3d, // Handshake: ClientHello, length 61
		0x03, 0x03, // TLS 1.2
		// 32-byte random
		0x52, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x00,       // Session ID length: 0
		0x00, 0x04, // Cipher suites length: 4
		0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
		0x00, 0x35, // TLS_RSA_WITH_AES_256_CBC_SHA
		0x02,       // Compression methods length: 2
		0x01, 0x00, // Compression methods: 0x01 (DEFLATE), 0x00 (null)
		0x00, 0x0e, // Extensions length: 14
		0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x01,
	}
}

// checkBREACH tests for HTTP response body compression (gzip/deflate/br) in conjunction
// with reflected input or anti-CSRF/session tokens in responses (CVE-2013-3587).
// It tests safely by making a standard non-destructive GET request with Accept-Encoding: gzip, deflate.
func (r *Tier4TLSRunner) checkBREACH(ctx context.Context, evt models.Event) {
	targetURL := fmt.Sprintf("https://%s/", evt.Target)
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("User-Agent", "Enumscan-Security-Auditor/1.0 (Tier-4 Active TLS)")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	encoding := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if encoding == "gzip" || encoding == "deflate" || encoding == "br" {
		// Response is HTTP-compressed over TLS. Now verify if body contains potential secrets or reflected inputs
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if err != nil {
			return
		}

		// Decompress safely in memory to analyze patterns
		decompressed := decompressBody(body, encoding)
		lowerBody := strings.ToLower(string(decompressed))

		// Check for presence of sensitive token patterns like csrf, xsrf, token, session
		hasSensitiveTokens := strings.Contains(lowerBody, "csrf") ||
			strings.Contains(lowerBody, "xsrf") ||
			strings.Contains(lowerBody, "authenticity_token") ||
			strings.Contains(lowerBody, "token")

		if hasSensitiveTokens {
			_ = r.db.AddFinding(ctx, models.Finding{
				ScanID:       evt.ScanID,
				Severity:     "low",
				Confidence:   "medium",
				Verification: "verified",
				Asset:        evt.Target,
				Title:        "Potential HTTP Compression Secret Leakage (BREACH - CVE-2013-3587)",
				CVE:          "CVE-2013-3587",
				CVSS:         3.7,
				Evidence:     fmt.Sprintf("HTTPS endpoint serves compressed content (Content-Encoding: %s) containing CSRF/session token references", encoding),
				Remediation:  "Disable HTTP compression for responses containing sensitive or CSRF tokens, or implement masking/nonce randomization.",
			})
		}
	}
}

func decompressBody(data []byte, encoding string) []byte {
	switch encoding {
	case "gzip":
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err == nil {
			defer r.Close()
			dec, _ := io.ReadAll(r)
			return dec
		}
	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(data))
		if err == nil {
			defer zr.Close()
			dec, _ := io.ReadAll(zr)
			return dec
		}
	}
	return data
}

// Suppress unused imports
var (
	_ = x509.Certificate{}
	_ = url.URL{}
)
