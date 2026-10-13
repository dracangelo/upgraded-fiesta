package modules

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

type SessionJWTScanner struct {
	db     store.RuntimeStore
	guard  scope.Guard
	client *http.Client
}

func NewSessionJWTScanner(db store.RuntimeStore, guard scope.Guard) *SessionJWTScanner {
	return &SessionJWTScanner{
		db:     db,
		guard:  guard,
		client: scopedHTTPClient(guard, 3*time.Second, nil),
	}
}

func (m *SessionJWTScanner) Name() string {
	return "session_jwt_scanner"
}

func (m *SessionJWTScanner) Subscriptions() []string {
	return []string{"port.open"}
}

func (m *SessionJWTScanner) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	if !strings.HasSuffix(evt.Target, ":80") && !strings.HasSuffix(evt.Target, ":443") && !strings.HasSuffix(evt.Target, ":8080") && !strings.HasSuffix(evt.Target, ":8443") {
		return nil, nil
	}

	targetIP := eventHost(evt.Target)

	if !m.guard.Allowed(targetIP) {
		return nil, nil
	}

	scheme := "http"
	if strings.HasSuffix(evt.Target, ":443") || strings.HasSuffix(evt.Target, ":8443") {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, evt.Target)

	req, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/", nil)
	if err != nil {
		return nil, nil
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()

	// 1. Audit session cookie security attributes.
	for _, cookie := range resp.Cookies() {
		flags := cookieSecurityFlags(cookie, scheme == "https")
		_ = m.db.AddAsset(ctx, models.Asset{
			ScanID:   evt.ScanID,
			Type:     "session_cookie",
			Value:    fmt.Sprintf("%s (%s)", cookie.Name, evt.Target),
			Parent:   evt.Target,
			Metadata: fmt.Sprintf("flags=%s;verification=observed", strings.Join(flags, ",")),
		})
		if len(flags) > 0 {
			_ = m.db.AddFinding(ctx, models.Finding{
				ScanID:       evt.ScanID,
				Severity:     "medium",
				Confidence:   "high",
				Verification: "observed",
				Asset:        evt.Target,
				Title:        "Session cookie missing security attributes: " + cookie.Name,
				Evidence:     strings.Join(flags, ","),
				Remediation:  "Set HttpOnly, Secure, and an explicit SameSite value on session cookies.",
			})
		}

		// 2. Inspect any JWT presented as a cookie.
		if strings.HasPrefix(cookie.Value, "eyJ") {
			m.inspectJWT(ctx, evt.ScanID, evt.Target, "cookie:"+cookie.Name, cookie.Value)
		}
	}

	// 3. Inspect any JWT returned in an Authorization header.
	if authHeader := resp.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer eyJ") {
		m.inspectJWT(ctx, evt.ScanID, evt.Target, "authorization_header", strings.TrimPrefix(authHeader, "Bearer "))
	}

	return nil, nil
}

func cookieSecurityFlags(cookie *http.Cookie, secureTransport bool) []string {
	var flags []string
	if !cookie.HttpOnly {
		flags = append(flags, "missing_httponly")
	}
	if secureTransport && !cookie.Secure {
		flags = append(flags, "missing_secure")
	}
	if cookie.SameSite == http.SameSiteDefaultMode {
		flags = append(flags, "missing_samesite")
	} else if cookie.SameSite == http.SameSiteNoneMode {
		flags = append(flags, "samesite_none")
	}
	return flags
}

// jwtAnalysis is the security-relevant summary of a decoded JWT.
type jwtAnalysis struct {
	Alg              string
	SignaturePresent bool
	UnsignedAlg      bool
	HasExpiry        bool
	Expired          bool
	ExpiresAt        time.Time
	Issuer           string
	Subject          string
}

// analyzeJWT decodes a compact JWS/JWT and reports signature and claim state.
// The token is never transmitted or verified against a key: this is passive
// inspection of a token already observed in a response.
func analyzeJWT(token string, now time.Time) (jwtAnalysis, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return jwtAnalysis{}, false
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtAnalysis{}, false
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return jwtAnalysis{}, false
	}

	analysis := jwtAnalysis{
		Alg:              header.Alg,
		SignaturePresent: parts[2] != "",
	}
	// An empty signature, or the "none" algorithm, is an unauthenticated token.
	analysis.UnsignedAlg = strings.EqualFold(header.Alg, "none") || parts[2] == ""

	if payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
		var claims struct {
			Exp int64  `json:"exp"`
			Iss string `json:"iss"`
			Sub string `json:"sub"`
		}
		if json.Unmarshal(payloadBytes, &claims) == nil {
			analysis.Issuer = claims.Iss
			analysis.Subject = claims.Sub
			if claims.Exp != 0 {
				analysis.HasExpiry = true
				analysis.ExpiresAt = time.Unix(claims.Exp, 0).UTC()
				analysis.Expired = analysis.ExpiresAt.Before(now)
			}
		}
	}
	return analysis, true
}

func (m *SessionJWTScanner) inspectJWT(ctx context.Context, scanID, target, source, token string) {
	analysis, ok := analyzeJWT(token, time.Now().UTC())
	if !ok {
		return
	}
	metadata := fmt.Sprintf("alg=%s;signature_present=%t;has_expiry=%t;expired=%t;issuer=%s;source=%s;verification=observed",
		analysis.Alg, analysis.SignaturePresent, analysis.HasExpiry, analysis.Expired, cleanEvidence(analysis.Issuer), source)
	_ = m.db.AddAsset(ctx, models.Asset{
		ScanID:   scanID,
		Type:     "jwt_token",
		Value:    fmt.Sprintf("JWT %s on %s", source, target),
		Parent:   target,
		Metadata: metadata,
	})

	if analysis.UnsignedAlg {
		_ = m.db.AddFinding(ctx, models.Finding{
			ScanID:       scanID,
			Severity:     "high",
			Confidence:   "high",
			Verification: "observed",
			Asset:        target,
			Title:        "Unsigned JWT observed (none algorithm or missing signature)",
			Evidence:     metadata,
			Remediation:  "Reject tokens with alg=none or an empty signature; pin accepted algorithms to a signed allow-list.",
		})
	}
	if !analysis.HasExpiry {
		_ = m.db.AddFinding(ctx, models.Finding{
			ScanID:       scanID,
			Severity:     "low",
			Confidence:   "medium",
			Verification: "observed",
			Asset:        target,
			Title:        "JWT without expiry claim",
			Evidence:     metadata,
			Remediation:  "Issue short-lived tokens with an exp claim and rotate signing keys.",
		})
	} else if analysis.Expired {
		_ = m.db.AddFinding(ctx, models.Finding{
			ScanID:       scanID,
			Severity:     "info",
			Confidence:   "medium",
			Verification: "observed",
			Asset:        target,
			Title:        "Expired JWT observed",
			Evidence:     metadata,
			Remediation:  "Confirm the application still rejects expired tokens server-side.",
		})
	}
}
