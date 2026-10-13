package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"enumscan/internal/models"
)

func (h *HTTP) recordResponseProfile(ctx context.Context, scanID, target string, resp *http.Response, bytesRead int, latency time.Duration) {
	compression := resp.Header.Get("Content-Encoding")
	if compression == "" && resp.Uncompressed {
		compression = "gzip"
	}
	if compression == "" {
		compression = "none"
	}
	metadata := fmt.Sprintf("status=%d;latency_ms=%d;bytes=%d;content_type=%s;compression=%s", resp.StatusCode, latency.Milliseconds(), bytesRead, cleanEvidence(resp.Header.Get("Content-Type")), cleanEvidence(compression))
	_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "http_response_profile", Value: target, Parent: target, Metadata: metadata})

	// Audit missing compression for large text-based responses
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if bytesRead > 10240 && compression == "none" && (strings.Contains(contentType, "text") || strings.Contains(contentType, "json") || strings.Contains(contentType, "javascript")) {
		_ = h.db.AddFinding(ctx, models.Finding{
			ScanID:      scanID,
			Severity:    "info",
			Confidence:  "high",
			Asset:       target,
			Title:       "Uncompressed large web asset delivered",
			Evidence:    fmt.Sprintf("Asset size %d bytes delivered without gzip/brotli compression", bytesRead),
			Remediation: "Enable HTTP response compression (gzip or brotli) on web server.",
		})
	}
}

func (h *HTTP) recordErrorPage(ctx context.Context, scanID, target string, resp *http.Response, body string) {
	if resp.StatusCode < 400 {
		return
	}
	kind := "custom"
	lower := strings.ToLower(body + " " + resp.Header.Get("Server"))
	switch {
	case strings.Contains(lower, "apache") && (strings.Contains(lower, "not found") || strings.Contains(lower, "404")):
		kind = "apache_default"
	case strings.Contains(lower, "nginx") && (strings.Contains(lower, "not found") || strings.Contains(lower, "404")):
		kind = "nginx_default"
	case strings.Contains(lower, "iis") || strings.Contains(lower, "asp.net"):
		kind = "iis_or_aspnet"
	case strings.Contains(lower, "tomcat") || strings.Contains(lower, "apache tomcat"):
		kind = "tomcat_default"
	case strings.Contains(lower, "whitelabel error page") || strings.Contains(lower, "spring"):
		kind = "spring_boot_whitelabel"
	case strings.Contains(lower, "cannot get") || strings.Contains(lower, "express"):
		kind = "express_js"
	case strings.Contains(lower, "django") && strings.Contains(lower, "page not found"):
		kind = "django_debug_error"
	case strings.Contains(lower, "laravel") && strings.Contains(lower, "whoops"):
		kind = "laravel_debug_error"
	}
	_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "http_error_page", Value: target, Parent: target, Metadata: fmt.Sprintf("status=%d;fingerprint=%s", resp.StatusCode, kind)})
}

var canonicalPattern = regexp.MustCompile(`(?i)<link[^>]+rel=["']?canonical["']?[^>]+href=["']([^"']+)["']`)

func (h *HTTP) recordCanonicalURL(ctx context.Context, scanID, target string, resp *http.Response, body string) {
	canonical := ""
	for _, link := range resp.Header.Values("Link") {
		if strings.Contains(strings.ToLower(link), "rel=canonical") {
			if start, end := strings.Index(link, "<"), strings.Index(link, ">"); start >= 0 && end > start {
				canonical = link[start+1 : end]
				break
			}
		}
	}
	if canonical == "" {
		match := canonicalPattern.FindStringSubmatch(body)
		if len(match) > 1 {
			canonical = match[1]
		}
	}
	if canonical == "" {
		return
	}
	base, err := url.Parse(target)
	if err != nil {
		return
	}
	resolved, err := base.Parse(canonical)
	if err != nil || resolved.Hostname() == "" || !h.guard.Allowed(resolved.Hostname()) {
		return
	}
	_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "canonical_url", Value: resolved.String(), Parent: target, Metadata: "source=response"})
}

func (h *HTTP) recordRedirectChain(ctx context.Context, scanID, target string) {
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	current, seen := target, map[string]bool{}
	for hop := 0; hop < 5 && !seen[current]; hop++ {
		seen[current] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if err != nil {
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			return
		}
		location, status := resp.Header.Get("Location"), resp.StatusCode
		_ = resp.Body.Close()
		if status < 300 || status > 399 || location == "" {
			return
		}
		base, _ := url.Parse(current)
		next, err := base.Parse(location)
		if err != nil || next.Hostname() == "" || !h.guard.Allowed(next.Hostname()) {
			return
		}
		_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "http_redirect", Value: next.String(), Parent: current, Metadata: fmt.Sprintf("status=%d;hop=%d", status, hop+1)})
		current = next.String()
	}
}

func (h *HTTP) enumerateAllowedMethods(ctx context.Context, scanID, target string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, target, nil)
	if err != nil {
		return
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
	allow := strings.TrimSpace(resp.Header.Get("Allow"))
	if allow == "" {
		return
	}
	_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "http_allowed_methods", Value: allow, Parent: target, Metadata: "source=options;status=" + resp.Status})
	methods := normalizeAllowedMethods(allow)
	if strings.Contains(methods, ",TRACE,") {
		_ = h.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: "low", Confidence: "high", Verification: "observed", Asset: target, Title: "HTTP TRACE method advertised", Evidence: "OPTIONS Allow: " + allow, Remediation: "Disable TRACE unless a documented diagnostic need requires it."})
	}
}

func normalizeAllowedMethods(allow string) string {
	return "," + strings.ToUpper(strings.ReplaceAll(allow, " ", "")) + ","
}

type webManifest struct {
	Name       string `json:"name"`
	ShortName  string `json:"short_name"`
	StartURL   string `json:"start_url"`
	Display    string `json:"display"`
	ThemeColor string `json:"theme_color"`
}

func (h *HTTP) discoverWebManifest(ctx context.Context, scanID string, root *url.URL) {
	item := *root
	item.Path = "/manifest.json"
	item.RawQuery = ""
	resp, body, err := h.fetchSmall(ctx, item.String())
	if err != nil || resp.StatusCode >= 400 {
		return
	}
	var manifest webManifest
	if json.Unmarshal([]byte(body), &manifest) != nil || (manifest.Name == "" && manifest.StartURL == "") {
		return
	}
	metadata := "short_name=" + cleanEvidence(manifest.ShortName) + ";start_url=" + cleanEvidence(manifest.StartURL) + ";display=" + cleanEvidence(manifest.Display) + ";theme_color=" + cleanEvidence(manifest.ThemeColor)
	value := manifest.Name
	if value == "" {
		value = item.String()
	}
	_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "web_manifest", Value: value, Parent: root.String(), Metadata: metadata})
}

// -----------------------------------------------------------------------------
// Passive web misconfiguration analysis (CORS, clickjacking, cookie attributes)
// -----------------------------------------------------------------------------

// corsFinding is a single passive CORS observation derived from response
// headers only. No preflight or cross-origin request is ever issued.
type corsFinding struct {
	Severity    string
	Title       string
	Evidence    string
	Remediation string
}

// analyzeCORS inspects Access-Control-Allow-* response headers for the common
// permissive combinations. It reads only evidence present in the response.
func analyzeCORS(headers http.Header) []corsFinding {
	allowOrigin := strings.TrimSpace(headers.Get("Access-Control-Allow-Origin"))
	if allowOrigin == "" {
		return nil
	}
	credentials := strings.EqualFold(strings.TrimSpace(headers.Get("Access-Control-Allow-Credentials")), "true")
	var findings []corsFinding

	switch {
	case allowOrigin == "*" && credentials:
		findings = append(findings, corsFinding{
			Severity:    "high",
			Title:       "CORS wildcard origin combined with credentialed access",
			Evidence:    "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
			Remediation: "Never return a wildcard origin when credentials are allowed; echo only a validated allow-list origin.",
		})
	case allowOrigin == "*":
		findings = append(findings, corsFinding{
			Severity:    "low",
			Title:       "Permissive CORS wildcard origin",
			Evidence:    "Access-Control-Allow-Origin: *",
			Remediation: "Restrict Access-Control-Allow-Origin to trusted origins when the response carries sensitive data.",
		})
	case strings.EqualFold(allowOrigin, "null"):
		findings = append(findings, corsFinding{
			Severity:    "medium",
			Title:       "CORS origin allows the null origin",
			Evidence:    "Access-Control-Allow-Origin: null",
			Remediation: "Do not reflect the literal null origin; validate the Origin header against an allow-list.",
		})
	}

	if methods := headers.Get("Access-Control-Allow-Methods"); strings.Contains(strings.ToUpper(methods), "DELETE") || strings.Contains(strings.ToUpper(methods), "PUT") {
		for i := range findings {
			findings[i].Evidence += ";methods=" + cleanEvidence(methods)
		}
	}
	return findings
}

// clickjackingExposure reports frames protection status. A response is not
// considered protected when both X-Frame-Options and a CSP frame-ancestors
// directive are absent.
func clickjackingExposure(headers http.Header) (evidence string, exposed bool) {
	xfo := strings.TrimSpace(headers.Get("X-Frame-Options"))
	csp := strings.ToLower(headers.Get("Content-Security-Policy"))
	hasFrameAncestors := strings.Contains(csp, "frame-ancestors")
	switch {
	case xfo != "" && hasFrameAncestors:
		return "", false
	case xfo != "" || hasFrameAncestors:
		return "", false
	case xfo == "" && !hasFrameAncestors:
		return "Neither X-Frame-Options nor a CSP frame-ancestors directive was present", true
	}
	return "", false
}

// analyzeCookieAttributes reports missing or weak security attributes on a
// single response's cookies. Secure is evaluated against the transport used.
func analyzeCookieAttributes(secureTransport bool, cookies []*http.Cookie) []corsFinding {
	var findings []corsFinding
	for _, cookie := range cookies {
		var issues []string
		if !cookie.HttpOnly {
			issues = append(issues, "missing HttpOnly")
		}
		if secureTransport && !cookie.Secure {
			issues = append(issues, "missing Secure")
		}
		if cookie.SameSite == http.SameSiteDefaultMode {
			issues = append(issues, "missing SameSite")
		} else if cookie.SameSite == http.SameSiteNoneMode && !cookie.Secure {
			issues = append(issues, "SameSite=None without Secure")
		}
		if len(issues) == 0 {
			continue
		}
		severity := "low"
		if !cookie.HttpOnly {
			severity = "medium"
		}
		findings = append(findings, corsFinding{
			Severity:    severity,
			Title:       "Cookie missing security attributes: " + cookie.Name,
			Evidence:    strings.Join(issues, ", "),
			Remediation: "Set HttpOnly, Secure, and an explicit SameSite value on session and authentication cookies.",
		})
	}
	return findings
}

// auditPassiveWebMisconfig records CORS, clickjacking, and cookie-attribute
// findings from an already-captured response. It is entirely passive.
func (h *HTTP) auditPassiveWebMisconfig(ctx context.Context, scanID, target string, resp *http.Response) {
	for _, finding := range analyzeCORS(resp.Header) {
		_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "cors_configuration", Value: target, Parent: target, Metadata: cleanEvidence(finding.Evidence)})
		_ = h.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: finding.Severity, Confidence: "high", Verification: "observed", Asset: target, Title: finding.Title, Evidence: finding.Evidence, Remediation: finding.Remediation})
	}
	if evidence, exposed := clickjackingExposure(resp.Header); exposed {
		_ = h.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: "low", Confidence: "medium", Verification: "observed", Asset: target, Title: "Missing clickjacking protection", Evidence: evidence, Remediation: "Set X-Frame-Options: DENY or a Content-Security-Policy frame-ancestors directive."})
	}
	for _, finding := range analyzeCookieAttributes(strings.HasPrefix(target, "https://"), resp.Cookies()) {
		_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "cookie_attributes", Value: target, Parent: target, Metadata: finding.Evidence})
		_ = h.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: finding.Severity, Confidence: "high", Verification: "observed", Asset: target, Title: finding.Title, Evidence: finding.Evidence, Remediation: finding.Remediation})
	}
}
