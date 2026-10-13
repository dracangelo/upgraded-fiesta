package modules

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/store"
)

type WappalyzerRule struct {
	Name       string   `json:"name"`
	Category   string   `json:"category"`
	Headers    []string `json:"headers"`
	HTMLBody   []string `json:"html_body"`
	ScriptTags []string `json:"script_tags"`
}

const (
	maxWappalyzerRuleFiles = 16
	maxWappalyzerRules     = 2000
	maxWappalyzerPattern   = 1024
)

type WappalyzerDetector struct {
	db    store.RuntimeStore
	rules []WappalyzerRule
}

func NewWappalyzerDetector(db store.RuntimeStore) *WappalyzerDetector {
	return &WappalyzerDetector{db: db, rules: builtinWappalyzerRules()}
}

func builtinWappalyzerRules() []WappalyzerRule {
	return []WappalyzerRule{
		{
			Name:       "WordPress",
			Category:   "CMS",
			HTMLBody:   []string{"wp-content", "wp-includes"},
			ScriptTags: []string{"wp-embed.min.js"},
		},
		{
			Name:       "React",
			Category:   "JavaScript Framework",
			HTMLBody:   []string{"data-reactroot", "react-dom"},
			ScriptTags: []string{"react.production.min.js"},
		},
		{
			Name:     "Cloudflare",
			Category: "CDN / WAF",
			Headers:  []string{"server: cloudflare", "cf-ray"},
		},
		{
			Name:     "Nginx",
			Category: "Web Server",
			Headers:  []string{"server: nginx"},
		},
	}
}

// NewWappalyzerDetectorWithRuleFiles extends the built-in signatures with the
// Wappalyzer community JSON format. Rule files are local, operator-supplied
// inputs; malformed or over-large files fail configuration rather than being
// silently ignored.
func NewWappalyzerDetectorWithRuleFiles(db store.RuntimeStore, paths []string) (*WappalyzerDetector, error) {
	if len(paths) > maxWappalyzerRuleFiles {
		return nil, fmt.Errorf("at most %d Wappalyzer rule files are allowed", maxWappalyzerRuleFiles)
	}
	rules := builtinWappalyzerRules()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read Wappalyzer rule file %q: %w", path, err)
		}
		cacheKey := fmt.Sprintf("wappalyzer-rules:%x", sha256.Sum256(data))
		var loaded []WappalyzerRule
		if cached, ok, cacheErr := db.CachedValue(context.Background(), cacheKey); cacheErr == nil && ok {
			if err := json.Unmarshal([]byte(cached), &loaded); err != nil {
				loaded = nil
			}
		}
		if len(loaded) == 0 {
			loaded, err = parseWappalyzerJSON(data)
			if err != nil {
				return nil, fmt.Errorf("parse Wappalyzer rule file %q: %w", path, err)
			}
			if encoded, err := json.Marshal(loaded); err == nil {
				_ = db.PutCachedValue(context.Background(), cacheKey, string(encoded), 24*time.Hour)
			}
		}
		if len(rules)+len(loaded) > maxWappalyzerRules {
			return nil, fmt.Errorf("Wappalyzer rules exceed limit of %d", maxWappalyzerRules)
		}
		rules = append(rules, loaded...)
	}
	return &WappalyzerDetector{db: db, rules: rules}, nil
}

type wappalyzerDocument struct {
	Technologies map[string]wappalyzerTechnology `json:"technologies"`
	Categories   map[string]struct {
		Name string `json:"name"`
	} `json:"categories"`
}

type wappalyzerTechnology struct {
	Cats    []int                      `json:"cats"`
	Headers map[string]json.RawMessage `json:"headers"`
	HTML    json.RawMessage            `json:"html"`
	Script  json.RawMessage            `json:"script"`
}

func parseWappalyzerJSON(data []byte) ([]WappalyzerRule, error) {
	var document wappalyzerDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Technologies) == 0 {
		return nil, fmt.Errorf("no technologies found")
	}
	rules := make([]WappalyzerRule, 0, len(document.Technologies))
	for name, technology := range document.Technologies {
		rule := WappalyzerRule{Name: strings.TrimSpace(name)}
		if rule.Name == "" {
			continue
		}
		if len(technology.Cats) > 0 {
			rule.Category = document.Categories[fmt.Sprint(technology.Cats[0])].Name
		}
		for header, raw := range technology.Headers {
			for _, pattern := range wappalyzerPatterns(raw) {
				rule.Headers = append(rule.Headers, header+": "+pattern)
			}
		}
		rule.HTMLBody = wappalyzerPatterns(technology.HTML)
		rule.ScriptTags = wappalyzerPatterns(technology.Script)
		if len(rule.Headers)+len(rule.HTMLBody)+len(rule.ScriptTags) == 0 {
			continue
		}
		if err := validateWappalyzerRule(rule); err != nil {
			return nil, fmt.Errorf("technology %q: %w", rule.Name, err)
		}
		rules = append(rules, rule)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("no usable technology rules found")
	}
	return rules, nil
}

func wappalyzerPatterns(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{stripWappalyzerMetadata(one)}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		patterns := make([]string, 0, len(many))
		for _, value := range many {
			patterns = append(patterns, stripWappalyzerMetadata(value))
		}
		return patterns
	}
	return nil
}

func stripWappalyzerMetadata(pattern string) string {
	pattern, _, _ = strings.Cut(pattern, "\\;")
	return strings.TrimSpace(pattern)
}

func validateWappalyzerRule(rule WappalyzerRule) error {
	for _, pattern := range append(append([]string{}, rule.Headers...), append(rule.HTMLBody, rule.ScriptTags...)...) {
		if len(pattern) == 0 || len(pattern) > maxWappalyzerPattern {
			return fmt.Errorf("pattern must be between 1 and %d bytes", maxWappalyzerPattern)
		}
		if _, err := regexp.Compile("(?i)" + pattern); err != nil {
			return fmt.Errorf("invalid regular expression: %w", err)
		}
	}
	return nil
}

func (w *WappalyzerDetector) Detect(ctx context.Context, scanID, url, headers, body string) []models.Asset {
	var detected []models.Asset
	lowerHeaders := strings.ToLower(headers)
	lowerBody := strings.ToLower(body)

	for _, rule := range w.rules {
		matched := false
		for _, h := range rule.Headers {
			if wappalyzerMatches(h, lowerHeaders) {
				matched = true
				break
			}
		}
		if !matched {
			for _, b := range rule.HTMLBody {
				if wappalyzerMatches(b, lowerBody) {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, s := range rule.ScriptTags {
				if wappalyzerMatches(s, lowerBody) {
					matched = true
					break
				}
			}
		}

		if matched {
			metadata := fmt.Sprintf("technology=%s;category=%s;source=wappalyzer_rule_engine", rule.Name, rule.Category)
			asset := models.Asset{
				ScanID:   scanID,
				Type:     "wappalyzer_technology",
				Value:    rule.Name,
				Parent:   url,
				Metadata: metadata,
			}
			detected = append(detected, asset)
			_ = w.db.AddAsset(ctx, asset)
		}
	}

	return detected
}

func wappalyzerMatches(pattern, value string) bool {
	compiled, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		// Built-in rules are deliberately simple literals. A malformed external
		// rule is rejected while loading, so this is only a defensive fallback.
		return strings.Contains(strings.ToLower(value), strings.ToLower(pattern))
	}
	return compiled.MatchString(value)
}

// -----------------------------------------------------------------------------
// CDN / WAF and load-balancer fingerprinting
// -----------------------------------------------------------------------------

// InfraSignature is a passive edge-infrastructure observation derived only from
// response headers and cookies already returned by the in-scope target.
type InfraSignature struct {
	Provider string `json:"provider"`
	Category string `json:"category"`
	Evidence string `json:"evidence"`
}

// infraHeaderRule matches a single response header. An empty contains value
// means the header's mere presence is the signature.
type infraHeaderRule struct {
	provider string
	category string
	header   string
	contains string
}

var infraHeaderRules = []infraHeaderRule{
	{"Cloudflare", "CDN / WAF", "CF-Ray", ""},
	{"Cloudflare", "CDN / WAF", "CF-Cache-Status", ""},
	{"Cloudflare", "CDN / WAF", "Server", "cloudflare"},
	{"Cloudflare", "CDN / WAF", "CDN-Loop", "cloudflare"},
	{"Akamai", "CDN / WAF", "X-Akamai-Transformed", ""},
	{"Akamai", "CDN / WAF", "X-Akamai-Request-ID", ""},
	{"Akamai", "CDN / WAF", "Server", "akamaighost"},
	{"Fastly", "CDN / WAF", "X-Fastly-Request-ID", ""},
	{"Fastly", "CDN / WAF", "Fastly-Debug-Digest", ""},
	{"Fastly", "CDN / WAF", "X-Served-By", "cache-"},
	{"Fastly", "CDN / WAF", "Via", "fastly"},
	{"AWS CloudFront", "CDN / WAF", "X-Amz-Cf-Id", ""},
	{"AWS CloudFront", "CDN / WAF", "X-Amz-Cf-Pop", ""},
	{"AWS CloudFront", "CDN / WAF", "Via", "cloudfront"},
	{"AWS CloudFront", "CDN / WAF", "Server", "cloudfront"},
	{"AWS ELB/ALB", "Load Balancer", "Server", "awselb/"},
	{"AWS ELB/ALB", "Load Balancer", "X-Amzn-Trace-Id", ""},
	{"F5 BIG-IP", "Load Balancer", "Server", "big-ip"},
	{"HAProxy", "Load Balancer", "Server", "haproxy"},
	{"Sucuri", "CDN / WAF", "X-Sucuri-ID", ""},
	{"Imperva Incapsula", "CDN / WAF", "X-Iinfo", ""},
	{"Imperva Incapsula", "CDN / WAF", "Server", "incap"},
	{"Azure Front Door", "CDN / WAF", "X-Azure-Ref", ""},
	{"Azure Front Door", "CDN / WAF", "X-Fd-HealthProbe", ""},
	{"Google Cloud CDN", "CDN / WAF", "Server", "gws"},
	{"Bunny CDN", "CDN / WAF", "Server", "bunnycdn"},
}

type infraCookieRule struct {
	provider string
	category string
	prefix   string
}

var infraCookieRules = []infraCookieRule{
	{"F5 BIG-IP", "Load Balancer", "BIGipServer"},
	{"AWS ELB/ALB", "Load Balancer", "AWSALB"},
	{"AWS ELB/ALB", "Load Balancer", "AWSELB"},
	{"Cloudflare", "CDN / WAF", "cf_clearance"},
	{"Cloudflare", "CDN / WAF", "__cfduid"},
	{"Imperva Incapsula", "CDN / WAF", "visid_incap"},
	{"Imperva Incapsula", "CDN / WAF", "incap_ses"},
	{"Akamai", "CDN / WAF", "ak_bmsc"},
	{"HAProxy", "Load Balancer", "SERVERID"},
}

// FingerprintInfrastructure returns deduplicated CDN/WAF/LB signatures observed
// in a single response. It performs no additional requests.
func FingerprintInfrastructure(headers http.Header, cookies []*http.Cookie) []InfraSignature {
	seen := make(map[string]bool)
	var signatures []InfraSignature
	add := func(provider, category, evidence string) {
		key := provider + "|" + evidence
		if provider == "" || seen[key] {
			return
		}
		seen[key] = true
		signatures = append(signatures, InfraSignature{Provider: provider, Category: category, Evidence: evidence})
	}

	for _, rule := range infraHeaderRules {
		value := headers.Get(rule.header)
		if value == "" {
			continue
		}
		if rule.contains != "" && !strings.Contains(strings.ToLower(value), rule.contains) {
			continue
		}
		add(rule.provider, rule.category, fmt.Sprintf("header=%s", rule.header))
	}

	for _, cookie := range cookies {
		for _, rule := range infraCookieRules {
			if strings.HasPrefix(cookie.Name, rule.prefix) {
				add(rule.provider, rule.category, "cookie="+cookie.Name)
			}
		}
		// F5 BIG-IP cookies encode the selected pool member's IP and port, which
		// discloses internal load-balancer topology.
		if ip, port, ok := decodeF5BigIPCookie(cookie); ok {
			add("F5 BIG-IP", "Load Balancer", fmt.Sprintf("cookie=%s;member=%s:%d", cookie.Name, ip, port))
		}
	}
	return signatures
}

// decodeF5BigIPCookie decodes an F5 BIG-IP persistence cookie such as
// BIGipServerpool_web=1677787402.36895.0000 into the backend member IP and port.
func decodeF5BigIPCookie(cookie *http.Cookie) (string, int, bool) {
	if cookie == nil || !strings.HasPrefix(cookie.Name, "BIGipServer") {
		return "", 0, false
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) < 2 {
		return "", 0, false
	}
	encodedIP, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil || encodedIP == 0 {
		return "", 0, false
	}
	encodedPort, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return "", 0, false
	}
	ip := fmt.Sprintf("%d.%d.%d.%d", encodedIP&0xff, (encodedIP>>8)&0xff, (encodedIP>>16)&0xff, (encodedIP>>24)&0xff)
	port := int(((encodedPort & 0xff) << 8) | ((encodedPort >> 8) & 0xff))
	if port == 0 {
		return "", 0, false
	}
	return ip, port, true
}

// recordInfrastructureFingerprint persists CDN/WAF/LB findings discovered in an
// already-fetched response.
func (h *HTTP) recordInfrastructureFingerprint(ctx context.Context, scanID, target string, resp *http.Response) {
	for _, signature := range FingerprintInfrastructure(resp.Header, resp.Cookies()) {
		metadata := fmt.Sprintf("provider=%s;category=%s;%s;verification=observed", signature.Provider, signature.Category, signature.Evidence)
		_ = h.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "edge_infrastructure", Value: signature.Provider, Parent: target, Metadata: metadata})
		if strings.HasPrefix(signature.Evidence, "cookie=BIGipServer") || strings.Contains(signature.Evidence, "member=") {
			_ = h.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: "info", Confidence: "medium", Verification: "observed", Asset: target, Title: "Load balancer topology disclosed by persistence cookie", Evidence: metadata, Remediation: "Consider disabling or renaming informative persistence cookies and terminating them at the edge."})
		}
	}
}
