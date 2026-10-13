package modules

import (
	"net/http"
	"testing"
)

func TestAnalyzeCORSPermissiveCombinations(t *testing.T) {
	headers := http.Header{}
	headers.Set("Access-Control-Allow-Origin", "*")
	headers.Set("Access-Control-Allow-Credentials", "true")
	headers.Set("Access-Control-Allow-Methods", "GET, PUT")
	findings := analyzeCORS(headers)
	if len(findings) != 1 || findings[0].Severity != "high" {
		t.Fatalf("expected a high-severity credentialed wildcard finding, got %#v", findings)
	}
	if findings[0].Evidence == "" {
		t.Fatal("expected evidence to be populated")
	}

	wildcard := http.Header{}
	wildcard.Set("Access-Control-Allow-Origin", "*")
	if got := analyzeCORS(wildcard); len(got) != 1 || got[0].Severity != "low" {
		t.Fatalf("expected low-severity wildcard finding, got %#v", got)
	}

	null := http.Header{}
	null.Set("Access-Control-Allow-Origin", "null")
	if got := analyzeCORS(null); len(got) != 1 || got[0].Severity != "medium" {
		t.Fatalf("expected medium-severity null-origin finding, got %#v", got)
	}

	if got := analyzeCORS(http.Header{}); got != nil {
		t.Fatalf("expected no findings without CORS headers, got %#v", got)
	}
}

func TestClickjackingExposureRequiresBothProtections(t *testing.T) {
	exposed := http.Header{}
	if _, isExposed := clickjackingExposure(exposed); !isExposed {
		t.Fatal("expected exposure when neither protection is present")
	}

	withXFO := http.Header{}
	withXFO.Set("X-Frame-Options", "DENY")
	if _, isExposed := clickjackingExposure(withXFO); isExposed {
		t.Fatal("X-Frame-Options alone should suppress the exposure")
	}

	withCSP := http.Header{}
	withCSP.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	if _, isExposed := clickjackingExposure(withCSP); isExposed {
		t.Fatal("CSP frame-ancestors alone should suppress the exposure")
	}
}

func TestAnalyzeCookieAttributes(t *testing.T) {
	cookies := []*http.Cookie{
		{Name: "session", HttpOnly: false, Secure: false},
		{Name: "csrf", HttpOnly: true, Secure: false, SameSite: http.SameSiteNoneMode},
		{Name: "strict", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode},
	}
	findings := analyzeCookieAttributes(true, cookies)
	if len(findings) != 2 {
		t.Fatalf("expected two cookie findings, got %#v", findings)
	}
	// The session cookie is the more severe because it is not HttpOnly.
	if findings[0].Severity != "medium" {
		t.Fatalf("expected the non-HttpOnly cookie to be medium severity, got %q", findings[0].Severity)
	}
}
