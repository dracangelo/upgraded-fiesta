package modules

import (
	"net/http"
	"testing"
)

func TestFingerprintInfrastructureDetectsCDNAndLB(t *testing.T) {
	headers := http.Header{}
	headers.Set("CF-Ray", "1234567890abcdef")
	headers.Set("Server", "cloudflare")
	headers.Set("X-Amzn-Trace-Id", "Root=1-abc")
	cookies := []*http.Cookie{
		{Name: "BIGipServerpool_web", Value: "1677787402.36895.0000"},
		{Name: "AWSALB", Value: "abc"},
	}
	signatures := FingerprintInfrastructure(headers, cookies)
	providers := map[string]bool{}
	for _, signature := range signatures {
		providers[signature.Provider] = true
	}
	for _, want := range []string{"Cloudflare", "AWS ELB/ALB", "F5 BIG-IP"} {
		if !providers[want] {
			t.Fatalf("expected %s to be detected, got %#v", want, signatures)
		}
	}
}

func TestDecodeF5BigIPCookie(t *testing.T) {
	cookie := &http.Cookie{Name: "BIGipServerpool_web", Value: "1677787402.36895.0000"}
	ip, port, ok := decodeF5BigIPCookie(cookie)
	if !ok || ip != "10.1.1.100" || port != 8080 {
		t.Fatalf("expected 10.1.1.100:8080, got %s:%d (ok=%t)", ip, port, ok)
	}

	if _, _, ok := decodeF5BigIPCookie(&http.Cookie{Name: "not_a_pool_cookie", Value: "1.2.3"}); ok {
		t.Fatal("non-BIG-IP cookies must not decode")
	}
	if _, _, ok := decodeF5BigIPCookie(&http.Cookie{Name: "BIGipServer", Value: "garbage"}); ok {
		t.Fatal("malformed BIG-IP cookies must not decode")
	}
}
