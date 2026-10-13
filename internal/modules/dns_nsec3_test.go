package modules

import (
	"testing"

	"github.com/miekg/dns"
)

func TestNSEC3RecordsFiltering(t *testing.T) {
	records := []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeA}},
		&dns.NSEC3{
			Hdr:        dns.RR_Header{Name: "abc.example.test.", Rrtype: dns.TypeNSEC3},
			Hash:       dns.SHA1,
			Flags:      0x01,
			Iterations: 10,
			Salt:       "AABBCC",
			NextDomain: "def.example.test.",
		},
	}
	got := nsec3Records(records)
	if len(got) != 1 || got[0].Hdr.Name != "abc.example.test." {
		t.Fatalf("expected a single NSEC3 record, got %#v", got)
	}
	if got[0].Flags&0x01 == 0 {
		t.Fatal("expected the opt-out flag to be preserved")
	}
}

func TestDetectMFAIndicators(t *testing.T) {
	body := "<p>Enter the one-time code from your authenticator app or use a security key.</p>"
	indicators := detectMFAIndicators(body)
	want := map[string]bool{"authenticator_app": false, "one_time_code": false, "webauthn": false}
	for _, indicator := range indicators {
		if _, ok := want[indicator]; ok {
			want[indicator] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Fatalf("expected %s indicator, got %#v", name, indicators)
		}
	}
	if got := detectMFAIndicators("just a marketing page"); len(got) != 0 {
		t.Fatalf("expected no indicators, got %#v", got)
	}
}
