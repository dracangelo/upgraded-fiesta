package modules

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"enumscan/internal/models"
)

// discoverDNSAuthorityRecords uses the operator host's configured resolver to
// obtain record types not exposed by the Go standard resolver. It issues only
// SOA and CAA questions for the in-scope domain being enumerated.
func (d Discovery) discoverDNSAuthorityRecords(ctx context.Context, scanID, domain string) {
	resolver, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(resolver.Servers) == 0 {
		return
	}
	server := net.JoinHostPort(resolver.Servers[0], resolver.Port)
	for _, questionType := range []uint16{dns.TypeSOA, dns.TypeCAA} {
		answers, err := lookupDNSAnswers(ctx, server, domain, questionType)
		if err != nil {
			continue
		}
		for _, answer := range answers {
			switch record := answer.(type) {
			case *dns.SOA:
				metadata := fmt.Sprintf("mname=%s;rname=%s;serial=%d;refresh=%d;retry=%d;expire=%d;minimum=%d;source=resolver", strings.TrimSuffix(record.Ns, "."), strings.TrimSuffix(record.Mbox, "."), record.Serial, record.Refresh, record.Retry, record.Expire, record.Minttl)
				_ = d.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "dns_soa", Value: strings.TrimSuffix(record.Ns, "."), Parent: domain, Metadata: metadata})
			case *dns.CAA:
				metadata := fmt.Sprintf("flags=%d;tag=%s;source=resolver", record.Flag, record.Tag)
				_ = d.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "dns_caa", Value: record.Value, Parent: domain, Metadata: metadata})
			}
		}
	}
}

func lookupDNSAnswers(ctx context.Context, server, domain string, questionType uint16) ([]dns.RR, error) {
	response, err := lookupDNSMessage(ctx, server, domain, questionType, false)
	if err != nil {
		return nil, err
	}
	if response.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS response code %s", dns.RcodeToString[response.Rcode])
	}
	return response.Answer, nil
}

// lookupDNSMessage makes a resolver query with optional DNSSEC OK signalling.
// It deliberately uses the operator's configured resolver rather than
// contacting authoritative servers discovered during a scan.
func lookupDNSMessage(ctx context.Context, server, domain string, questionType uint16, dnssecOK bool) (*dns.Msg, error) {
	message := new(dns.Msg)
	message.SetQuestion(dns.Fqdn(domain), questionType)
	if dnssecOK {
		message.SetEdns0(1232, true)
	}
	client := &dns.Client{Timeout: 3 * time.Second}
	response, _, err := client.ExchangeContext(ctx, message, server)
	if err != nil {
		return nil, err
	}
	return response, nil
}

func resolverServer() (string, error) {
	resolver, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(resolver.Servers) == 0 {
		return "", fmt.Errorf("configured DNS resolver unavailable")
	}
	return net.JoinHostPort(resolver.Servers[0], resolver.Port), nil
}

// discoverDNSSEC records resolver-visible DNSSEC state and verifies RRSIGs
// against DNSKEYs returned for the zone. This is signature validation, not a
// substitute for a full recursive resolver's DS trust-chain validation.
func (d Discovery) discoverDNSSEC(ctx context.Context, scanID, domain string) {
	server, err := resolverServer()
	if err != nil {
		return
	}
	response, err := lookupDNSMessage(ctx, server, domain, dns.TypeDNSKEY, true)
	if err != nil {
		return
	}
	keys := dnskeys(response.Answer)
	if len(keys) == 0 {
		_ = d.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: "low", Confidence: "high", Verification: "observed", Asset: domain, Title: "DNSSEC DNSKEY record not observed", Evidence: "The configured resolver returned no DNSKEY records for the zone.", Remediation: "Evaluate whether DNSSEC signing is appropriate for this zone."})
		return
	}
	verified := verifyRRSIGs(response.Answer, keys)
	metadata := fmt.Sprintf("dnskeys=%d;rrsigs_verified=%d;authenticated_data=%t", len(keys), verified, response.AuthenticatedData)
	_ = d.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "dnssec_zone", Value: strings.TrimSuffix(domain, "."), Parent: domain, Metadata: metadata})
	if verified == 0 {
		_ = d.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: "medium", Confidence: "medium", Verification: "observed", Asset: domain, Title: "DNSSEC signatures could not be verified", Evidence: metadata, Remediation: "Check DNSKEY/RRSIG publication and validate the DS chain with an authoritative DNSSEC validator."})
	}
}

func dnskeys(records []dns.RR) []*dns.DNSKEY {
	keys := make([]*dns.DNSKEY, 0)
	for _, record := range records {
		if key, ok := record.(*dns.DNSKEY); ok {
			keys = append(keys, key)
		}
	}
	return keys
}

func verifyRRSIGs(records []dns.RR, keys []*dns.DNSKEY) int {
	verified := 0
	for _, record := range records {
		sig, ok := record.(*dns.RRSIG)
		if !ok {
			continue
		}
		for _, covered := range records {
			if covered.Header().Rrtype != sig.TypeCovered {
				continue
			}
			for _, key := range keys {
				if key.KeyTag() == sig.KeyTag && sig.Verify(key, []dns.RR{covered}) == nil {
					verified++
					goto nextSignature
				}
			}
		}
	nextSignature:
	}
	return verified
}

// walkNSEC follows an NSEC chain exposed by the configured resolver. It is a
// bounded opt-in alternative when AXFR is unavailable; it never attempts AXFR
// and makes at most the configured number of in-zone record queries.
func (d Discovery) walkNSEC(ctx context.Context, scanID, domain string) {
	server, err := resolverServer()
	if err != nil {
		return
	}
	random := make([]byte, 6)
	if _, err := rand.Read(random); err != nil {
		return
	}
	start := hex.EncodeToString(random) + "." + strings.TrimSuffix(domain, ".")
	response, err := lookupDNSMessage(ctx, server, start, dns.TypeA, true)
	if err != nil {
		return
	}
	max := d.config.NSECWalkMaxRecords
	if max < 1 {
		max = 16
	}
	seen := make(map[string]bool)
	for _, nsec := range nsecRecords(response.Ns) {
		current := strings.TrimSuffix(strings.ToLower(nsec.Hdr.Name), ".")
		for count := 0; current != "" && !seen[current] && count < max; count++ {
			seen[current] = true
			_ = d.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "dns_nsec_name", Value: current, Parent: domain, Metadata: fmt.Sprintf("next=%s;source=nsec_walk", strings.TrimSuffix(nsec.NextDomain, "."))})
			next, queryErr := lookupDNSMessage(ctx, server, current, dns.TypeA, true)
			if queryErr != nil {
				break
			}
			chain := nsecRecords(append(next.Answer, next.Ns...))
			if len(chain) == 0 {
				break
			}
			nsec = chain[0]
			current = strings.TrimSuffix(strings.ToLower(nsec.Hdr.Name), ".")
		}
	}
}

func nsecRecords(records []dns.RR) []*dns.NSEC {
	var result []*dns.NSEC
	for _, record := range records {
		if nsec, ok := record.(*dns.NSEC); ok {
			result = append(result, nsec)
		}
	}
	return result
}

// walkNSEC3 follows an NSEC3 (hashed) denial-of-existence chain when a zone is
// signed with NSEC3 rather than NSEC. It is a separately gated, bounded
// alternative that never attempts AXFR and never contacts authoritative
// servers. Because NSEC3 owners are salted hashes, the walk recovers the chain
// structure and opt-out posture rather than underlying host names.
func (d Discovery) walkNSEC3(ctx context.Context, scanID, domain string) {
	server, err := resolverServer()
	if err != nil {
		return
	}
	zone := strings.TrimSuffix(strings.ToLower(domain), ".")

	random := make([]byte, 6)
	if _, err := rand.Read(random); err != nil {
		return
	}
	start := hex.EncodeToString(random) + "." + zone
	response, err := lookupDNSMessage(ctx, server, start, dns.TypeA, true)
	if err != nil {
		return
	}

	max := d.config.NSECWalkMaxRecords
	if max < 1 {
		max = 16
	}
	if max > 128 {
		max = 128
	}

	records := nsec3Records(append(response.Answer, response.Ns...))
	if len(records) == 0 {
		return
	}

	seen := make(map[string]bool)
	optOutObserved := false
	visited := 0
	for visited < max && len(records) > 0 {
		record := records[0]
		owner := strings.TrimSuffix(strings.ToLower(record.Hdr.Name), ".")
		if owner == "" || seen[owner] {
			break
		}
		seen[owner] = true
		visited++
		if record.Flags&0x01 != 0 {
			optOutObserved = true
		}
		metadata := fmt.Sprintf("next=%s;iterations=%d;salt=%s;opt_out=%t;source=nsec3_walk", strings.TrimSuffix(strings.ToLower(record.NextDomain), "."), record.Iterations, record.Salt, record.Flags&0x01 != 0)
		_ = d.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "dns_nsec3_hash", Value: owner, Parent: domain, Metadata: metadata})

		next := strings.TrimSuffix(strings.ToLower(record.NextDomain), ".")
		if next == "" {
			break
		}
		nextResponse, queryErr := lookupDNSMessage(ctx, server, next, dns.TypeA, true)
		if queryErr != nil {
			break
		}
		records = nsec3Records(append(nextResponse.Answer, nextResponse.Ns...))
	}

	if visited == 0 {
		return
	}
	summary := fmt.Sprintf("hashes_visited=%d;opt_out=%t;source=nsec3_walk;verification=observed", visited, optOutObserved)
	_ = d.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "dns_nsec3_chain", Value: zone, Parent: domain, Metadata: summary})
	if optOutObserved {
		_ = d.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: "info", Confidence: "medium", Verification: "observed", Asset: domain, Title: "DNSSEC NSEC3 opt-out range observed", Evidence: summary, Remediation: "Opt-out ranges intentionally leave unsigned delegations enumerable; confirm this matches the zone's signing policy."})
	} else {
		_ = d.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: "low", Confidence: "medium", Verification: "observed", Asset: domain, Title: "DNSSEC NSEC3 chain permits hashed-name enumeration", Evidence: summary, Remediation: "NSEC3 without opt-out allows offline enumeration of hashed names; evaluate NSEC3 white lies or a narrower zone design if name privacy is required."})
	}
}

func nsec3Records(records []dns.RR) []*dns.NSEC3 {
	var result []*dns.NSEC3
	for _, record := range records {
		if nsec3, ok := record.(*dns.NSEC3); ok {
			result = append(result, nsec3)
		}
	}
	return result
}
