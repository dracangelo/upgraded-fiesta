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
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

// Tier4DNSRunner performs the explicitly authorized DNS active checks: AXFR
// against in-scope authoritative servers, non-recursive cache inspection on the
// operator's configured resolver, and bounded DNSSEC denial-of-existence
// traversal. It never expands scope to a third-party server.
type Tier4DNSRunner struct {
	db         store.RuntimeStore
	gate       *tier4Gate
	server     string
	maxRecords int
}

func NewTier4DNSRunner(db store.RuntimeStore, guard scope.Guard, cfg models.ActiveTestingConfig) *Tier4DNSRunner {
	server, _ := resolverServer()
	return &Tier4DNSRunner{db: db, gate: newTier4Gate(guard, cfg), server: server, maxRecords: 64}
}

func (r *Tier4DNSRunner) Name() string { return "tier4_dns_runner" }

func (r *Tier4DNSRunner) Subscriptions() []string { return []string{EventTarget} }

func (r *Tier4DNSRunner) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	if evt.Type != EventTarget {
		return nil, nil
	}
	zone, ok := tier4DNSZoneName(evt.Target)
	if !ok || !r.gate.inScope(zone) {
		return nil, nil
	}
	if !r.gate.claim("dns:" + zone) {
		return nil, nil
	}
	if r.gate.allows("dns_axfr") {
		r.checkAXFR(ctx, evt.ScanID, zone)
	}
	if r.gate.allows("dns_cache_snoop") {
		r.checkCacheSnoop(ctx, evt.ScanID, zone)
	}
	if r.gate.allows("dnssec_zone_walk") {
		r.checkZoneWalk(ctx, evt.ScanID, zone)
	}
	return nil, nil
}

// tier4DNSZoneName accepts only a domain-shaped in-scope target. Addresses and
// URLs are handled by their own discovery paths.
func tier4DNSZoneName(target string) (string, bool) {
	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if zone == "" || net.ParseIP(zone) != nil {
		return "", false
	}
	if strings.ContainsAny(zone, ":/@ ") || !strings.Contains(zone, ".") {
		return "", false
	}
	return zone, true
}

func (r *Tier4DNSRunner) checkAXFR(ctx context.Context, scanID, zone string) {
	if r.server == "" {
		return
	}
	response, err := lookupDNSMessage(ctx, r.server, zone, dns.TypeNS, false)
	if err != nil {
		return
	}
	nameservers := make([]string, 0, 3)
	for _, record := range append(append([]dns.RR{}, response.Answer...), response.Ns...) {
		ns, ok := record.(*dns.NS)
		if !ok {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(ns.Ns, "."))
		if host != "" {
			nameservers = append(nameservers, host)
		}
	}
	if len(nameservers) == 0 {
		return
	}

	transfer := &dns.Transfer{DialTimeout: 4 * time.Second, ReadTimeout: 4 * time.Second}
	for index, nameserver := range nameservers {
		if index >= 3 {
			return
		}
		// An authoritative server is contacted only when the engagement scope
		// explicitly covers it; in-scope zone authorization alone is not treated
		// as authorization for an unrelated hosting provider.
		if !r.gate.inScope(nameserver) || !r.gate.acquire(ctx, nameserver) {
			continue
		}
		message := new(dns.Msg)
		message.SetAxfr(dns.Fqdn(zone))
		envelopes, err := transfer.In(message, net.JoinHostPort(nameserver, "53"))
		if err != nil {
			continue
		}
		names := make([]string, 0, 16)
		seen := make(map[string]bool)
		for envelope := range envelopes {
			if envelope.Error != nil {
				break
			}
			for _, record := range envelope.RR {
				name := strings.ToLower(strings.TrimSuffix(record.Header().Name, "."))
				if name == "" || seen[name] || len(names) >= r.maxRecords {
					continue
				}
				seen[name] = true
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			continue
		}
		for _, name := range names {
			_ = r.db.AddAsset(ctx, models.Asset{
				ScanID:   scanID,
				Type:     "dns_axfr_name",
				Value:    name,
				Parent:   zone,
				Metadata: "source=authorized_axfr;verification=observed",
			})
		}
		_ = r.db.AddFinding(ctx, models.Finding{
			ScanID:       scanID,
			Severity:     "high",
			Confidence:   "high",
			Verification: "verified",
			Asset:        zone,
			Title:        "DNS zone transfer (AXFR) permitted by an authoritative server",
			Evidence:     fmt.Sprintf("nameserver=%s;records=%d;source=authorized_axfr", nameserver, len(names)),
			Remediation:  "Restrict AXFR to explicitly authorized secondary servers by source address and TSIG, and verify the transfer policy at every authoritative server.",
			CWE:          "CWE-200",
		})
		return
	}
}

func (r *Tier4DNSRunner) checkCacheSnoop(ctx context.Context, scanID, zone string) {
	if r.server == "" {
		return
	}
	candidates := []string{zone, "www." + zone, "mail." + zone}
	cached := 0
	for index, name := range candidates {
		if index >= 3 || !r.gate.acquire(ctx, zone) {
			break
		}
		message := new(dns.Msg)
		message.SetQuestion(dns.Fqdn(name), dns.TypeA)
		// RecursionDesired=false asks the configured resolver to answer from
		// cache only; a cached answer reveals unrelated resolver cache state.
		message.RecursionDesired = false
		client := &dns.Client{Timeout: 3 * time.Second}
		response, _, err := client.ExchangeContext(ctx, message, r.server)
		if err != nil || response == nil {
			continue
		}
		if response.Rcode == dns.RcodeSuccess && len(response.Answer) > 0 {
			cached++
		}
	}
	if cached == 0 {
		return
	}
	_ = r.db.AddFinding(ctx, models.Finding{
		ScanID:       scanID,
		Severity:     "low",
		Confidence:   "medium",
		Verification: "observed",
		Asset:        zone,
		Title:        "DNS resolver answers non-recursive queries from cache",
		Evidence:     fmt.Sprintf("queries=%d;cached_answers=%d;source=operator_configured_resolver", len(candidates), cached),
		Remediation:  "Disable cache snooping by refusing non-recursive queries from untrusted clients on the recursive resolver.",
		CWE:          "CWE-200",
	})
}

func (r *Tier4DNSRunner) checkZoneWalk(ctx context.Context, scanID, zone string) {
	if r.server == "" {
		return
	}
	visited := r.walkNSEC(ctx, scanID, zone)
	optOut := false
	if visited == 0 {
		visited, optOut = r.walkNSEC3(ctx, scanID, zone)
	}
	if visited == 0 {
		return
	}
	evidence := fmt.Sprintf("records=%d;opt_out=%t;source=dnssec_zone_walk", visited, optOut)
	_ = r.db.AddFinding(ctx, models.Finding{
		ScanID:       scanID,
		Severity:     "low",
		Confidence:   "medium",
		Verification: "observed",
		Asset:        zone,
		Title:        "DNSSEC denial-of-existence chain traversal exposed zone names",
		Evidence:     evidence,
		Remediation:  "Consider NSEC3 with opt-out, minimal NSEC records, or a narrower public zone if name privacy is required.",
		CWE:          "CWE-200",
	})
}

func tier4RandomLabel() string {
	buffer := make([]byte, 6)
	if _, err := rand.Read(buffer); err != nil {
		return ""
	}
	return hex.EncodeToString(buffer)
}

func (r *Tier4DNSRunner) walkNSEC(ctx context.Context, scanID, zone string) int {
	label := tier4RandomLabel()
	if label == "" || !r.gate.acquire(ctx, zone) {
		return 0
	}
	response, err := lookupDNSMessage(ctx, r.server, label+"."+zone, dns.TypeA, true)
	if err != nil {
		return 0
	}
	visited := 0
	seen := make(map[string]bool)
	chain := nsecRecords(append(response.Answer, response.Ns...))
	for len(chain) > 0 && visited < r.maxRecords && visited < 64 {
		current := strings.ToLower(strings.TrimSuffix(chain[0].Hdr.Name, "."))
		if current == "" || seen[current] {
			break
		}
		seen[current] = true
		visited++
		_ = r.db.AddAsset(ctx, models.Asset{
			ScanID:   scanID,
			Type:     "dns_nsec_name",
			Value:    current,
			Parent:   zone,
			Metadata: fmt.Sprintf("next=%s;source=dnssec_zone_walk", strings.TrimSuffix(chain[0].NextDomain, ".")),
		})
		next := strings.ToLower(strings.TrimSuffix(chain[0].NextDomain, "."))
		if next == "" || !r.gate.acquire(ctx, zone) {
			break
		}
		nextResponse, queryErr := lookupDNSMessage(ctx, r.server, next, dns.TypeA, true)
		if queryErr != nil {
			break
		}
		chain = nsecRecords(append(nextResponse.Answer, nextResponse.Ns...))
	}
	return visited
}

func (r *Tier4DNSRunner) walkNSEC3(ctx context.Context, scanID, zone string) (int, bool) {
	label := tier4RandomLabel()
	if label == "" || !r.gate.acquire(ctx, zone) {
		return 0, false
	}
	response, err := lookupDNSMessage(ctx, r.server, label+"."+zone, dns.TypeA, true)
	if err != nil {
		return 0, false
	}
	visited := 0
	optOut := false
	seen := make(map[string]bool)
	chain := nsec3Records(append(response.Answer, response.Ns...))
	for len(chain) > 0 && visited < r.maxRecords && visited < 64 {
		record := chain[0]
		owner := strings.ToLower(strings.TrimSuffix(record.Hdr.Name, "."))
		if owner == "" || seen[owner] {
			break
		}
		seen[owner] = true
		visited++
		optOut = optOut || record.Flags&0x01 != 0
		_ = r.db.AddAsset(ctx, models.Asset{
			ScanID:   scanID,
			Type:     "dns_nsec3_hash",
			Value:    owner,
			Parent:   zone,
			Metadata: fmt.Sprintf("next=%s;iterations=%d;salt=%s;opt_out=%t;source=dnssec_zone_walk", strings.TrimSuffix(record.NextDomain, "."), record.Iterations, record.Salt, record.Flags&0x01 != 0),
		})
		next := strings.ToLower(strings.TrimSuffix(record.NextDomain, "."))
		if next == "" || !r.gate.acquire(ctx, zone) {
			break
		}
		nextResponse, queryErr := lookupDNSMessage(ctx, r.server, next, dns.TypeA, true)
		if queryErr != nil {
			break
		}
		chain = nsec3Records(append(nextResponse.Answer, nextResponse.Ns...))
	}
	return visited, optOut
}
