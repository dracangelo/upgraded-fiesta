package modules

import (
	"context"
	"strings"
	"sync"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
)

// tier4Gate centralizes the runtime checks shared by every Tier 4 runner:
// the separate active-testing authorization, per-technique allowlisting,
// target scope, a per-host request budget, and the configured pacing. A runner
// must call allows() and acquire() before generating any network traffic.
type tier4Gate struct {
	enabled     bool
	guard       scope.Guard
	techniques  map[string]bool
	maxRequests int
	delay       time.Duration

	mu       sync.Mutex
	requests map[string]int
	last     map[string]time.Time
	claimed  map[string]bool
}

func newTier4Gate(guard scope.Guard, cfg models.ActiveTestingConfig) *tier4Gate {
	techniques := make(map[string]bool, len(cfg.AllowedTechniques))
	for _, technique := range cfg.AllowedTechniques {
		techniques[strings.ToLower(strings.TrimSpace(technique))] = true
	}
	maxRequests := cfg.MaxRequestsPerHost
	if maxRequests < 1 {
		maxRequests = 25
	}
	return &tier4Gate{
		enabled:     cfg.Enabled,
		guard:       guard,
		techniques:  techniques,
		maxRequests: maxRequests,
		delay:       time.Duration(cfg.MinimumRequestDelayMS) * time.Millisecond,
		requests:    make(map[string]int),
		last:        make(map[string]time.Time),
		claimed:     make(map[string]bool),
	}
}

// allows reports whether the technique is explicitly named by the separate
// active-testing authorization.
func (g *tier4Gate) allows(technique string) bool {
	if g == nil || !g.enabled {
		return false
	}
	return g.techniques[strings.ToLower(strings.TrimSpace(technique))]
}

// inScope re-checks the target against the written scope. Active testing never
// broadens scope.allowed_targets.
func (g *tier4Gate) inScope(host string) bool {
	return g != nil && g.enabled && host != "" && g.guard.Allowed(host)
}

// claim deduplicates one technique/target pair so repeated discovery events do
// not multiply intrusive probes.
func (g *tier4Gate) claim(key string) bool {
	if g == nil || !g.enabled {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.claimed[key] {
		return false
	}
	g.claimed[key] = true
	return true
}

// acquire enforces the per-host request ceiling and minimum delay. It returns
// false when the budget is exhausted, the context is done, or pacing is
// interrupted.
func (g *tier4Gate) acquire(ctx context.Context, host string) bool {
	if g == nil || !g.enabled {
		return false
	}
	g.mu.Lock()
	used := g.requests[host]
	last := g.last[host]
	g.mu.Unlock()
	if used >= g.maxRequests {
		return false
	}
	if wait := g.delay - time.Since(last); wait > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
	g.mu.Lock()
	g.requests[host]++
	g.last[host] = time.Now()
	g.mu.Unlock()
	return true
}

// requestsFor exposes the number of probes already issued to a host. It is used
// by focused tests that assert the request ceiling is honored.
func (g *tier4Gate) requestsFor(host string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.requests[host]
}
