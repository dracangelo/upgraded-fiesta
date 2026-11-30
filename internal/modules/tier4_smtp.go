package modules

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

var tier4SMTPUsername = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// Tier4SMTPRunner performs the explicitly authorized SMTP relay audit and, when
// usernames were already discovered in scope, a bounded VRFY enumeration. It
// never submits message data and never retries against another server.
type Tier4SMTPRunner struct {
	db      store.RuntimeStore
	gate    *tier4Gate
	timeout time.Duration
}

func NewTier4SMTPRunner(db store.RuntimeStore, guard scope.Guard, cfg models.ActiveTestingConfig) *Tier4SMTPRunner {
	return &Tier4SMTPRunner{db: db, gate: newTier4Gate(guard, cfg), timeout: 6 * time.Second}
}

func (r *Tier4SMTPRunner) Name() string { return "tier4_smtp_runner" }

func (r *Tier4SMTPRunner) Subscriptions() []string { return []string{EventPort} }

func (r *Tier4SMTPRunner) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	if evt.Type != EventPort || !r.gate.allows("smtp_relay_audit") {
		return nil, nil
	}
	host, port, err := net.SplitHostPort(evt.Target)
	if err != nil || !r.gate.inScope(host) {
		return nil, nil
	}
	switch port {
	case "25", "465", "587", "2525":
	default:
		return nil, nil
	}
	if !r.gate.claim("smtp:" + evt.Target) {
		return nil, nil
	}
	r.audit(ctx, evt, host, port)
	return nil, nil
}

// audit performs one bounded SMTP conversation against an already authorized
// and port-filtered target.
func (r *Tier4SMTPRunner) audit(ctx context.Context, evt models.Event, host, port string) {
	conn, err := r.dial(ctx, evt.Target, host, port)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))

	text := textproto.NewConn(conn)
	if _, _, err := text.ReadResponse(220); err != nil {
		return
	}
	if code, err := tier4SMTPCommand(text, "EHLO enumscan.invalid"); err != nil || code != 250 {
		return
	}

	if r.gate.acquire(ctx, host) {
		if code, err := tier4SMTPCommand(text, "MAIL FROM:<enumscan-probe@invalid>"); err == nil && code == 250 {
			rcptCode, rcptErr := tier4SMTPCommand(text, "RCPT TO:<enumscan-relay-probe@example.com>")
			if rcptErr == nil && (rcptCode == 250 || rcptCode == 251) {
				_ = r.db.AddFinding(ctx, models.Finding{
					ScanID:       evt.ScanID,
					Severity:     "high",
					Confidence:   "high",
					Verification: "verified",
					Asset:        evt.Target,
					Title:        "SMTP server accepted relay to an unrelated domain",
					Evidence:     fmt.Sprintf("probe=rcpt_foreign_domain;rcpt_code=%d;message_data_sent=false", rcptCode),
					Remediation:  "Require authentication for submission, restrict relay destinations to authorized domains, and reject unauthenticated foreign recipients.",
					CWE:          "CWE-441",
				})
			}
		}
	}

	if r.gate.acquire(ctx, host) {
		r.checkVRFY(ctx, evt, text, host)
	}

	_, _ = tier4SMTPCommand(text, "QUIT")
}

// tier4SMTPCommand writes one command and reads its single-line or multiline
// response. textproto.Cmd only returns a pipeline id, not the SMTP status code.
func tier4SMTPCommand(text *textproto.Conn, command string) (int, error) {
	if err := text.PrintfLine("%s", command); err != nil {
		return 0, err
	}
	code, _, err := text.ReadResponse(0)
	return code, err
}

func (r *Tier4SMTPRunner) dial(ctx context.Context, address, host, port string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: r.timeout}
	if port == "465" {
		return tls.DialWithDialer(dialer, "tcp", address, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	}
	return dialer.DialContext(ctx, "tcp", address)
}

// checkVRFY verifies at most five usernames that the scan already discovered
// through in-scope directory or service enumeration. No username list is
// guessed or fabricated.
func (r *Tier4SMTPRunner) checkVRFY(ctx context.Context, evt models.Event, text *textproto.Conn, host string) {
	usernames := r.discoveredUsernames(ctx, evt.ScanID, 5)
	accepted := make([]string, 0, len(usernames))
	for _, username := range usernames {
		if !r.gate.acquire(ctx, host) {
			break
		}
		code, err := tier4SMTPCommand(text, "VRFY "+username)
		if err == nil && code == 250 {
			accepted = append(accepted, username)
		}
	}
	if len(accepted) == 0 {
		return
	}
	_ = r.db.AddFinding(ctx, models.Finding{
		ScanID:       evt.ScanID,
		Severity:     "low",
		Confidence:   "medium",
		Verification: "observed",
		Asset:        evt.Target,
		Title:        "SMTP VRFY discloses valid mailbox names",
		Evidence:     fmt.Sprintf("verified_names=%s;probe=VRFY;source=discovered_usernames", strings.Join(accepted, ",")),
		Remediation:  "Disable VRFY and EXPN for unauthenticated clients and return a uniform response for unknown recipients.",
		CWE:          "CWE-200",
	})
}

func (r *Tier4SMTPRunner) discoveredUsernames(ctx context.Context, scanID string, limit int) []string {
	assets, err := r.db.Assets(ctx, scanID)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	usernames := make([]string, 0, limit)
	for _, asset := range assets {
		switch strings.ToLower(asset.Type) {
		case "ldap_user", "ad_user", "username", "user_account", "kerberos_spn_account":
		default:
			continue
		}
		value := strings.TrimSpace(asset.Value)
		if !tier4SMTPUsername.MatchString(value) || seen[value] {
			continue
		}
		seen[value] = true
		usernames = append(usernames, value)
		if len(usernames) >= limit {
			break
		}
	}
	return usernames
}
