package modules

import (
	"context"
	"fmt"
	"net"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

var tier4FTPPassiveReply = regexp.MustCompile(`\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)`)

// Tier4FTPRunner performs the explicitly authorized FTP audit: anonymous login
// detection and a single benign write test followed by immediate deletion. It
// never connects to a data address advertised by the server (preventing an FTP
// bounce) and never uploads real content.
type Tier4FTPRunner struct {
	db      store.RuntimeStore
	gate    *tier4Gate
	timeout time.Duration
}

func NewTier4FTPRunner(db store.RuntimeStore, guard scope.Guard, cfg models.ActiveTestingConfig) *Tier4FTPRunner {
	return &Tier4FTPRunner{db: db, gate: newTier4Gate(guard, cfg), timeout: 6 * time.Second}
}

func (r *Tier4FTPRunner) Name() string { return "tier4_ftp_runner" }

func (r *Tier4FTPRunner) Subscriptions() []string { return []string{EventPort} }

func (r *Tier4FTPRunner) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	if evt.Type != EventPort || !r.gate.allows("ftp_write_audit") {
		return nil, nil
	}
	host, port, err := net.SplitHostPort(evt.Target)
	if err != nil || !r.gate.inScope(host) {
		return nil, nil
	}
	if port != "21" && port != "2121" && !strings.EqualFold(evt.Data["service"], "ftp") {
		return nil, nil
	}
	if !r.gate.claim("ftp:"+evt.Target) || !r.gate.acquire(ctx, host) {
		return nil, nil
	}
	r.audit(ctx, evt, host)
	return nil, nil
}

func (r *Tier4FTPRunner) audit(ctx context.Context, evt models.Event, host string) {
	dialer := &net.Dialer{Timeout: r.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", evt.Target)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))

	text := textproto.NewConn(conn)
	if _, _, err := text.ReadResponse(220); err != nil {
		return
	}

	code, _, err := tier4FTPCommand(text, "USER anonymous")
	if err != nil {
		return
	}
	if code == 331 {
		code, _, err = tier4FTPCommand(text, "PASS anonymous@example.invalid")
	}
	anonymous := err == nil && (code == 230 || code == 202)
	if !anonymous {
		_, _, _ = tier4FTPCommand(text, "QUIT")
		return
	}

	_ = r.db.AddFinding(ctx, models.Finding{
		ScanID:       evt.ScanID,
		Severity:     "medium",
		Confidence:   "high",
		Verification: "verified",
		Asset:        evt.Target,
		Title:        "FTP server accepts anonymous authentication",
		Evidence:     fmt.Sprintf("probe=anonymous_login;response_code=%d;source=authorized_ftp_audit", code),
		Remediation:  "Disable anonymous FTP access or restrict it to an explicitly published read-only directory with no sensitive content.",
		CWE:          "CWE-284",
	})

	features := ""
	if featureCode, featureText, featureErr := tier4FTPCommand(text, "FEAT"); featureErr == nil && featureCode == 211 {
		features = cleanEvidence(featureText)
	}

	proofName := "enumscan-write-probe-" + tier4Token("") + ".txt"
	writeAttempted, writable, cleanupDeleted := false, false, false
	if dataAddress, ok := r.passiveAddress(text, host); ok {
		if storCode, _, storErr := tier4FTPCommand(text, "STOR "+proofName); storErr == nil && (storCode == 150 || storCode == 125) {
			writeAttempted = true
			if dataConn, dialErr := dialer.DialContext(ctx, "tcp", dataAddress); dialErr == nil {
				_ = dataConn.SetDeadline(time.Now().Add(r.timeout))
				_, _ = dataConn.Write([]byte("x"))
				_ = dataConn.Close()
				if completeCode, _, completeErr := text.ReadResponse(0); completeErr == nil && (completeCode == 226 || completeCode == 250) {
					writable = true
				}
			}
			if deleteCode, _, deleteErr := tier4FTPCommand(text, "DELE "+proofName); deleteErr == nil && deleteCode == 250 {
				cleanupDeleted = true
			}
		}
	}

	if writable {
		_ = r.db.AddFinding(ctx, models.Finding{
			ScanID:       evt.ScanID,
			Severity:     "high",
			Confidence:   "high",
			Verification: "verified",
			Asset:        evt.Target,
			Title:        "FTP anonymous write access permitted",
			Evidence:     fmt.Sprintf("anonymous=true;stor=accepted;probe_file=%s;cleanup_deleted=%t", proofName, cleanupDeleted),
			Remediation:  "Remove anonymous write permissions and require authenticated, least-privilege uploads with server-side content controls.",
			CWE:          "CWE-284",
		})
	}
	if writeAttempted && writable && !cleanupDeleted {
		_ = r.db.AddFinding(ctx, models.Finding{
			ScanID:       evt.ScanID,
			Severity:     "medium",
			Confidence:   "high",
			Verification: "observed",
			Asset:        evt.Target,
			Title:        "FTP write probe file could not be removed",
			Evidence:     fmt.Sprintf("probe_file=%s;delete_failed=true;source=authorized_ftp_audit", proofName),
			Remediation:  "Manually remove the named zero-content probe file and review FTP write/delete permissions.",
			CWE:          "CWE-284",
		})
	}

	_ = r.db.AddAsset(ctx, models.Asset{
		ScanID:   evt.ScanID,
		Type:     "ftp_audit",
		Value:    evt.Target,
		Parent:   evt.Target,
		Metadata: fmt.Sprintf("anonymous=true;writable=%t;write_probe=%t;cleanup_deleted=%t;features=%s;verification=observed", writable, writeAttempted, cleanupDeleted, features),
	})

	_, _, _ = tier4FTPCommand(text, "QUIT")
}

// passiveAddress asks for a passive data port and returns an address on the
// already-authorized control host. The server-advertised address is ignored so
// a malicious server cannot redirect the data channel elsewhere (FTP bounce).
func (r *Tier4FTPRunner) passiveAddress(text *textproto.Conn, host string) (string, bool) {
	code, message, err := tier4FTPCommand(text, "PASV")
	if err != nil || code != 227 {
		return "", false
	}
	match := tier4FTPPassiveReply.FindStringSubmatch(message)
	if len(match) != 7 {
		return "", false
	}
	high, errHigh := strconv.Atoi(match[5])
	low, errLow := strconv.Atoi(match[6])
	if errHigh != nil || errLow != nil {
		return "", false
	}
	port := high*256 + low
	if port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), true
}

// tier4FTPCommand writes one FTP command and reads its (possibly multi-line)
// reply. Lines and replies are bounded by the connection deadline set by the
// caller.
func tier4FTPCommand(text *textproto.Conn, command string) (int, string, error) {
	if err := text.PrintfLine("%s", command); err != nil {
		return 0, "", err
	}
	return text.ReadResponse(0)
}
