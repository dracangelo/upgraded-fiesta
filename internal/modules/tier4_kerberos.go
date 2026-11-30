package modules

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

// Tier4KerberosRunner performs the explicitly authorized Kerberos checks:
// bounded anonymous LDAP service-principal (SPN) discovery for Kerberoasting
// candidates, and an AS-REQ without preauthentication to identify AS-REP
// roastable accounts. No password, ticket, or key material is requested,
// stored, or logged.
type Tier4KerberosRunner struct {
	db      store.RuntimeStore
	gate    *tier4Gate
	timeout time.Duration
}

func NewTier4KerberosRunner(db store.RuntimeStore, guard scope.Guard, cfg models.ActiveTestingConfig) *Tier4KerberosRunner {
	return &Tier4KerberosRunner{db: db, gate: newTier4Gate(guard, cfg), timeout: 6 * time.Second}
}

func (r *Tier4KerberosRunner) Name() string { return "tier4_kerberos_runner" }

func (r *Tier4KerberosRunner) Subscriptions() []string { return []string{EventPort} }

func (r *Tier4KerberosRunner) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	if evt.Type != EventPort {
		return nil, nil
	}
	host, port, err := net.SplitHostPort(evt.Target)
	if err != nil || !r.gate.inScope(host) {
		return nil, nil
	}

	switch port {
	case "389", "636", "3268", "3269":
		if r.gate.allows("kerberos_roast_discovery") && r.gate.claim("kerberos-ldap:"+evt.Target) {
			r.discoverSPNs(ctx, evt, evt.Target, port)
		}
	case "88":
		if r.gate.claim("kerberos-asrep:" + evt.Target) {
			r.checkASREP(ctx, evt, evt.Data["realm"])
		}
	}
	return nil, nil
}

type tier4LDAPEntry struct {
	DN         string
	Attributes map[string][]string
}

func (e tier4LDAPEntry) first(attribute string) string {
	values := e.Attributes[strings.ToLower(attribute)]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// discoverSPNs performs an anonymous, subtree-scoped LDAP search for objects
// that publish a servicePrincipalName. It requires an observed naming context
// from earlier anonymous RootDSE enumeration and returns nothing when the
// directory refuses anonymous search.
func (r *Tier4KerberosRunner) discoverSPNs(ctx context.Context, evt models.Event, address, port string) {
	baseDN := r.namingContext(ctx, evt.ScanID)
	if baseDN == "" {
		return
	}
	if !r.gate.acquire(ctx, evt.Target) {
		return
	}
	conn, err := r.dialLDAP(ctx, address, port, evt.Target)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))

	if _, err := conn.Write(tier4LDAPBindRequest()); err != nil {
		return
	}
	buffer := make([]byte, 0, 8192)
	if _, err := r.readLDAPMessage(conn, &buffer, 4096); err != nil {
		return
	}
	if _, err := conn.Write(tier4LDAPSearchRequest(baseDN)); err != nil {
		return
	}

	entries := make([]tier4LDAPEntry, 0, 25)
	const maxEntries = 25
	for attempts := 0; attempts < 40 && len(entries) < maxEntries; attempts++ {
		message, err := r.readLDAPMessage(conn, &buffer, 65536)
		if err != nil {
			break
		}
		tag, body, ok := tier4LDAPOperation(message)
		if !ok {
			continue
		}
		if tag == 0x65 { // SearchResultDone
			break
		}
		if tag != 0x64 { // SearchResultEntry
			continue
		}
		if entry, ok := tier4ParseLDAPEntry(body); ok {
			entries = append(entries, entry)
		}
	}
	if len(entries) == 0 {
		return
	}

	spnAccounts := 0
	preauthDisabled := make([]string, 0, 5)
	for _, entry := range entries {
		account := entry.first("sAMAccountName")
		if account == "" {
			account = entry.DN
		}
		spns := entry.Attributes["serviceprincipalname"]
		if len(spns) > 0 {
			spnAccounts++
			_ = r.db.AddAsset(ctx, models.Asset{
				ScanID:   evt.ScanID,
				Type:     "kerberos_spn_account",
				Value:    account,
				Parent:   evt.Target,
				Metadata: "spn=" + cleanEvidence(strings.Join(spns, ",")) + ";source=anonymous_ldap;verification=observed",
			})
		}
		if uac, err := strconv.Atoi(entry.first("userAccountControl")); err == nil && uac&0x400000 != 0 {
			preauthDisabled = append(preauthDisabled, account)
		}
	}

	if spnAccounts > 0 {
		_ = r.db.AddFinding(ctx, models.Finding{
			ScanID:       evt.ScanID,
			Severity:     "low",
			Confidence:   "medium",
			Verification: "observed",
			Asset:        evt.Target,
			Title:        "Service accounts publish SPNs (Kerberoasting candidates)",
			Evidence:     fmt.Sprintf("accounts=%d;source=anonymous_ldap;ticket_requested=false", spnAccounts),
			Remediation:  "Use managed service accounts or group-managed service accounts, rotate service-account passwords, and enforce AES encryption types.",
			CWE:          "CWE-522",
		})
	}
	if len(preauthDisabled) > 0 && r.gate.allows("kerberos_asrep") {
		_ = r.db.AddFinding(ctx, models.Finding{
			ScanID:       evt.ScanID,
			Severity:     "high",
			Confidence:   "high",
			Verification: "observed",
			Asset:        evt.Target,
			Title:        "Accounts are configured without Kerberos preauthentication",
			Evidence:     fmt.Sprintf("accounts=%s;attribute=userAccountControl;flag=0x400000", strings.Join(preauthDisabled, ",")),
			Remediation:  "Enable Kerberos preauthentication on affected accounts and rotate their passwords.",
			CWE:          "CWE-287",
		})
	}
}

func (r *Tier4KerberosRunner) dialLDAP(ctx context.Context, address, port, host string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: r.timeout}
	switch port {
	case "636", "3269":
		return tls.DialWithDialer(dialer, "tcp", address, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	default:
		return dialer.DialContext(ctx, "tcp", address)
	}
}

// namingContext returns an observed LDAP naming context for the scan. The
// runner never guesses a base DN.
func (r *Tier4KerberosRunner) namingContext(ctx context.Context, scanID string) string {
	assets, err := r.db.Assets(ctx, scanID)
	if err != nil {
		return ""
	}
	for _, asset := range assets {
		if strings.ToLower(asset.Type) != "ldap_naming_context" {
			continue
		}
		value := strings.TrimSpace(asset.Value)
		if value != "" {
			return value
		}
	}
	return ""
}

func (r *Tier4KerberosRunner) checkASREP(ctx context.Context, evt models.Event, hintRealm string) {
	if !r.gate.allows("kerberos_asrep") {
		return
	}
	realm, usernames := r.realmAndUsernames(ctx, evt.ScanID)
	if hintRealm != "" && realm == "" {
		realm = strings.ToUpper(strings.TrimSpace(hintRealm))
	}
	if realm == "" || len(usernames) == 0 {
		return
	}

	roastable := make([]string, 0, 3)
	for _, username := range usernames {
		if !r.gate.acquire(ctx, evt.Target) {
			break
		}
		reply, err := r.sendASREQ(ctx, evt.Target, realm, username)
		if err != nil {
			continue
		}
		if len(reply) == 0 || reply[0] != 0x6b { // KRB-AS-REP APPLICATION 11
			continue
		}
		roastable = append(roastable, username)
		_ = r.db.AddAsset(ctx, models.Asset{
			ScanID:   evt.ScanID,
			Type:     "kerberos_asrep_account",
			Value:    username,
			Parent:   evt.Target,
			Metadata: "realm=" + realm + ";source=authorized_asreq;verification=verified",
		})
	}
	if len(roastable) == 0 {
		return
	}
	_ = r.db.AddFinding(ctx, models.Finding{
		ScanID:       evt.ScanID,
		Severity:     "high",
		Confidence:   "high",
		Verification: "verified",
		Asset:        evt.Target,
		Title:        "AS-REP roastable accounts: KDC issued a reply without preauthentication",
		Evidence:     fmt.Sprintf("accounts=%s;realm=%s;response=AS-REP;ticket_recorded=false", strings.Join(roastable, ","), realm),
		Remediation:  "Enable Kerberos preauthentication on affected accounts, rotate their passwords twice, and monitor AS-REQ events without preauthentication.",
		CWE:          "CWE-287",
	})
}

// realmAndUsernames derives the realm from an observed LDAP naming context and
// collects only usernames the scan already discovered. Neither is guessed.
func (r *Tier4KerberosRunner) realmAndUsernames(ctx context.Context, scanID string) (string, []string) {
	assets, err := r.db.Assets(ctx, scanID)
	if err != nil {
		return "", nil
	}
	realm := ""
	seen := make(map[string]bool)
	usernames := make([]string, 0, 5)
	for _, asset := range assets {
		switch strings.ToLower(asset.Type) {
		case "ldap_naming_context":
			if realm == "" {
				if derived := tier4RealmFromDN(asset.Value); derived != "" {
					realm = derived
				}
			}
		case "kerberos_spn_account", "ldap_user", "ad_user", "user_account":
			value := strings.TrimSpace(asset.Value)
			if value == "" || seen[value] || !tier4SMTPUsername.MatchString(value) {
				continue
			}
			seen[value] = true
			usernames = append(usernames, value)
		}
	}
	sort.Strings(usernames)
	if len(usernames) > 5 {
		usernames = usernames[:5]
	}
	return realm, usernames
}

func tier4RealmFromDN(dn string) string {
	parts := strings.Split(dn, ",")
	labels := make([]string, 0, len(parts))
	for _, part := range parts {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "DC") {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		labels = append(labels, strings.ToUpper(value))
	}
	return strings.Join(labels, ".")
}

func (r *Tier4KerberosRunner) sendASREQ(ctx context.Context, target, realm, username string) ([]byte, error) {
	dialer := &net.Dialer{Timeout: r.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))

	payload := tier4ASREQ(realm, username, tier4Nonce())
	prefix := make([]byte, 4)
	binary.BigEndian.PutUint32(prefix, uint32(len(payload)))
	if _, err := conn.Write(append(prefix, payload...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, prefix); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(prefix)
	if length == 0 || length > 1<<20 {
		return nil, fmt.Errorf("unexpected KDC reply length")
	}
	reply := make([]byte, length)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	return reply, nil
}

func tier4Nonce() int {
	buffer := make([]byte, 4)
	_, _ = rand.Read(buffer)
	value := int(binary.BigEndian.Uint32(buffer) & 0x7fffffff)
	if value == 0 {
		return 1
	}
	return value
}

// --- minimal DER helpers -------------------------------------------------

func tier4BER(tag byte, content []byte) []byte {
	length := len(content)
	switch {
	case length < 0x80:
		out := make([]byte, 0, 2+length)
		out = append(out, tag, byte(length))
		return append(out, content...)
	case length <= 0xff:
		out := make([]byte, 0, 3+length)
		out = append(out, tag, 0x81, byte(length))
		return append(out, content...)
	default:
		out := make([]byte, 0, 4+length)
		out = append(out, tag, 0x82, byte(length>>8), byte(length))
		return append(out, content...)
	}
}

func tier4BERInt(value int) []byte {
	if value >= 0 && value < 0x80 {
		return tier4BER(0x02, []byte{byte(value)})
	}
	return tier4BER(0x02, []byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

func tier4Concat(parts ...[]byte) []byte {
	total := 0
	for _, part := range parts {
		total += len(part)
	}
	out := make([]byte, 0, total)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

// --- minimal LDAP client -------------------------------------------------

func tier4LDAPMessage(id int, operation []byte) []byte {
	return tier4BER(0x30, tier4Concat(tier4BERInt(id), operation))
}

func tier4LDAPBindRequest() []byte {
	content := tier4Concat(
		tier4BERInt(3),
		tier4BER(0x04, nil),
		tier4BER(0x80, nil),
	)
	return tier4LDAPMessage(1, tier4BER(0x60, content))
}

func tier4LDAPSearchRequest(baseDN string) []byte {
	attributes := [][]byte{
		tier4BER(0x04, []byte("sAMAccountName")),
		tier4BER(0x04, []byte("servicePrincipalName")),
		tier4BER(0x04, []byte("userAccountControl")),
	}
	content := tier4Concat(
		tier4BER(0x04, []byte(baseDN)),
		tier4BER(0x0a, []byte{2}),                      // subtree scope
		tier4BER(0x0a, []byte{0}),                      // dereference never
		tier4BER(0x02, []byte{25}),                     // size limit
		tier4BER(0x02, []byte{5}),                      // time limit seconds
		tier4BER(0x01, []byte{0}),                      // typesOnly false
		tier4BER(0x87, []byte("servicePrincipalName")), // present filter
		tier4BER(0x30, tier4Concat(attributes...)),
	)
	return tier4LDAPMessage(2, tier4BER(0x63, content))
}

func (r *Tier4KerberosRunner) readLDAPMessage(conn net.Conn, buffer *[]byte, limit int) ([]byte, error) {
	for {
		if length, ok := tier4BERMessageLength(*buffer); ok {
			message := make([]byte, length)
			copy(message, (*buffer)[:length])
			*buffer = (*buffer)[length:]
			return message, nil
		}
		if len(*buffer) > limit {
			return nil, fmt.Errorf("ldap response exceeded bound")
		}
		chunk := make([]byte, 8192)
		n, err := conn.Read(chunk)
		if n > 0 {
			*buffer = append(*buffer, chunk[:n]...)
		}
		if err != nil {
			return nil, err
		}
	}
}

func tier4BERMessageLength(data []byte) (int, bool) {
	if len(data) < 2 {
		return 0, false
	}
	length := int(data[1])
	header := 2
	if length&0x80 != 0 {
		count := length & 0x7f
		if count < 1 || count > 4 || len(data) < 2+count {
			return 0, false
		}
		length = 0
		for i := 0; i < count; i++ {
			length = length<<8 | int(data[2+i])
		}
		header = 2 + count
	}
	if len(data) < header+length {
		return 0, false
	}
	return header + length, true
}

func tier4LDAPOperation(message []byte) (byte, []byte, bool) {
	outer := &berReader{data: message}
	tag, body, err := outer.readTLV()
	if err != nil || tag != 0x30 {
		return 0, nil, false
	}
	inner := &berReader{data: body}
	if _, _, err := inner.readTLV(); err != nil { // message ID
		return 0, nil, false
	}
	opTag, opBody, opErr := inner.readTLV()
	if opErr != nil {
		return 0, nil, false
	}
	return opTag, opBody, true
}

func tier4ParseLDAPEntry(body []byte) (tier4LDAPEntry, bool) {
	entry := tier4LDAPEntry{Attributes: make(map[string][]string)}
	reader := &berReader{data: body}
	tag, dn, err := reader.readTLV()
	if err != nil || tag != 0x04 {
		return entry, false
	}
	entry.DN = string(dn)
	attrTag, attrBody, err := reader.readTLV()
	if err != nil || attrTag != 0x30 {
		return entry, false
	}
	attributes := &berReader{data: attrBody}
	for attributes.pos < len(attributes.data) {
		_, attributeBody, err := attributes.readTLV()
		if err != nil {
			break
		}
		attribute := &berReader{data: attributeBody}
		typeTag, typeBody, err := attribute.readTLV()
		if err != nil || typeTag != 0x04 {
			continue
		}
		valueTag, valueBody, err := attribute.readTLV()
		if err != nil || valueTag != 0x31 {
			continue
		}
		values := make([]string, 0, 2)
		valuesReader := &berReader{data: valueBody}
		for valuesReader.pos < len(valuesReader.data) {
			valueType, value, err := valuesReader.readTLV()
			if err != nil {
				break
			}
			if valueType == 0x04 {
				values = append(values, string(value))
			}
		}
		entry.Attributes[strings.ToLower(string(typeBody))] = values
	}
	return entry, true
}

// --- Kerberos AS-REQ -----------------------------------------------------

func tier4PrincipalName(nameType int, parts ...string) []byte {
	names := make([][]byte, 0, len(parts))
	for _, part := range parts {
		names = append(names, tier4BER(0x1b, []byte(part))) // KerberosString
	}
	content := tier4Concat(
		tier4BER(0xa0, tier4BERInt(nameType)),
		tier4BER(0xa1, tier4BER(0x30, tier4Concat(names...))),
	)
	return tier4BER(0x30, content)
}

// tier4ASREQ builds a minimal unauthenticated AS-REQ. It requests no
// preauthentication and no ticket beyond the KDC's own reply.
func tier4ASREQ(realm, username string, nonce int) []byte {
	body := tier4Concat(
		tier4BER(0xa0, tier4BER(0x03, []byte{0x00, 0x40, 0x00, 0x00, 0x00})), // forwardable
		tier4BER(0xa1, tier4PrincipalName(1, username)),
		tier4BER(0xa2, tier4BER(0x1b, []byte(realm))),
		tier4BER(0xa3, tier4PrincipalName(2, "krbtgt", realm)),
		tier4BER(0xa5, tier4BER(0x18, []byte("20301231235959Z"))),
		tier4BER(0xa7, tier4BERInt(nonce)),
		tier4BER(0xa8, tier4BER(0x30, tier4Concat(tier4BERInt(23), tier4BERInt(18)))),
	)
	return tier4BER(0x30, tier4Concat(
		tier4BER(0xa1, tier4BERInt(5)),  // pvno
		tier4BER(0xa2, tier4BERInt(10)), // msg-type AS-REQ
		tier4BER(0xa4, tier4BER(0x30, body)),
	))
}
