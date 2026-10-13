package modules

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
	"enumscan/internal/store"
)

type KerberosADFingerprint struct {
	db    store.RuntimeStore
	guard scope.Guard
}

func NewKerberosADFingerprint(db store.RuntimeStore, guard scope.Guard) *KerberosADFingerprint {
	return &KerberosADFingerprint{db: db, guard: guard}
}

func (m *KerberosADFingerprint) Name() string {
	return "kerberos_ad_fingerprint"
}

func (m *KerberosADFingerprint) Subscriptions() []string {
	return []string{"port.open"}
}

func (m *KerberosADFingerprint) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	if !strings.HasSuffix(evt.Target, ":88") {
		return nil, nil
	}

	targetIP := eventHost(evt.Target)

	if !m.guard.Allowed(targetIP) {
		return nil, nil
	}

	conn, err := net.DialTimeout("tcp", evt.Target, 500*time.Millisecond)
	if err != nil {
		return nil, nil
	}
	_ = conn.Close()

	_ = m.db.AddAsset(ctx, models.Asset{
		ScanID:   evt.ScanID,
		Type:     "kerberos_service",
		Value:    evt.Target,
		Parent:   evt.Target,
		Metadata: "verification=observed;method=tcp_connect",
	})

	return []models.Event{{
		ScanID: evt.ScanID,
		Type:   "service.identified",
		Target: evt.Target,
		Data:   map[string]string{"service": "kerberos"},
	}}, nil
}

// SNMPWalkFingerprint performs a bounded, structured SNMP MIB walk over the
// classic RFC 1213 and HOST-RESOURCES-MIB (1.3.6.1.2.1.1 through
// 1.3.6.1.2.1.25) object identifiers. It never guesses default communities: a
// walk runs only for operator-supplied community strings.
type SNMPWalkFingerprint struct {
	db          store.RuntimeStore
	guard       scope.Guard
	communities []string
	enabled     bool
}

func NewSNMPWalkFingerprint(db store.RuntimeStore, guard scope.Guard) *SNMPWalkFingerprint {
	return &SNMPWalkFingerprint{db: db, guard: guard}
}

// NewSNMPWalkFingerprintWithConfig enables the structured walk when the operator
// has both opted in and supplied at least one community string.
func NewSNMPWalkFingerprintWithConfig(db store.RuntimeStore, guard scope.Guard, cfg models.SpecializedConfig) *SNMPWalkFingerprint {
	return &SNMPWalkFingerprint{db: db, guard: guard, communities: cfg.SNMPCommunities, enabled: cfg.EnableSNMPMIBWalk}
}

func (m *SNMPWalkFingerprint) Name() string {
	return "snmp_walk_fingerprint"
}

func (m *SNMPWalkFingerprint) Subscriptions() []string {
	return []string{EventPort}
}

const (
	snmpWalkMaxStepsPerSubtree = 64
	snmpWalkMaxValueLength     = 256
)

// snmpWalkTarget is one subtree of interest with the asset type used to record
// each discovered instance.
type snmpWalkTarget struct {
	label     string
	oid       string
	assetType string
}

var snmpWalkTargets = []snmpWalkTarget{
	{"sysDescr", "1.3.6.1.2.1.1.1", "snmp_system_description"},
	{"sysName", "1.3.6.1.2.1.1.5", "snmp_system_name"},
	{"sysLocation", "1.3.6.1.2.1.1.6", "snmp_system_location"},
	{"ifDescr", "1.3.6.1.2.1.2.2.1.2", "snmp_interface"},
	{"ifPhysAddress", "1.3.6.1.2.1.2.2.1.6", "snmp_interface_mac"},
	{"ipAddrTable", "1.3.6.1.2.1.4.20.1.1", "snmp_ip_address"},
	{"ipRouteDest", "1.3.6.1.2.1.4.21.1.1", "snmp_route_destination"},
	{"ipRouteNextHop", "1.3.6.1.2.1.4.21.1.7", "snmp_route_next_hop"},
	{"atPhysAddress", "1.3.6.1.2.1.4.22.1.2", "snmp_arp_entry"},
	{"hrSWRunName", "1.3.6.1.2.1.25.4.2.1.2", "snmp_running_process"},
	{"hrSWInstalledName", "1.3.6.1.2.1.25.6.3.1.2", "snmp_installed_software"},
	{"hrStorageDescr", "1.3.6.1.2.1.25.2.3.1.3", "snmp_storage"},
	{"hrDeviceDescr", "1.3.6.1.2.1.25.3.2.1.3", "snmp_device"},
}

func (m *SNMPWalkFingerprint) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	if !m.enabled || len(m.communities) == 0 {
		return nil, nil
	}
	host, portStr, err := net.SplitHostPort(evt.Target)
	if err != nil {
		return nil, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port != 161 {
		return nil, nil
	}
	if !m.guard.Allowed(host) {
		return nil, nil
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))
	for _, community := range m.communities {
		if m.walkCommunity(ctx, evt.ScanID, evt.Target, address, community) {
			break // one accepted community is sufficient
		}
	}
	return nil, nil
}

// walkCommunity walks every configured subtree over a single UDP conversation,
// recording observed instances. It returns true when the community was
// accepted by the agent.
func (m *SNMPWalkFingerprint) walkCommunity(ctx context.Context, scanID, target, address, community string) bool {
	conn, err := net.DialTimeout("udp", address, 1500*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()

	accepted := false
	recorded := 0
	for _, targetSubtree := range snmpWalkTargets {
		if err := ctx.Err(); err != nil {
			break
		}
		varbinds, err := walkSNMPSubtree(conn, community, targetSubtree.oid)
		if err != nil {
			if recorded == 0 {
				return false
			}
			break
		}
		if len(varbinds) > 0 {
			accepted = true
		}
		for _, varbind := range varbinds {
			if varbind.Value == "" {
				continue
			}
			metadata := fmt.Sprintf("oid=%s;index=%s;community_configured=true;source=snmp_mib_walk;verification=observed", varbind.OID, snmpIndex(targetSubtree.oid, varbind.OID))
			_ = m.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: targetSubtree.assetType, Value: varbind.Value, Parent: target, Metadata: metadata})
			recorded++
		}
	}

	if !accepted {
		return false
	}
	_ = m.db.AddAsset(ctx, models.Asset{ScanID: scanID, Type: "snmp_mib_walk", Value: address, Parent: target, Metadata: fmt.Sprintf("records=%d;subtrees=%d;verification=observed", recorded, len(snmpWalkTargets))})
	if isDefaultSNMPCommunity(community) {
		_ = m.db.AddFinding(ctx, models.Finding{ScanID: scanID, Severity: "high", Confidence: "high", Verification: "observed", Asset: target, Title: "Default SNMP community accepted for MIB walk", Evidence: fmt.Sprintf("records=%d;default_community=true", recorded), Remediation: "Replace the default SNMP community string and restrict UDP 161 access."})
	}
	return true
}

// walkSNMPSubtree issues bounded GetNext requests from baseOID until the walk
// leaves the subtree, hits endOfMibView, or reaches the step ceiling.
func walkSNMPSubtree(conn net.Conn, community, baseOID string) ([]snmpVarbind, error) {
	current, ok := oidToInts(baseOID)
	if !ok {
		return nil, fmt.Errorf("invalid base OID %q", baseOID)
	}
	var out []snmpVarbind
	for step := 0; step < snmpWalkMaxStepsPerSubtree; step++ {
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := conn.Write(buildSNMPGetNextPDU(community, current)); err != nil {
			return out, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return out, err
		}
		varbinds, err := parseSNMPResponse(buf[:n])
		if err != nil || len(varbinds) == 0 {
			return out, err
		}
		varbind := varbinds[0]
		if isSNMPEndOfMIB(varbind.Type) {
			return out, nil
		}
		if varbind.OID != baseOID && !strings.HasPrefix(varbind.OID, baseOID+".") {
			return out, nil // walked out of the requested subtree
		}
		out = append(out, varbind)
		nextOID, ok := oidToInts(varbind.OID)
		if !ok {
			return out, nil
		}
		current = nextOID
	}
	return out, nil
}

func snmpIndex(baseOID, fullOID string) string {
	return strings.TrimPrefix(strings.TrimPrefix(fullOID, baseOID), ".")
}

func oidToInts(oid string) ([]int, bool) {
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(oid), "."), ".")
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 {
			return nil, false
		}
		out = append(out, value)
	}
	return out, len(out) >= 2
}

// snmpVarbind is a single decoded SNMP object identifier and value.
type snmpVarbind struct {
	OID   string
	Type  byte
	Value string
}

// parseSNMPResponse decodes an SNMPv2c response PDU into its varbinds.
func parseSNMPResponse(data []byte) ([]snmpVarbind, error) {
	reader := &berReader{data: data}
	tag, body, err := reader.readTLV()
	if err != nil || tag != 0x30 {
		return nil, fmt.Errorf("invalid SNMP message")
	}
	inner := &berReader{data: body}
	if _, _, err := inner.readTLV(); err != nil { // version
		return nil, err
	}
	if _, _, err := inner.readTLV(); err != nil { // community
		return nil, err
	}
	pduTag, pduBody, err := inner.readTLV()
	if err != nil || pduTag != 0xa2 {
		return nil, fmt.Errorf("unexpected SNMP PDU tag")
	}
	pdu := &berReader{data: pduBody}
	for i := 0; i < 3; i++ { // request-id, error-status, error-index
		if _, _, err := pdu.readTLV(); err != nil {
			return nil, err
		}
	}
	_, varbindListBody, err := pdu.readTLV()
	if err != nil {
		return nil, err
	}
	list := &berReader{data: varbindListBody}
	var varbinds []snmpVarbind
	for list.pos < len(list.data) {
		_, varbindBody, err := list.readTLV()
		if err != nil {
			break
		}
		vb := &berReader{data: varbindBody}
		oidTag, oidBytes, err := vb.readTLV()
		if err != nil || oidTag != 0x06 {
			break
		}
		valueTag, valueBytes, err := vb.readTLV()
		if err != nil {
			break
		}
		varbinds = append(varbinds, snmpVarbind{OID: decodeOIDBytes(oidBytes), Type: valueTag, Value: decodeSNMPValue(valueTag, valueBytes)})
	}
	return varbinds, nil
}

type berReader struct {
	data []byte
	pos  int
}

func (r *berReader) readTLV() (byte, []byte, error) {
	if r.pos >= len(r.data) {
		return 0, nil, io.ErrUnexpectedEOF
	}
	tag := r.data[r.pos]
	r.pos++
	length, err := r.readLength()
	if err != nil {
		return 0, nil, err
	}
	if r.pos+length > len(r.data) {
		return 0, nil, io.ErrUnexpectedEOF
	}
	value := r.data[r.pos : r.pos+length]
	r.pos += length
	return tag, value, nil
}

func (r *berReader) readLength() (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.ErrUnexpectedEOF
	}
	first := r.data[r.pos]
	r.pos++
	if first < 0x80 {
		return int(first), nil
	}
	count := int(first & 0x7f)
	if count == 0 || count > 4 {
		return 0, fmt.Errorf("unsupported BER length")
	}
	length := 0
	for i := 0; i < count; i++ {
		if r.pos >= len(r.data) {
			return 0, io.ErrUnexpectedEOF
		}
		length = length<<8 | int(r.data[r.pos])
		r.pos++
	}
	return length, nil
}

func decodeOIDBytes(encoded []byte) string {
	if len(encoded) == 0 {
		return ""
	}
	parts := []string{strconv.Itoa(int(encoded[0]) / 40), strconv.Itoa(int(encoded[0]) % 40)}
	value := 0
	for _, octet := range encoded[1:] {
		value = value<<7 | int(octet&0x7f)
		if octet&0x80 == 0 {
			parts = append(parts, strconv.Itoa(value))
			value = 0
		}
	}
	return strings.Join(parts, ".")
}

func decodeSNMPValue(tag byte, value []byte) string {
	switch tag {
	case 0x02: // INTEGER
		return strconv.FormatInt(decodeSignedInt(value), 10)
	case 0x40: // IPAddress
		if len(value) == 4 {
			return fmt.Sprintf("%d.%d.%d.%d", value[0], value[1], value[2], value[3])
		}
	case 0x04: // OCTET STRING
		return truncateValue(cleanEvidence(string(value)))
	case 0x06: // OBJECT IDENTIFIER
		return decodeOIDBytes(value)
	case 0x41, 0x42, 0x43, 0x46: // Counter32, Gauge32, TimeTicks, Counter64
		return strconv.FormatUint(decodeUnsignedInt(value), 10)
	}
	return ""
}

func decodeSignedInt(value []byte) int64 {
	if len(value) == 0 {
		return 0
	}
	var out int64
	if value[0]&0x80 != 0 {
		out = -1
	}
	for _, octet := range value {
		out = out<<8 | int64(octet)
	}
	return out
}

func decodeUnsignedInt(value []byte) uint64 {
	var out uint64
	for _, octet := range value {
		out = out<<8 | uint64(octet)
	}
	return out
}

func truncateValue(value string) string {
	if len(value) > snmpWalkMaxValueLength {
		return value[:snmpWalkMaxValueLength]
	}
	return value
}

func isSNMPEndOfMIB(tag byte) bool {
	return tag == 0x80 || tag == 0x81 || tag == 0x82
}

type OSStackFingerprint struct {
	db    store.RuntimeStore
	guard scope.Guard
}

func NewOSStackFingerprint(db store.RuntimeStore, guard scope.Guard) *OSStackFingerprint {
	return &OSStackFingerprint{db: db, guard: guard}
}

func (m *OSStackFingerprint) Name() string {
	return "os_stack_fingerprint"
}

func (m *OSStackFingerprint) Subscriptions() []string {
	return []string{EventPort, EventPassiveTCPTraits}
}

func (m *OSStackFingerprint) Handle(ctx context.Context, evt models.Event) ([]models.Event, error) {
	targetIP, _, err := net.SplitHostPort(evt.Target)
	if err != nil {
		targetIP = evt.Target
	}

	if !m.guard.Allowed(targetIP) {
		return nil, nil
	}

	// TCP/IP traits come only from an operator-provided passive capture import.
	// The output is a broad heuristic label, never an asserted operating system.
	ttl, window, options := evt.Data["ttl"], evt.Data["tcp_window"], evt.Data["tcp_options"]
	if ttl == "" && window == "" && options == "" {
		return nil, nil
	}
	guess := passiveOSGuess(ttl, window, options)
	if guess == "" {
		return nil, nil
	}

	_ = m.db.AddAsset(ctx, models.Asset{
		ScanID:   evt.ScanID,
		Type:     "operating_system",
		Value:    guess,
		Parent:   targetIP,
		Metadata: fmt.Sprintf("verification=heuristic;ttl=%s;tcp_window=%s;tcp_options=%s", ttl, window, options),
	})

	return nil, nil
}

func passiveOSGuess(ttl, window, options string) string {
	value, err := strconv.Atoi(ttl)
	if err != nil || value < 1 || value > 255 {
		return ""
	}
	// TTL observations are altered by routing. Keep these broad families and
	// label them heuristic; no subnet/address-based inference is made.
	switch {
	case value <= 64:
		return "Unix-like network stack"
	case value <= 128:
		return "Windows-like network stack"
	default:
		return "network appliance or Unix-like stack"
	}
}
