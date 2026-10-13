package modules

import "testing"

func snmpTLV(tag byte, value []byte) []byte {
	out := []byte{tag, byte(len(value))}
	return append(out, value...)
}

func snmpGetResponse(varbindOID []byte, valueTag byte, value []byte) []byte {
	oid := snmpTLV(0x06, varbindOID)
	val := snmpTLV(valueTag, value)
	varbind := snmpTLV(0x30, append(oid, val...))
	varbindList := snmpTLV(0x30, varbind)
	pduBody := append(append(append(snmpTLV(0x02, []byte{0x01}), snmpTLV(0x02, []byte{0x00})...), snmpTLV(0x02, []byte{0x00})...), varbindList...)
	pdu := snmpTLV(0xa2, pduBody)
	msgBody := append(append(snmpTLV(0x02, []byte{0x01}), snmpTLV(0x04, []byte("public"))...), pdu...)
	return snmpTLV(0x30, msgBody)
}

func TestParseSNMPResponseDecodesOctetString(t *testing.T) {
	// sysDescr.0 == "Linux host"
	oid := []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	varbinds, err := parseSNMPResponse(snmpGetResponse(oid, 0x04, []byte("Linux host")))
	if err != nil {
		t.Fatalf("parseSNMPResponse: %v", err)
	}
	if len(varbinds) != 1 {
		t.Fatalf("expected one varbind, got %#v", varbinds)
	}
	if varbinds[0].OID != "1.3.6.1.2.1.1.1.0" || varbinds[0].Value != "Linux host" {
		t.Fatalf("unexpected varbind %#v", varbinds[0])
	}
}

func TestDecodeSNMPValues(t *testing.T) {
	if got := decodeSNMPValue(0x41, []byte{0x01, 0x00}); got != "256" {
		t.Fatalf("Counter32 decode got %q", got)
	}
	if got := decodeSNMPValue(0x02, []byte{0xff}); got != "-1" {
		t.Fatalf("negative INTEGER decode got %q", got)
	}
	if got := decodeSNMPValue(0x40, []byte{192, 0, 2, 1}); got != "192.0.2.1" {
		t.Fatalf("IPAddress decode got %q", got)
	}
}

func TestOIDHelpersAndEndOfMIB(t *testing.T) {
	oid, ok := oidToInts("1.3.6.1.2.1.1.1")
	if !ok || len(oid) != 8 || oid[0] != 1 || oid[7] != 1 {
		t.Fatalf("oidToInts returned %#v (ok=%t)", oid, ok)
	}
	if _, ok := oidToInts("1.3.x"); ok {
		t.Fatal("non-numeric OID must be rejected")
	}
	for _, tag := range []byte{0x80, 0x81, 0x82} {
		if !isSNMPEndOfMIB(tag) {
			t.Fatalf("tag 0x%02x should be end-of-MIB", tag)
		}
	}
	if isSNMPEndOfMIB(0x04) {
		t.Fatal("octet string must not be end-of-MIB")
	}
}

func TestWalkTargetsCoverRFC1213AndHostResources(t *testing.T) {
	haveInstalled := false
	haveProcess := false
	for _, target := range snmpWalkTargets {
		switch target.assetType {
		case "snmp_installed_software":
			haveInstalled = true
		case "snmp_running_process":
			haveProcess = true
		}
	}
	if !haveInstalled || !haveProcess {
		t.Fatal("expected HOST-RESOURCES-MIB software and process subtrees to be covered")
	}
}
