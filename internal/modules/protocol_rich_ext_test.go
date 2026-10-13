package modules

import "testing"

func TestBuildTNSVersionProbe(t *testing.T) {
	packet := buildTNSVersionProbe()
	if len(packet) < 16 {
		t.Fatalf("TNS probe too short: %d bytes", len(packet))
	}
	declared := int(packet[0])<<8 | int(packet[1])
	if declared != len(packet) {
		t.Fatalf("TNS header length %d does not match packet length %d", declared, len(packet))
	}
	if packet[4] != 0x01 {
		t.Fatalf("expected CONNECT packet type 0x01, got 0x%02x", packet[4])
	}
	if !containsBytes(packet, []byte("(COMMAND=version)")) {
		t.Fatal("expected the (COMMAND=version) descriptor in the TNS probe")
	}
}

func TestParseTNSResponseClassifiesPackets(t *testing.T) {
	accept := append(make([]byte, 8), []byte("Oracle Database 19c Version 19.3.0.0.0")...)
	accept[4] = 0x02
	kind, detail := parseTNSResponse(accept)
	if kind != "accept" || detail == "" {
		t.Fatalf("expected ACCEPT, got kind=%q detail=%q", kind, detail)
	}

	refuse := make([]byte, 12)
	refuse[4] = 0x04
	if kind, _ := parseTNSResponse(refuse); kind != "refuse" {
		t.Fatalf("expected REFUSE, got %q", kind)
	}
	if kind, _ := parseTNSResponse([]byte{0x00, 0x01}); kind != "" {
		t.Fatalf("short input must not classify, got %q", kind)
	}
}

func TestBuildAndParseTDSPrelogin(t *testing.T) {
	packet := buildTDSPreloginRequest()
	if packet[0] != 0x12 {
		t.Fatalf("expected TDS pre-login type 0x12, got 0x%02x", packet[0])
	}
	if int(packet[2])<<8|int(packet[3]) != len(packet) {
		t.Fatalf("TDS header length mismatch")
	}

	// Synthetic pre-login response: VERSION token at offset 10, length 6.
	payload := make([]byte, 16)
	payload[0] = 0x00
	payload[1], payload[2] = 0x00, 0x0a
	payload[3], payload[4] = 0x00, 0x06
	payload[5] = 0xff
	payload[10], payload[11] = 0x0f, 0x00
	payload[12], payload[13] = 0x08, 0xb0
	if version := parseTDSPreloginVersion(payload); version != "15.0.2224.0" {
		t.Fatalf("expected 15.0.2224.0, got %q", version)
	}
	if version := parseTDSPreloginVersion([]byte{0x00, 0x01}); version != "" {
		t.Fatalf("short payload must not decode, got %q", version)
	}
}
