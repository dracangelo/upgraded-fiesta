package modules

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"enumscan/internal/models"
	"enumscan/internal/scope"
)

func TestPassiveIntelReusesValidatedCachedResponse(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"results":[{"url":"https://example.test/found"}]}`)
	}))
	defer server.Close()

	t.Setenv("OTX_API_KEY", "test-key")
	db := tier4TestStore(t, "cache-scan-1")
	module := NewPassiveIntel(db, scope.New([]string{"example.test"}), models.PassiveIntelConfig{
		Enabled:         true,
		Sources:         []string{"otx"},
		CacheTTLSeconds: 300,
	})
	module.baseURL["otx"] = server.URL
	ctx := context.Background()

	if _, err := module.Handle(ctx, models.Event{ScanID: "cache-scan-1", Type: EventTarget, Target: "example.test"}); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected one provider request, got %d", hits.Load())
	}

	if err := db.StartScan(ctx, "cache-scan-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := module.Handle(ctx, models.Event{ScanID: "cache-scan-2", Type: EventTarget, Target: "example.test"}); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("cached provider response should avoid a second request, got %d", hits.Load())
	}
	assets, err := db.Assets(ctx, "cache-scan-2")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, asset := range assets {
		if asset.Type == "passive_source" && asset.Value == "otx" {
			found = true
		}
	}
	if !found {
		t.Fatalf("cached response must still be recorded as scan evidence, got %#v", assets)
	}
}

func TestLiveHistoricalHarvesterReadsCommonCrawlIndex(t *testing.T) {
	var server *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/collinfo.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"id":"CC-MAIN-TEST","cdx-api":"%s/cc-index"}]`, server.URL)
	})
	mux.HandleFunc("/cc-index", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"url":"https://example.test/legacy","status":"200"}`)
		fmt.Fprintln(w, `{"url":"https://outside.test/not-scoped","status":"200"}`)
	})
	server = httptest.NewServer(mux)
	defer server.Close()

	harvester := NewLiveHistoricalHarvester(nil, scope.New([]string{"example.test"}), models.DiscoveryConfig{
		EnableLiveHistoricalHarvest: true,
		MaxHistoricalURLsPerHost:    5,
	})
	harvester.client = server.Client()
	harvester.waybackBaseURL = server.URL + "/wayback"
	harvester.otxBaseURL = server.URL + "/otx"
	harvester.commonCrawlBaseURL = server.URL

	assets, err := harvester.Harvest(context.Background(), "common-crawl-scan", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].Value != "https://example.test/legacy" || !strings.Contains(assets[0].Metadata, "source=common_crawl") {
		t.Fatalf("unexpected Common Crawl harvest result: %#v", assets)
	}
}

func TestTier4FTPAnonymousWriteAudit(t *testing.T) {
	control, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()

	go func() {
		conn, err := control.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		writer := bufio.NewWriter(conn)
		var dataListener net.Listener
		defer func() {
			if dataListener != nil {
				_ = dataListener.Close()
			}
		}()
		fmt.Fprint(writer, "220 test FTP ready\r\n")
		_ = writer.Flush()
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			command := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(command, "USER"):
				fmt.Fprint(writer, "331 Password required\r\n")
			case strings.HasPrefix(command, "PASS"):
				fmt.Fprint(writer, "230 Logged in\r\n")
			case strings.HasPrefix(command, "FEAT"):
				fmt.Fprint(writer, "211-Features:\r\n UTF8\r\n211 End\r\n")
			case strings.HasPrefix(command, "PASV"):
				dataListener, err = net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return
				}
				port := dataListener.Addr().(*net.TCPAddr).Port
				fmt.Fprintf(writer, "227 Entering Passive Mode (127,0,0,1,%d,%d)\r\n", port/256, port%256)
			case strings.HasPrefix(command, "STOR"):
				fmt.Fprint(writer, "150 Ready for data\r\n")
				_ = writer.Flush()
				if dataListener != nil {
					dataConn, acceptErr := dataListener.Accept()
					if acceptErr == nil {
						_, _ = dataConn.Read(make([]byte, 16))
						_ = dataConn.Close()
					}
				}
				fmt.Fprint(writer, "226 Transfer complete\r\n")
			case strings.HasPrefix(command, "DELE"):
				fmt.Fprint(writer, "250 Deleted\r\n")
			case strings.HasPrefix(command, "QUIT"):
				fmt.Fprint(writer, "221 Bye\r\n")
				_ = writer.Flush()
				return
			default:
				fmt.Fprint(writer, "200 OK\r\n")
			}
			_ = writer.Flush()
		}
	}()

	db := tier4TestStore(t, "ftp-audit")
	runner := NewTier4FTPRunner(db, scope.New([]string{"127.0.0.1"}), models.ActiveTestingConfig{
		Enabled:               true,
		AllowedTechniques:     []string{"ftp_write_audit"},
		MaxRequestsPerHost:    5,
		MinimumRequestDelayMS: 50,
	})
	host, _, _ := net.SplitHostPort(control.Addr().String())

	done := make(chan struct{})
	go func() {
		runner.audit(context.Background(), models.Event{
			ScanID: "ftp-audit",
			Type:   EventPort,
			Target: control.Addr().String(),
		}, host)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("FTP audit did not complete against the local fixture")
	}

	if !tier4FindingsContain(t, db, "ftp-audit", "anonymous authentication") {
		t.Fatal("expected an anonymous authentication finding")
	}
	if !tier4FindingsContain(t, db, "ftp-audit", "anonymous write access") {
		t.Fatal("expected an anonymous write finding")
	}
	assets, err := db.Assets(context.Background(), "ftp-audit")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, asset := range assets {
		if asset.Type == "ftp_audit" && strings.Contains(asset.Metadata, "cleanup_deleted=true") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a cleaned-up FTP audit record, got %#v", assets)
	}
}
