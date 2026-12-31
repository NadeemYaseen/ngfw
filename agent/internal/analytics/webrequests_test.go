package analytics

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/chtest"
)

// TestWebRequestsIntegration runs the queries against GENCORE_CH_URL, with the web_requests
// table of migration 021 (it recreates the table).
func TestWebRequestsIntegration(t *testing.T) {
	u := os.Getenv("GENCORE_CH_URL")
	if u == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, u)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ddl, err := os.ReadFile("../../../central/migrations/clickhouse/021_web_requests.sql")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format("2006-01-02 15:04:05.000")
	for _, q := range []string{
		"CREATE DATABASE IF NOT EXISTS gencore",
		"DROP TABLE IF EXISTS gencore.web_requests",
		string(ddl),
		`INSERT INTO gencore.web_requests (ts, device_id, client, client_port, server, server_port, sni, action, reason, category, method, url, status, bytes) VALUES
		 ('` + now + `', 'dev-w', toIPv6('10.0.1.20'), 51000, toIPv6('198.51.100.1'), 443, 'test.example', 'decrypt', '', '', '', '', 0, 0),
		 ('` + now + `', 'dev-w', toIPv6('10.0.1.20'), 51000, toIPv6('198.51.100.1'), 443, 'test.example', 'decrypt', '', '', 'GET', 'https://test.example/a?q=1', 200, 2048),
		 ('` + now + `', 'dev-w', toIPv6('10.0.1.21'), 51001, toIPv6('198.51.100.2'), 443, 'mybank.test', 'bypass', 'bypass category', 'bank', '', '', 0, 0),
		 ('` + now + `', 'other', toIPv6('10.0.1.22'), 51002, toIPv6('198.51.100.3'), 443, 'x.test', 'decrypt', '', '', '', '', 0, 0)`,
	} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(u, "/")+"/", strings.NewReader(q))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("%s: %s", q[:30], res.Status)
		}
	}
	c, err := New(Config{URL: u, DeviceID: "dev-w"})
	if err != nil {
		t.Fatal(err)
	}
	w, err := c.WebRequests(ctx, "", "1h", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Recent) != 3 || len(w.Sites) != 2 || w.Sites[0].Key != "test.example" || w.Sites[0].Requests != 1 || w.Sites[0].Connections != 1 {
		t.Fatalf("summary %+v", w)
	}
	if len(w.Actions) != 2 || w.Clients[0].Key != "10.0.1.20" {
		t.Fatalf("actions %+v clients %+v", w.Actions, w.Clients)
	}
	var got *WebRequest
	for i := range w.Recent {
		if w.Recent[i].Method == "GET" {
			got = &w.Recent[i]
		}
	}
	if got == nil || got.URL != "https://test.example/a?q=1" || got.Status != 200 || got.Client != "10.0.1.20" || got.Server != "198.51.100.1" {
		t.Fatalf("request %+v", got)
	}
	// One client, a text match.
	w, err = c.WebRequests(ctx, "10.0.1.21", "1h", "bank", 10)
	if err != nil || len(w.Recent) != 1 || w.Recent[0].Category != "bank" || w.Recent[0].Reason != "bypass category" {
		t.Fatalf("filtered %+v %v", w, err)
	}
}
