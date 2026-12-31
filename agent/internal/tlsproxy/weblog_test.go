package tlsproxy

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

// TestWebRow: the row has the columns of migration 021 in ClickHouse's JSONEachRow forms
// (IPv4 as mapped IPv6, the time without a zone).
func TestWebRow(t *testing.T) {
	r := Record{Time: time.Date(2026, 12, 29, 14, 30, 0, 0, time.UTC), Client: netip.MustParseAddrPort("10.0.1.20:51000"),
		Server: netip.MustParseAddrPort("198.51.100.1:443"), SNI: "test.example", Action: Decrypt, Method: "GET",
		URL: "https://test.example/inspected?q=1", Status: 200, Bytes: 2048}
	b, err := json.Marshal(RowOf(r, "dev-w"))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"ts":"2026-12-29 14:30:00.000","device_id":"dev-w","client":"::ffff:10.0.1.20","client_port":51000,"server":"::ffff:198.51.100.1","server_port":443,"sni":"test.example","action":"decrypt","reason":"","category":"","method":"GET","url":"https://test.example/inspected?q=1","status":200,"bytes":2048}`
	if string(b) != want {
		t.Fatalf("row\n%s\nwant\n%s", b, want)
	}
	if RowOf(Record{Action: Bypass}, "d").Client != "::" {
		t.Fatal("an unknown client must still be an address")
	}
}
