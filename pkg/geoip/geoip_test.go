package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const countryCSV = "1.0.0.0,1.0.0.255,AU\n8.8.8.0,8.8.8.255,US\n2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US\n"
const asnCSV = "8.8.8.0,8.8.8.255,15169,\"Google, LLC\"\n1.0.0.0,1.0.0.255,13335,Cloudflare\n"

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestLookup(t *testing.T) {
	db, err := Load(bytes.NewReader(gz(countryCSV)), strings.NewReader(asnCSV))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]Result{
		"8.8.8.8":              {Country: "US", ASN: 15169, Org: "Google, LLC"},
		"::ffff:8.8.4.4":       {},
		"1.0.0.1":              {Country: "AU", ASN: 13335, Org: "Cloudflare"},
		"2001:4860:4860::8888": {Country: "US"},
		"9.9.9.9":              {},
		"0.0.0.1":              {},
		"255.255.255.255":      {},
		"::ffff:1.0.0.255":     {Country: "AU", ASN: 13335, Org: "Cloudflare"},
	}
	for in, want := range cases {
		if got := db.Lookup(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %+v, want %+v", in, got, want)
		}
	}
	if c, a := db.Len(); c != 3 || a != 2 {
		t.Fatalf("len %d %d", c, a)
	}
	for _, bad := range []string{"1.0.0.9,1.0.0.1,AU\n", "1.0.0.0,::1,AU\n", "x,y,AU\n", "1.0.0.0,1.0.0.1,AUS\n"} {
		if _, err := Load(strings.NewReader(bad), nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPublic(t *testing.T) {
	for addr, want := range map[string]bool{"8.8.8.8": true, "10.1.2.3": false, "192.168.1.1": false, "100.64.1.1": false, "100.128.0.1": true,
		"127.0.0.1": false, "fe80::1": false, "2001:db8::1": true, "::ffff:172.16.0.1": false, "224.0.0.1": false} {
		if Public(netip.MustParseAddr(addr)) != want {
			t.Errorf("Public(%s) != %v", addr, want)
		}
	}
}

func TestHolderReload(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "country.csv.gz")
	_ = os.WriteFile(p, gz(countryCSV), 0o644)
	h := NewHolder(p, "")
	if h.Lookup(netip.MustParseAddr("8.8.8.8")).Country != "" {
		t.Fatal("lookup before load")
	}
	if ok, err := h.Reload(); !ok || err != nil {
		t.Fatalf("first load: %v %v", ok, err)
	}
	if ok, _ := h.Reload(); ok {
		t.Fatal("reloaded unchanged files")
	}
	if h.Lookup(netip.MustParseAddr("8.8.8.8")).Country != "US" {
		t.Fatal("lookup")
	}
	_ = os.WriteFile(p, []byte("8.8.8.0,8.8.8.255,DE\n"), 0o644)
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(p, future, future)
	if ok, err := h.Reload(); !ok || err != nil || h.Lookup(netip.MustParseAddr("8.8.8.8")).Country != "DE" {
		t.Fatalf("reload after change: %v %v", ok, err)
	}
	_ = os.WriteFile(p, []byte("garbage"), 0o644)
	later := future.Add(time.Minute)
	_ = os.Chtimes(p, later, later)
	if _, err := h.Reload(); err == nil || h.Lookup(netip.MustParseAddr("8.8.8.8")).Country != "DE" {
		t.Fatal("a bad file must keep the previous DB")
	}
}

func BenchmarkLookup(b *testing.B) {
	var sb strings.Builder
	for i := 0; i < 200000; i++ {
		a := netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 0})
		e := netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 255})
		sb.WriteString(a.String() + "," + e.String() + ",US\n")
	}
	db, err := Load(strings.NewReader(sb.String()), nil)
	if err != nil {
		b.Fatal(err)
	}
	a := netip.MustParseAddr("1.2.3.4")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = db.Lookup(a)
	}
}

func TestUpdate(t *testing.T) {
	served := map[string][]byte{
		"/dbip-country-lite-2026-10.csv.gz": gz(countryCSV),
		"/dbip-asn-lite-2026-10.csv.gz":     gz(asnCSV),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := served[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	dir := t.TempDir()
	// November files are not out yet: falls back to October.
	month, err := Update(context.Background(), srv.Client(), srv.URL, dir, time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC))
	if err != nil || month != "2026-10" {
		t.Fatalf("update: %q %v", month, err)
	}
	h := NewHolder(filepath.Join(dir, Files["country"]), filepath.Join(dir, Files["asn"]))
	if _, err := h.Reload(); err != nil || h.Lookup(netip.MustParseAddr("8.8.8.8")).ASN != 15169 {
		t.Fatalf("installed files: %v", err)
	}
	// Corrupt downloads never replace good files.
	served["/dbip-country-lite-2026-11.csv.gz"] = []byte("not gzip, not csv,,,")
	served["/dbip-asn-lite-2026-11.csv.gz"] = gz(asnCSV)
	if _, err := Update(context.Background(), srv.Client(), srv.URL, dir, time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("corrupt download accepted")
	}
	if _, err := h.Reload(); err != nil || h.Lookup(netip.MustParseAddr("1.0.0.1")).Country != "AU" {
		t.Fatal("good files were replaced")
	}
}

func TestCountryPrefixes(t *testing.T) {
	db, err := Load(strings.NewReader("1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n10.0.0.1,10.0.0.6,CN\n2001:db8::,2001:db8::ffff,CN\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range db.CountryPrefixes("cn") {
		got = append(got, p.String())
	}
	want := "1.0.1.0/24 1.0.2.0/23 10.0.0.1/32 10.0.0.2/31 10.0.0.4/31 10.0.0.6/32 2001:db8::/112"
	if strings.Join(got, " ") != want {
		t.Fatalf("CN = %v", got)
	}
	if db.CountryPrefixes("XX") != nil || db.CountryPrefixes("C") != nil {
		t.Fatal("unknown country")
	}
}
