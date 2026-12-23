package urlcat

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestHashMatchesC(t *testing.T) {
	// FNV-1a 64 test vectors; gdpi's urlcat.c uses the same constants.
	if Hash("") != 0xcbf29ce484222325 || Hash("a") != 0xaf63dc4c8601ec8c || Hash("foobar") != 0x85944171f73967e8 {
		t.Fatal("FNV-1a 64 vectors")
	}
}

func TestNormalise(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.": "example.com", " casino.example ": "casino.example", "localhost": "",
		"# comment": "", "192.0.2.1": "", "a..b": "", "bad name.com": "", "under_score.example": "under_score.example",
	} {
		if got := Normalise(in); got != want {
			t.Errorf("Normalise(%q) = %q, want %q", in, got, want)
		}
	}
}

func ut1(t *testing.T, name, domains string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ n, body string }{{name + "/urls", "x.example/path\n"}, {name + "/domains", domains}} {
		_ = tw.WriteHeader(&tar.Header{Name: f.n, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f.body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return b.Bytes()
}

func TestBuildLookup(t *testing.T) {
	g, err := ReadUT1(bytes.NewReader(ut1(t, "gambling", "casino.example\nbets.example\n10.0.0.1\n")))
	if err != nil || !slices.Equal(g, []string{"casino.example", "bets.example"}) {
		t.Fatal(g, err)
	}
	if _, err := ReadUT1(bytes.NewReader([]byte("nope"))); err == nil {
		t.Fatal("not gzip accepted")
	}
	var b bytes.Buffer
	if err := Build(&b, []Category{{"gambling", g}, {"social_networks", []string{"social.example", "bets.example"}}}); err != nil {
		t.Fatal(err)
	}
	db, err := Parse(b.Bytes())
	if err != nil || db.Len() != 3 {
		t.Fatal(db, err)
	}
	for host, want := range map[string][]string{
		"casino.example": {"gambling"}, "www.Casino.example:443": {"gambling"}, "bets.example": {"gambling", "social_networks"},
		"example": nil, "other.example": nil, "a.b.social.example.": {"social_networks"},
	} {
		if got := db.Categories(db.Lookup(host)); !slices.Equal(got, want) {
			t.Errorf("Lookup(%q) = %v, want %v", host, got, want)
		}
	}
	// Corruption is refused.
	bad := slices.Clone(b.Bytes())
	copy(bad[HeaderSize:], bad[HeaderSize+EntrySize:HeaderSize+2*EntrySize])
	if _, err := Parse(bad); err == nil || !strings.Contains(err.Error(), "sorted") {
		t.Fatal("unsorted accepted", err)
	}
	if _, err := Parse(b.Bytes()[:b.Len()-1]); err == nil {
		t.Fatal("truncated accepted")
	}
	if Build(&b, []Category{{"Bad Name", nil}}) == nil {
		t.Fatal("bad name accepted")
	}
}

func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Catalog {
		if !NameRe.MatchString(e.Name) || seen[e.Name] || e.Description == "" {
			t.Errorf("catalog entry %+v", e)
		}
		seen[e.Name] = true
	}
	if len(Catalog) < 50 {
		t.Errorf("%d categories", len(Catalog))
	}
}

func TestMapped(t *testing.T) {
	path := t.TempDir() + "/db"
	f, _ := os.Create(path)
	if err := Build(f, []Category{{"gambling", []string{"casino.example"}}, {"news", []string{"news.example", "casino.example"}}}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if got := m.Lookup("WWW.casino.example:443"); !slices.Equal(got, []string{"gambling", "news"}) || m.Len() != 2 {
		t.Fatalf("lookup %v len %d", got, m.Len())
	}
	if m.Lookup("example.org") != nil {
		t.Fatal("unlisted name categorised")
	}
	_ = os.WriteFile(path, []byte("GURLCAT1 short"), 0o600)
	if _, err := Open(path); err == nil {
		t.Fatal("short file accepted")
	}
}
