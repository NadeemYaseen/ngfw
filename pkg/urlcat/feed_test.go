package urlcat

import (
	"slices"
	"strings"
	"testing"
)

func TestScanFeed(t *testing.T) {
	in := `# comment
! adblock comment
evil.example
Mixed.Example.  # trailing comment
0.0.0.0 hosts.example
127.0.0.1 localhost
::1 v6hosts.example
0.0.0.0 a.example b.example
||adblock.example^
||path.example/x^
||wild*.example^
@@||allow.example^
not-a-domain
192.0.2.1
http://url.example/path
`
	var got []string
	if err := ScanFeed(strings.NewReader(in), func(d string) { got = append(got, d) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"evil.example", "mixed.example", "hosts.example", "v6hosts.example", "adblock.example"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, n := range []string{"urlhaus", "kids_list", "a-25-characters-long-name1"} {
		if !FeedNameRe.MatchString(n) || !NameRe.MatchString(FeedCategory(n)) {
			t.Errorf("feed name %q: not accepted, or its category %q is not a category name", n, FeedCategory(n))
		}
	}
	if FeedNameRe.MatchString("a-26-characters-long-name12") || FeedNameRe.MatchString("Upper") {
		t.Error("too long or upper-case feed name accepted")
	}
	if f, ok := FeedOf("feed-urlhaus"); !ok || f != "urlhaus" {
		t.Errorf("FeedOf: %q %v", f, ok)
	}
	if _, ok := FeedOf("gambling"); ok {
		t.Error("FeedOf of a UT1 category")
	}
}
