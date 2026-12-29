package feedlist

import (
	"net/netip"
	"strings"
	"testing"
)

func pfx(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func eq(t *testing.T, got, want []netip.Prefix) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestParse(t *testing.T) {
	// abuse.ch's Feodo Tracker format, a CSV, and mixed families.
	body := `################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)  #
################################################################
#
198.51.100.7
198.51.100.6
203.0.113.0/25,first half
203.0.113.128/25 # second half
; dshield style comment
// another
2001:db8::1
::ffff:192.0.2.9
192.0.2.10/24
`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	// Mapped IPv4 unmapped, a /24 masked and swallowing 192.0.2.9, the two /25s and the two
	// adjacent hosts folded.
	eq(t, got, pfx("192.0.2.0/24", "198.51.100.6/31", "203.0.113.0/24", "2001:db8::1/128"))

	for name, bad := range map[string]string{
		"html":          "<html>\n<body>rate limited</body>\n<p>x</p>\n198.51.100.1\n",
		"everything":    "0.0.0.0/0\n",
		"wide v4":       "10.0.0.0/7\n",
		"wide v6":       "2000::/3\n",
		"garbage first": "not-an-address\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got, err := Parse([]byte("# abuse.ch\n# END 0 entries\n")); err != nil || len(got) != 0 {
		t.Fatalf("an empty list: %v %v", got, err)
	}
	var big strings.Builder
	for i := range MaxNetworks + 1 {
		// Non-adjacent hosts: every other address.
		a := netip.AddrFrom4([4]byte{10, byte(i >> 15), byte(i >> 7), byte(i<<1) & 0xfe})
		big.WriteString(a.String() + "\n")
	}
	if _, err := Parse([]byte(big.String())); err == nil {
		t.Fatal("list over the size limit accepted")
	}
}

// ENG-05: a TorDNSEL exit list (CollecTor's exit-lists) gives its exit addresses.
func TestParseTorDNSEL(t *testing.T) {
	body := []byte(`@type tordnsel 1.0
Downloaded 2026-12-29 01:10:00
ExitNode 64D74AAA74F30DC2CFB36343CE5D4451B9A4DBA8
Published 2026-12-28 16:04:42
LastStatus 2026-12-29 00:00:00
ExitAddress 171.25.193.25 2026-12-29 00:16:16
ExitNode 0DC16FEAA5A5E27A974009CBF7748BB6FAAE6DE1
Published 2026-12-28 15:21:47
LastStatus 2026-12-29 00:00:00
ExitAddress 192.42.116.99 2026-12-29 00:20:01
ExitAddress 192.42.116.98 2026-12-29 00:20:02
`)
	ps, err := Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(Format(ps)); got != "171.25.193.25/32\n192.42.116.98/31\n" {
		t.Fatalf("got %q", got)
	}
}
