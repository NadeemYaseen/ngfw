package vpprender

import (
	"math/big"
	"net/netip"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/geoip"
)

// TestAggregateCountryObjects measures FW-02's ACL reduction on real country data: for each
// country of a DB-IP Lite country file, the prefixes of its ranges (geoip.CountryPrefixes, what
// a country object expands to) against the aggregated set the compiler writes, and checks that
// both cover the same addresses. Each prefix is one ACL entry per destination of the rule.
// DB-IP's rows are maximal runs of one country (2026-12: no two adjacent rows share one), so a
// single country gains nothing; rules with several countries gain where their runs touch, which
// the groups below measure.
// Runs only with the file:
//
//	GENCORE_GEOIP_COUNTRY_FILE=dbip-country-lite-2026-12.csv.gz go test -run TestAggregateCountryObjects -v ./agent/internal/vpprender/
func TestAggregateCountryObjects(t *testing.T) {
	path := os.Getenv("GENCORE_GEOIP_COUNTRY_FILE")
	if path == "" {
		t.Skip("GENCORE_GEOIP_COUNTRY_FILE not set")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	db, err := geoip.Load(f, nil)
	if err != nil {
		t.Fatal(err)
	}
	// size is the number of addresses a set covers: IPv4 addresses, and IPv6 /64 networks
	// (a prefix longer than /64 counts as its fraction, exactly, with big rationals).
	size := func(ps []netip.Prefix) (v4 *big.Int, v6 *big.Rat) {
		v4, v6 = new(big.Int), new(big.Rat)
		for _, p := range ps {
			if p.Addr().Is4() {
				v4.Add(v4, new(big.Int).Lsh(big.NewInt(1), uint(32-p.Bits())))
				continue
			}
			if p.Bits() <= 64 {
				v6.Add(v6, new(big.Rat).SetInt(new(big.Int).Lsh(big.NewInt(1), uint(64-p.Bits()))))
			} else {
				v6.Add(v6, new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), uint(p.Bits()-64))))
			}
		}
		return v4, v6
	}
	type row struct {
		cc            string
		before, after int
	}
	var rows []row
	var tb, ta int
	var took time.Duration
	for a := 'A'; a <= 'Z'; a++ {
		for b := 'A'; b <= 'Z'; b++ {
			cc := string([]rune{a, b})
			ps := db.CountryPrefixes(cc)
			if len(ps) == 0 {
				continue
			}
			start := time.Now()
			ag := aggregate(append([]netip.Prefix(nil), ps...))
			took += time.Since(start)
			b4, b6 := size(ps)
			a4, a6 := size(ag)
			if b4.Cmp(a4) != 0 || b6.Cmp(a6) != 0 {
				t.Errorf("%s: aggregation changed the addresses covered: IPv4 %s -> %s, IPv6 /64s %s -> %s", cc, b4, a4, b6.FloatString(3), a6.FloatString(3))
			}
			rows = append(rows, row{cc, len(ps), len(ag)})
			tb += len(ps)
			ta += len(ag)
		}
	}
	if len(rows) == 0 {
		t.Fatal("no country in the file")
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].before > rows[j].before })
	pct := func(b, a int) float64 { return 100 * float64(b-a) / float64(b) }
	t.Logf("%d countries, %d prefixes -> %d after aggregation (%.1f%% fewer), aggregation %v in all", len(rows), tb, ta, pct(tb, ta), took)
	for _, r := range rows[:min(15, len(rows))] {
		t.Logf("  %s  %7d -> %7d  (%.1f%% fewer)", r.cc, r.before, r.after, pct(r.before, r.after))
	}
	for _, cc := range []string{"PK", "AE", "SA", "KP", "IR"} {
		for _, r := range rows {
			if r.cc == cc {
				t.Logf("  %s  %7d -> %7d  (%.1f%% fewer)", r.cc, r.before, r.after, pct(r.before, r.after))
			}
		}
	}
	// Rules naming several countries: one rule's sources are aggregated together.
	groups := []struct {
		name string
		ccs  []string
	}{
		{"EU-27", []string{"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE"}},
		{"CN RU IR KP", []string{"CN", "RU", "IR", "KP"}},
		{"GCC", []string{"AE", "SA", "QA", "KW", "BH", "OM"}},
		{"US CA", []string{"US", "CA"}},
	}
	for _, g := range groups {
		var ps []netip.Prefix
		for _, cc := range g.ccs {
			ps = append(ps, db.CountryPrefixes(cc)...)
		}
		ag := aggregate(append([]netip.Prefix(nil), ps...))
		b4, b6 := size(ps)
		a4, a6 := size(ag)
		if b4.Cmp(a4) != 0 || b6.Cmp(a6) != 0 {
			t.Errorf("%s: aggregation changed the addresses covered", g.name)
		}
		t.Logf("  %-12s %7d -> %7d  (%.1f%% fewer)", g.name, len(ps), len(ag), pct(len(ps), len(ag)))
	}
}
