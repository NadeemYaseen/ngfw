package plugintest

import (
	"regexp"
	"strings"
	"testing"
)

// TestPluginFeatureOrder: gfw v2's input nodes run before the reassembly features. SFDP keeps
// its metadata in vnet_buffer's unused words, which share a union with ip.reass; after shallow
// reassembly the SFDP chain overwrote the L4 ports nat44-ed reads, and hairpin NAT failed in
// shadow mode (CI live runs 2026-12-26, once patch 0014 moved reassembly ahead of gfw).
func TestPluginFeatureOrder(t *testing.T) {
	ch := vppChannel(t)
	out := cli(t, ch, "show features verbose")
	for _, c := range []struct {
		arc    string
		before string
		after  []string
	}{
		{"ip4-unicast", "gfw-input-ip4", []string{"ip4-sv-reassembly-feature", "ip4-full-reassembly-feature", "acl-plugin-in-ip4-fa", "nat44-ed-in2out", "nat44-ed-out2in"}},
		{"ip6-unicast", "gfw-input-ip6", []string{"ip6-sv-reassembly-feature", "ip6-full-reassembly-feature", "acl-plugin-in-ip6-fa"}},
	} {
		order := arcOrder(out, c.arc)
		b, ok := order[c.before]
		if !ok {
			t.Skipf("%s is not on %s (no gfw plugin)", c.before, c.arc)
		}
		for _, a := range c.after {
			if i, ok := order[a]; ok && i < b {
				t.Errorf("%s: %s runs at %d, before %s at %d", c.arc, a, i, c.before, b)
			}
		}
	}
}

var featureLine = regexp.MustCompile(`^\s*\[\s*(\d+)\]:\s*(\S+)`)

// arcOrder maps each feature of an arc in "show features verbose" to its position.
func arcOrder(out, arc string) map[string]int {
	order := map[string]int{}
	in := false
	for _, l := range strings.Split(out, "\n") {
		if strings.HasSuffix(strings.TrimSpace(l), arc+":") {
			in = true
			continue
		}
		if !in {
			continue
		}
		m := featureLine.FindStringSubmatch(l)
		if m == nil {
			if len(order) > 0 {
				break // the next arc
			}
			continue
		}
		order[m[2]] = len(order)
	}
	return order
}
