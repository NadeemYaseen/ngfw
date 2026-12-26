package render

import (
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/policy"
)

// TestUnboundDNS64: with dns64 on and a NAT64 rule, Unbound synthesizes in the rule's prefix,
// dns64 first in the module chain (also ahead of respip); without dns64, nothing changes.
func TestUnboundDNS64(t *testing.T) {
	cfg := dnsCatConfig()
	cfg.Policy.NATRules = []policy.NATRule{{ID: "n", Name: "nat64", Enabled: true, Type: policy.NAT64,
		Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Pool: "p"}}}
	render := func() string {
		t.Helper()
		out, err := Unbound{}.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
		if err != nil {
			t.Fatal(err)
		}
		return string(out.Files[0].Content)
	}
	if s := render(); strings.Contains(s, "dns64") {
		t.Fatalf("dns64 without the setting:\n%s", s)
	}
	cfg.Network.DNS.Resolver.DNS64 = true
	s := render()
	for _, want := range []string{"dns64-prefix: 64:ff9b::/96", `module-config: "dns64 validator iterator"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	cfg.Policy.Rules = []policy.Rule{{ID: "1", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"bet"}, Action: policy.ActionDeny}}
	if s := render(); !strings.Contains(s, `module-config: "dns64 respip validator iterator"`) {
		t.Errorf("dns64 with respip:\n%s", s)
	}
}
