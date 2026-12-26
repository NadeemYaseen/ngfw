package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func dnsCatConfig() *appconfig.Config {
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "lan0", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "guest0", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
		{Name: "wan0", IPConfig: appconfig.IPConfig{Addresses: []string{"192.0.2.2/24"}}},
	}
	cfg.Network.PPPoEServer = &appconfig.PPPoEServer{Name: "subs", Address: "100.64.255.1", Profiles: []appconfig.PPPoEProfile{{Name: "home", Pool: "100.64.0.0/20"}}}
	cfg.Network.DNS.Resolver = &appconfig.Resolver{ListenInterfaces: []string{"lan0", "guest0", "subs"}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"lan0"}}, {Name: "guest", Interfaces: []string{"guest0"}},
			{Name: "subs", Interfaces: []string{"subs"}}, {Name: "wan", Interfaces: []string{"wan0"}}, {Name: "dmz"}},
		AddressObjects: []policy.AddressObject{
			{Name: "kids", Type: policy.AddressPrefix, Values: []string{"10.0.1.128/25", "10.9.0.0/16"}},
			{Name: "cam", Type: policy.AddressFQDN, Values: []string{"cam.example"}},
			{Name: "both", Type: policy.AddressGroup, Members: []string{"kids"}},
		},
		AppObjects: []policy.AppObject{{Name: "bet", WebCategories: []string{"gambling"}}, {Name: "porn", WebCategories: []string{"adult"}},
			{Name: "mixed", Apps: []string{"TLS.YouTube"}, WebCategories: []string{"games"}}, {Name: "web", Categories: []string{"Web"}}},
	}
	return cfg
}

func planString(rs []DNSCategoryRule) string {
	var b strings.Builder
	for _, r := range rs {
		fmt.Fprintf(&b, "%s %v %v;", r.Tag, r.Clients, r.Categories)
	}
	return b.String()
}

func TestDNSCategoryPlan(t *testing.T) {
	deny := func(id string, from []string, apps ...string) policy.Rule {
		return policy.Rule{ID: id, Name: id, Enabled: true, From: from, To: []string{"wan"}, Apps: apps, Action: policy.ActionDeny}
	}
	for _, c := range []struct {
		name  string
		rules []policy.Rule
		want  string
	}{
		{"a zone's networks", []policy.Rule{deny("1", []string{"lan"}, "bet")}, `gc_r1 [10.0.1.0/24] [gambling];`},
		{"any: every served network, with the PPPoE pools", []policy.Rule{deny("1", []string{"any"}, "porn")},
			`gc_r1 [10.0.1.0/24 10.0.2.0/24 100.64.0.0/20 100.64.255.1/32] [adult];`},
		{"source addresses inside the zone; a group expands", []policy.Rule{func() policy.Rule { r := deny("1", []string{"lan"}, "bet"); r.Src = []string{"both"}; return r }()},
			`gc_r1 [10.0.1.128/25] [gambling];`},
		{"an app object's web categories count, its applications do not", []policy.Rule{deny("1", []string{"guest"}, "mixed", "web")}, `gc_r1 [10.0.2.0/24] [games];`},
		{"user, schedule, service, destination or FQDN source: data plane only", []policy.Rule{
			func() policy.Rule { r := deny("1", []string{"lan"}, "bet"); r.Users = []string{"alice"}; return r }(),
			func() policy.Rule { r := deny("2", []string{"lan"}, "bet"); r.Schedule = "work"; return r }(),
			func() policy.Rule { r := deny("3", []string{"lan"}, "bet"); r.Services = []string{"https"}; return r }(),
			func() policy.Rule { r := deny("4", []string{"lan"}, "bet"); r.Dst = []string{"kids"}; return r }(),
			func() policy.Rule { r := deny("5", []string{"lan"}, "bet"); r.Src = []string{"cam"}; return r }(),
			func() policy.Rule { r := deny("6", []string{"lan"}, "bet"); r.Enabled = false; return r }(),
			func() policy.Rule { r := deny("7", []string{"lan"}); return r }(),
		}, ``},
		{"an earlier allow of everything shadows", []policy.Rule{
			{ID: "a", Enabled: true, From: []string{"lan"}, To: []string{"any"}, Users: []string{"staff"}, Action: policy.ActionAllow},
			deny("1", []string{"lan", "guest"}, "bet"),
		}, ``},
		{"an earlier allow of a DPI category shadows every web category", []policy.Rule{
			{ID: "a", Enabled: true, From: []string{"guest"}, To: []string{"wan"}, Apps: []string{"web"}, Action: policy.ActionAllow},
			deny("1", []string{"guest"}, "bet", "porn"),
		}, ``},
		{"an earlier allow of one web category shadows only it", []policy.Rule{
			{ID: "a", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"bet"}, Action: policy.ActionAllow},
			deny("1", []string{"lan"}, "bet", "porn"),
		}, `gc_r1 [10.0.1.0/24] [adult];`},
		{"no shadow from other clients or other destinations", []policy.Rule{
			{ID: "a", Enabled: true, From: []string{"guest"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "b", Enabled: true, From: []string{"lan"}, To: []string{"dmz"}, Action: policy.ActionAllow},
			deny("1", []string{"lan"}, "bet"),
		}, `gc_r1 [10.0.1.0/24] [gambling];`},
		{"a later allow does not shadow", []policy.Rule{
			deny("1", []string{"lan"}, "bet"),
			{ID: "a", Enabled: true, From: []string{"lan"}, To: []string{"any"}, Action: policy.ActionAllow},
		}, `gc_r1 [10.0.1.0/24] [gambling];`},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := dnsCatConfig()
			cfg.Policy.Rules = c.rules
			got := planString(DNSCategoryPlan(cfg, NewNetInfo(cfg)))
			if got != c.want {
				t.Errorf("plan\n got %s\nwant %s", got, c.want)
			}
		})
	}
	// Without a resolver nothing is enforced by DNS.
	cfg := dnsCatConfig()
	cfg.Policy.Rules = []policy.Rule{deny("1", []string{"lan"}, "bet")}
	cfg.Network.DNS.Resolver = nil
	if p := DNSCategoryPlan(cfg, NewNetInfo(cfg)); len(p) != 0 {
		t.Fatalf("no resolver: %v", p)
	}
}

// TestUnboundCategoryZones: tags per rule, the narrower network carries the wider one's tag, and
// a zone per category with the rules that block it.
func TestUnboundCategoryZones(t *testing.T) {
	cfg := dnsCatConfig()
	cfg.Policy.Rules = []policy.Rule{
		{ID: "1", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"bet"}, Action: policy.ActionDeny},
		{ID: "2", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Src: []string{"kids"}, Apps: []string{"porn", "bet"}, Action: policy.ActionReject},
	}
	out, err := Unbound{RPZDir: "/var/lib/unbound/rpz"}.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out.Files[0].Content)
	for _, want := range []string{
		`define-tag: "gc_r1 gc_r2"`,
		`access-control-tag: 10.0.1.0/24 "gc_r1"`,
		"access-control: 10.0.1.128/25 allow",
		`access-control-tag: 10.0.1.128/25 "gc_r1 gc_r2"`,
		`module-config: "respip validator iterator"`,
		"name: adult.cat.gencore.\n  zonefile: /var/lib/unbound/rpz/adult.cat.gencore.zone\n  tags: \"gc_r2\"",
		"name: gambling.cat.gencore.\n  zonefile: /var/lib/unbound/rpz/gambling.cat.gencore.zone\n  tags: \"gc_r1 gc_r2\"",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "10.9.0.0") {
		t.Errorf("a source outside the zone reached the resolver's access control:\n%s", s)
	}
}

// TestUnboundRPZZones (ENG-04): a feed for the guest zone only carries a tag that only the
// guest network has; a feed without zones applies to every client; a network covered by a
// category rule and a zone feed carries both tags.
func TestUnboundRPZZones(t *testing.T) {
	cfg := dnsCatConfig()
	cfg.Network.DNS.Resolver.RPZ = []appconfig.RPZFeed{
		{Name: "urlhaus", URL: "https://urlhaus.example/rpz"},
		{Name: "guestblock", URL: "https://lists.example/guest.rpz", Zones: []string{"guest"}},
		{Name: "lanblock", URL: "https://lists.example/lan.rpz", Zones: []string{"lan"}},
	}
	cfg.Policy.Rules = []policy.Rule{{ID: "1", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"bet"}, Action: policy.ActionDeny}}
	out, err := Unbound{RPZDir: "/var/lib/unbound/rpz"}.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out.Files[0].Content)
	for _, want := range []string{
		`define-tag: "gc_r1 gc_f1 gc_f2"`,
		`access-control-tag: 10.0.2.0/24 "gc_f1"`,
		`access-control-tag: 10.0.1.0/24 "gc_r1 gc_f2"`,
		"name: urlhaus\n  url: https://urlhaus.example/rpz\n  zonefile: /var/lib/unbound/rpz/urlhaus.zone\n  rpz-action-override",
		"name: guestblock\n  url: https://lists.example/guest.rpz\n  zonefile: /var/lib/unbound/rpz/guestblock.zone\n  tags: \"gc_f1\"\n",
		"name: lanblock\n  url: https://lists.example/lan.rpz\n  zonefile: /var/lib/unbound/rpz/lanblock.zone\n  tags: \"gc_f2\"\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, `access-control-tag: 100.64.0.0/20`) {
		t.Errorf("the subscribers carry a tag though no zone feed or rule covers them:\n%s", s)
	}
}
