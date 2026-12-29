package tlsproxy

import (
	"net/netip"
	"testing"
)

func TestWebPolicy(t *testing.T) {
	p := &WebPolicy{Domains: []string{"nhs.uk", "bank.example"}, Categories: map[string]bool{"bank": true},
		Lookup: func(h string) []string {
			if h == "mybank.test" {
				return []string{"bank"}
			}
			return []string{"news"}
		}}
	var a netip.AddrPort
	for name, want := range map[string]Action{
		"":                 Bypass,
		"www.nhs.uk":       Bypass,
		"NHS.UK.":          Bypass,
		"notnhs.uk":        Decrypt,
		"mybank.test":      Bypass,
		"news.example.com": Decrypt,
	} {
		if d := p.Connection(a, a, &Hello{ServerName: name}); d.Action != want {
			t.Errorf("%q: %v (%s), want %v", name, d.Action, d.Reason, want)
		}
	}
	if d := p.Connection(a, a, &Hello{ServerName: "mybank.test"}); d.Category != "bank" {
		t.Fatalf("category not reported: %+v", d)
	}
}
