package render

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// tlsCopyConfig: the example with TLS inspection of the LAN and its rule to the Internet under
// an IDS profile.
func tlsCopyConfig(t *testing.T) *appconfig.Config {
	cfg := example(t)
	cfg.Security.IPSProfiles[0].Mode = "ids"
	cfg.Policy.Rules[0].Enabled = true // lan to internet, profile balanced
	cfg.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.20.10.0/24"}}
	return cfg
}

// TestTLSCopySources (ADR-0182 §3): the networks of the zones an inspecting rule has as source,
// only while TLS inspection is on; any zone is everything.
func TestTLSCopySources(t *testing.T) {
	cfg := tlsCopyConfig(t)
	c := &Context{Config: cfg, Net: NewNetInfo(cfg)}
	got := TLSCopySources(c)
	if !slices.Equal(got, []string{"10.20.10.0/24", "10.20.20.0/24", "2001:db8:10::/64"}) { // the lan zone's networks
		t.Fatalf("sources %v", got)
	}
	cfg.Policy.Rules[0].From = []string{policy.AnyZone}
	if got := TLSCopySources(c); !slices.Equal(got, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("any zone: %v", got)
	}
	cfg.Security.IPSProfiles[0].Mode = "off"
	if got := TLSCopySources(c); got != nil {
		t.Fatalf("profile off: %v", got)
	}
	cfg.Security.IPSProfiles[0].Mode = "ips"
	cfg.Security.TLSInspection.Enabled = false
	if got := TLSCopySources(c); got != nil {
		t.Fatalf("inspection off: %v", got)
	}
}

// TestSuricataTLSCopy: the copy's interfaces per transport (ADR-0182 §3) and the proxy's file.
func TestSuricataTLSCopy(t *testing.T) {
	cfg := tlsCopyConfig(t)
	c := &Context{Config: cfg, Net: NewNetInfo(cfg)}
	render := func(s Suricata) string {
		t.Helper()
		out, err := s.Render(c)
		if err != nil || !out.Enabled {
			t.Fatalf("%+v %v", out, err)
		}
		return string(out.Files[0].Content)
	}
	yes := func() bool { return true }
	// Mirror: one more IDS interface.
	y := render(Suricata{EVESocket: "/run/e.sock"})
	if !strings.Contains(y, "  - interface: gc-ids\n") || !strings.Contains(y, "  - interface: gc-tlscopy\n    threads: 1\n    cluster-id: 96\n") ||
		strings.Contains(y, "gc-tlssink") || strings.Count(y, "copy-mode") != 0 {
		t.Fatalf("mirror:\n%s", y)
	}
	// gsteer TAP pair: an IPS pair into the dummy device.
	y = render(Suricata{EVESocket: "/run/e.sock", Gsteer: yes})
	for _, w := range []string{"  - interface: gc-tlscopy\n    threads: 1\n    cluster-id: 95\n    cluster-type: cluster_flow\n    copy-mode: ips\n    copy-iface: gc-tlssink\n",
		"  - interface: gc-tlssink\n    threads: 1\n    cluster-id: 96\n    cluster-type: cluster_flow\n    copy-mode: ips\n    copy-iface: gc-tlscopy\n"} {
		if !strings.Contains(y, w) {
			t.Fatalf("gsteer: no\n%s\nin\n%s", w, y)
		}
	}
	// memif: not taken.
	memif := Suricata{EVESocket: "/run/e.sock", Gsteer: yes, Memif: true}
	if y = render(memif); strings.Contains(y, "gc-tlscopy") || memif.TakesTLSCopy() {
		t.Fatalf("memif:\n%s", y)
	}
	// Not inspected: no copy interface.
	cfg.Security.TLSInspection.Enabled = false
	if y = render(Suricata{EVESocket: "/run/e.sock", Gsteer: yes}); strings.Contains(y, "gc-tlscopy") {
		t.Fatalf("inspection off:\n%s", y)
	}
	cfg.Security.TLSInspection.Enabled = true

	// The proxy's file names the copy when Suricata takes it.
	proxy := func(takes func() bool) TLSProxyConfig {
		t.Helper()
		e := TLSProxy{Listen: "169.254.45.2:8443", CA: func() (string, string, error) { return "C", "K", nil }, IDSCopy: takes}
		out, err := e.Render(c)
		if err != nil || !out.Enabled {
			t.Fatalf("%+v %v", out, err)
		}
		var pc TLSProxyConfig
		if err := json.Unmarshal(out.Files[0].Content, &pc); err != nil {
			t.Fatal(err)
		}
		return pc
	}
	if pc := proxy(Suricata{Gsteer: yes}.TakesTLSCopy); pc.IDSCopy != "127.0.0.1:4789" || !slices.Equal(pc.IDSSources, TLSCopySources(c)) {
		t.Fatalf("proxy %+v", pc)
	}
	if pc := proxy(memif.TakesTLSCopy); pc.IDSCopy != "" || pc.IDSSources != nil {
		t.Fatalf("proxy with memif %+v", pc)
	}
	if pc := proxy(nil); pc.IDSCopy != "" {
		t.Fatalf("proxy without the hook %+v", pc)
	}
	cfg.Policy.Rules[0].Enabled = false
	if pc := proxy(yes); pc.IDSCopy != "" || pc.IDSSources != nil {
		t.Fatalf("no inspecting rule: %+v", pc)
	}
}

// TestSuricataRestartNeeded: af-packet and DPDK open interfaces at start; a changed list
// restarts, other changes reload.
func TestSuricataRestartNeeded(t *testing.T) {
	var s Suricata
	a := []byte("af-packet:\n  - interface: gc-ids\n    threads: 1\noutputs:\n  - eve-log:\n")
	b := []byte("af-packet:\n  - interface: gc-ids\n    threads: 1\n  - interface: gc-tlscopy\noutputs:\n  - eve-log:\n")
	c := []byte("af-packet:\n  - interface: gc-ids\n    threads: 1\noutputs:\n  - eve-log:\n      types: [alert]\n")
	if !s.RestartNeeded("/etc/gencore/suricata/suricata.yaml", a, b) || s.RestartNeeded("/etc/gencore/suricata/suricata.yaml", a, c) {
		t.Fatal("suricata.yaml")
	}
	if !s.RestartNeeded("/etc/gencore/suricata/capture.env", []byte("x"), []byte("y")) || s.RestartNeeded("/etc/gencore/suricata/threshold.config", a, b) {
		t.Fatal("capture.env, threshold.config")
	}
}
