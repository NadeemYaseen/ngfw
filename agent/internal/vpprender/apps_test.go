package vpprender

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// gdpiVerdict mirrors gdpi_policy_blocks (dataplane/plugins/gdpi/policy.c): walk the segments,
// the first matching plain segment decides, an app segment only when the application is in its
// rule. app is one token as gdpi resolves it ("YouTube", "TLS.Github", "cat:Streaming").
func gdpiVerdict(st *State, key AppPolicyKey, p pkt, app string) (blocked bool) {
	for _, sg := range st.AppPolicy[key] {
		var hit *ACLRule
		for _, r := range st.ACLs[sg.ACL] {
			if match(r, p) {
				hit = &r
				break
			}
		}
		if hit == nil {
			continue
		}
		if sg.Rule == PlainSegment {
			return hit.Action == ACLDeny
		}
		ar, ok := st.AppRules[sg.Rule]
		if !ok || !slices.Contains(strings.Split(ar.Apps, ","), app) {
			continue
		}
		return ar.Deny
	}
	return false
}

func appConfig(rules ...policy.Rule) *appconfig.Config {
	cfg := fwConfig()
	cfg.Policy.AppObjects = []policy.AppObject{
		{Name: "video", Apps: []string{"YouTube"}, Categories: []string{"Streaming"}},
		{Name: "code", Apps: []string{"TLS.Github", " YouTube"}},
	}
	cfg.Policy.Rules = append(rules, cfg.Policy.Rules...)
	return cfg
}

var lanOut = AppPolicyKey{Interface: "eth1"}

func web(src, dst string) pkt {
	return pkt{netip.MustParseAddr(src), netip.MustParseAddr(dst), protoTCP, 40000, 443}
}

func TestAppDenyAboveAllow(t *testing.T) {
	deny := policy.Rule{ID: "a1", Name: "no video", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"video"}, Action: policy.ActionDeny}
	st, probs := Compile(appConfig(deny), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if got := st.AppRules[0]; !got.Deny || got.RuleID != "a1" || got.Apps != "YouTube,cat:Streaming" {
		t.Fatalf("app rule: %+v", got)
	}
	// The interface ACL leaves the deny out: the first packets are judged by "lan out".
	if slices.Contains(st.ACLOrigins[inTag("eth1")], "a1") {
		t.Fatal("deny-with-apps entries in the interface ACL")
	}
	p := web("10.0.1.5", "198.51.100.7")
	if !(&aclSim{st: st, sessions: map[string]bool{}}).check("eth1", st.Interfaces["eth1"].InACL, p) {
		t.Fatal("first packet refused")
	}
	for app, blocked := range map[string]bool{"YouTube": true, "cat:Streaming": true, "TLS.Github": false} {
		if got := gdpiVerdict(st, lanOut, p, app); got != blocked {
			t.Errorf("%s: blocked %t, want %t", app, got, blocked)
		}
	}
	// lan → dmz is not the rule's traffic: admin ssh stays allowed whatever the application.
	ssh := pkt{netip.MustParseAddr("10.0.1.12"), netip.MustParseAddr("10.20.0.10"), protoTCP, 40000, 22}
	if gdpiVerdict(st, lanOut, ssh, "YouTube") {
		t.Error("lan → dmz ssh blocked by a lan → wan app rule")
	}
	// The egress interface's output policy (eth2, the wan zone) carries the rule too.
	if _, ok := st.AppPolicy[AppPolicyKey{Interface: "eth2", Output: true}]; !ok {
		t.Error("no output policy on eth2")
	}
}

// First match: an app deny below an allow of the same traffic never applies.
func TestAppDenyBelowAllow(t *testing.T) {
	cfg := appConfig()
	cfg.Policy.Rules = slices.Insert(cfg.Policy.Rules, 1, policy.Rule{ID: "a1", Name: "no video", Enabled: true, From: []string{"lan"}, To: []string{"wan"},
		Apps: []string{"video"}, Action: policy.ActionDeny})
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if gdpiVerdict(st, lanOut, web("10.0.1.5", "198.51.100.7"), "YouTube") {
		t.Error("app deny below \"lan out\" blocked")
	}
}

// An allow with apps lets only those applications through; others fall through to the rest.
func TestAppAllowOnly(t *testing.T) {
	cfg := appConfig()
	cfg.Policy.Rules[0].Apps = []string{"code"} // "lan out" allows only code hosting
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	p := web("10.0.1.5", "198.51.100.7")
	if !(&aclSim{st: st, sessions: map[string]bool{}}).check("eth1", st.Interfaces["eth1"].InACL, p) {
		t.Fatal("pending permit missing: the first packet must pass for classification")
	}
	if gdpiVerdict(st, lanOut, p, "TLS.Github") {
		t.Error("TLS.Github blocked")
	}
	if !gdpiVerdict(st, lanOut, p, "Netflix") {
		t.Error("an application outside the allow passed (default deny)")
	}
	if got := st.AppRules[0].Apps; got != "TLS.Github,YouTube" {
		t.Errorf("names = %q (trimmed, deduplicated)", got)
	}
}

func TestAppApplyAndRemove(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	deny := policy.Rule{ID: "a1", Name: "no video", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"video"}, Action: policy.ActionDeny}
	if err := r.Apply(ctx, appConfig(deny), nil); err != nil {
		t.Fatal(err)
	}
	st, _ := fake.Dump(ctx)
	if len(st.AppRules) != 1 || len(st.AppPolicy) == 0 {
		t.Fatalf("app state: %+v %+v", st.AppRules, st.AppPolicy)
	}
	// Removing the rule clears the policies before their ACLs go (the strict fake checks).
	if err := r.Apply(ctx, appConfig(), nil); err != nil {
		t.Fatal(err)
	}
	st, _ = fake.Dump(ctx)
	for tag := range st.ACLs {
		if strings.HasPrefix(tag, TagPrefix+"app:") {
			t.Errorf("segment ACL %s left", tag)
		}
	}
	if len(st.AppRules) != 0 || len(st.AppPolicy) != 0 {
		t.Fatalf("app state left: %+v %+v", st.AppRules, st.AppPolicy)
	}
}

func TestAppNeedsDPI(t *testing.T) {
	deny := policy.Rule{ID: "a1", Name: "no video", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"video"}, Action: policy.ActionDeny}
	cfg := appConfig(deny)
	cfg.Security.DPI.Disabled = true
	if _, probs := Compile(cfg, fwPorts); !probs.HasErrors() || probs.Errors()[0].Code != "dataplane.app_needs_dpi" {
		t.Fatalf("DPI off: %v", probs)
	}
	// VPP without gdpi: the commit fails rather than leaving the deny unenforced.
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	fake.Mutate(func(s *State) { s.NoDPI = true })
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	err := r.Apply(ctx, appConfig(deny), nil)
	if err == nil || !strings.Contains(err.Error(), "gdpi") {
		t.Fatalf("no gdpi: %v", err)
	}
}
