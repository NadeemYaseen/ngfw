package vpprender

import (
	"context"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func TestURLCategories(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	path, id := "", uint64(0)
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }, URLDB: func() (string, uint64) { return path, id }})
	deny := policy.Rule{ID: "w1", Name: "no gambling", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"bets"}, Action: policy.ActionDeny}
	cfg := appConfig(deny)
	cfg.Policy.AppObjects = append(cfg.Policy.AppObjects, policy.AppObject{Name: "bets", WebCategories: []string{"gambling"}, Categories: []string{"Gambling"}})

	// Not downloaded yet: the rule is in gdpi and a warning says it matches nothing yet.
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{URLDB: func() (string, uint64) { return "", 0 }})
	if probs.HasErrors() || st.URLDB.ID != 0 || st.AppRules[0].Apps != "cat:Gambling,web:gambling" {
		t.Fatalf("pending: %v %+v %+v", probs, st.URLDB, st.AppRules)
	}
	if !hasCode(probs, "dataplane.urlcat_pending") {
		t.Fatalf("no pending warning: %v", probs)
	}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	// Downloaded: loaded once, and not again while the build is the same.
	path, id = "/var/lib/gencore/urlcat/url-categories.db", 0xabc
	for range 2 {
		fake.Ops = nil
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
	}
	if s, _ := fake.Dump(ctx); s.URLDB.ID != 0xabc {
		t.Fatalf("not loaded: %+v", s.URLDB)
	}
	for _, op := range fake.Ops {
		if op.Kind == OpLoadURLDB {
			t.Fatal("reloaded an unchanged database")
		}
	}
	// No rule names a web category any more: unloaded.
	if err := r.Apply(ctx, appConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if s, _ := fake.Dump(ctx); s.URLDB.ID != 0 {
		t.Fatalf("not unloaded: %+v", s.URLDB)
	}
}

func hasCode(probs appconfig.Problems, code string) bool {
	for _, p := range probs {
		if p.Code == code {
			return true
		}
	}
	return false
}
