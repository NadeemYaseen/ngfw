package prefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestViews(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "views.json")
	v, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Get("alice", "sessions"); got == nil || len(got) != 0 {
		t.Fatalf("empty store: %v", got)
	}
	in := []View{{Name: "Guests blocked", Params: map[string]string{"zone": "guest", "verdict": "deny"}}}
	if err := v.Put("alice", "sessions", in); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("bob", "flows", []View{{Name: "DNS", Params: map[string]string{"port": "53"}}}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}
	// Reopened: the views are kept, per user and explorer.
	v2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := v2.Get("alice", "sessions"); len(got) != 1 || got[0].Params["zone"] != "guest" {
		t.Fatalf("reopened: %+v", got)
	}
	if len(v2.Get("alice", "flows")) != 0 || len(v2.Get("bob", "sessions")) != 0 {
		t.Fatal("views leak across users or explorers")
	}
	// An empty list removes them; pruning drops removed users.
	if err := v2.Put("alice", "sessions", nil); err != nil || len(v2.Get("alice", "sessions")) != 0 {
		t.Fatalf("remove: %v", err)
	}
	if err := v2.Prune(map[string]bool{"alice": true}); err != nil || len(v2.Get("bob", "flows")) != 0 {
		t.Fatalf("prune: %v", err)
	}
	for name, bad := range map[string][]View{
		"empty name": {{Name: "", Params: map[string]string{}}},
		"long name":  {{Name: strings.Repeat("x", 61), Params: map[string]string{}}},
		"duplicate":  {{Name: "a", Params: map[string]string{}}, {Name: "a", Params: map[string]string{}}},
		"bad filter": {{Name: "a", Params: map[string]string{"Bad Key": "x"}}},
		"long value": {{Name: "a", Params: map[string]string{"q": strings.Repeat("x", 257)}}},
		"too many":   make([]View, MaxViews+1),
	} {
		if err := v2.Put("alice", "sessions", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := v2.Put("alice", "Bad View", nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad explorer: %v", err)
	}
}
