package oui

import "testing"

func TestLookup(t *testing.T) {
	if Len() < 30000 || Listed() == "" {
		t.Fatalf("table: %d blocks, listed %q", Len(), Listed())
	}
	for _, c := range []struct {
		mac, org string
		ok       bool
	}{
		{"28:6F:B9:00:00:01", "Nokia Shanghai Bell", true},
		{"28-6f-b9-12-34-56", "Nokia Shanghai Bell", true},
		{"2a:6f:b9:00:00:01", "", false}, // locally administered (randomized)
		{"29:6f:b9:00:00:01", "", false}, // group address
		{"not a mac", "", false},
	} {
		org, ok := Lookup(c.mac)
		if org != c.org || ok != c.ok {
			t.Errorf("Lookup(%q) = %q %v, want %q %v", c.mac, org, ok, c.org, c.ok)
		}
	}
}
