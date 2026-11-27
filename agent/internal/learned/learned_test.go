package learned

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	// Captured on the lab appliance (FRR 10.3, 2026-11-27), plus an ECMP and a default route.
	out := `[{"dst":"172.31.99.0/24","nhid":14,"gateway":"10.2.0.10","dev":"wan","metric":20,"flags":[]},
	 {"dst":"default","gateway":"10.2.0.10","dev":"wan","metric":20,"flags":[]},
	 {"dst":"198.51.100.7","nhid":15,"metric":20,"flags":[],"nexthops":[{"gateway":"10.2.0.10","dev":"wan","weight":1},{"gateway":"10.3.0.10","dev":"wan2","weight":1}]},
	 {"dst":"default","gateway":"fe80::1","dev":"wan","metric":20,"flags":[]}]`
	rs, err := Parse([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(rs)
	want := "[{0.0.0.0/0 wan} {172.31.99.0/24 wan} {198.51.100.7/32 wan} {198.51.100.7/32 wan2} {::/0 wan}]"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if rs, err := Parse([]byte("[]")); err != nil || len(rs) != 0 {
		t.Fatalf("empty: %v %v", rs, err)
	}
}

func TestRefreshReportsChanges(t *testing.T) {
	answer := `[{"dst":"172.31.99.0/24","gateway":"10.2.0.10","dev":"wan"}]`
	r := &Reader{Netns: "dataplane", Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		if strings.Contains(cmd, "-4") && strings.HasSuffix(cmd, "proto bgp") && strings.Contains(cmd, "-n dataplane") {
			return []byte(answer), nil
		}
		return []byte("[]"), nil
	}}
	ctx := context.Background()
	if changed, err := r.Refresh(ctx); err != nil || !changed || len(r.Routes()) != 1 {
		t.Fatalf("first refresh: %v %v %v", changed, err, r.Routes())
	}
	if changed, _ := r.Refresh(ctx); changed {
		t.Fatal("unchanged routes reported as a change")
	}
	answer = "[]"
	if changed, _ := r.Refresh(ctx); !changed || len(r.Routes()) != 0 {
		t.Fatalf("withdrawn route: %v %v", changed, r.Routes())
	}
}
