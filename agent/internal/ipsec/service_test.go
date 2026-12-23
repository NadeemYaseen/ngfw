package ipsec

import (
	"testing"

	"github.com/gencore/ngfw/agent/internal/vpprender"
)

func TestRevoked(t *testing.T) {
	plan := func(users ...string) vpprender.IPsecPlan {
		ra := &vpprender.RemoteAccess{}
		for i := 0; i+1 < len(users); i += 2 {
			ra.Users = append(ra.Users, vpprender.RAUser{Name: users[i], Password: []byte(users[i+1])})
		}
		return vpprender.IPsecPlan{RemoteAccess: ra}
	}
	children := []Child{
		{Conn: raConn, User: "Alice", IKEID: "1"}, {Conn: raConn, User: "alice", IKEID: "1"},
		{Conn: raConn, User: "bob", IKEID: "2"}, {Conn: raConn, User: "carol", IKEID: "3"},
		{Conn: "gc-branch", User: "branch.example.com", IKEID: "4"},
	}
	before := plan("alice", "pw1", "bob", "pw2", "carol", "pw3")
	// bob removed, carol's password changed, alice unchanged; site-to-site peers untouched.
	got := revoked(&before, plan("alice", "pw1", "carol", "new"), children)
	if len(got) != 2 || got[0] != "bob" || got[1] != "carol" {
		t.Fatalf("revoked = %v", got)
	}
	// First load after a start: only users not in the plan.
	if got := revoked(nil, plan("alice", "x", "bob", "y", "carol", "z"), children); len(got) != 0 {
		t.Fatalf("revoked at start = %v", got)
	}
	// Remote access removed: everyone.
	if got := revoked(&before, vpprender.IPsecPlan{}, children); len(got) != 3 {
		t.Fatalf("revoked without remote access = %v", got)
	}
}
