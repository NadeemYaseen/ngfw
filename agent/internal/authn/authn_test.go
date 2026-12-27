package authn

import (
	"context"
	"errors"
	"testing"

	"github.com/gencore/ngfw/agent/internal/ldapdir"
	"github.com/gencore/ngfw/agent/internal/radclient"
	"github.com/gencore/ngfw/pkg/appconfig"
)

type fakeLDAP struct {
	users map[string][]string // user → groups; password "pw"
	down  bool
}

func (f *fakeLDAP) Authenticate(_ context.Context, user, password string) (ldapdir.Result, error) {
	if f.down {
		return ldapdir.Result{}, ldapdir.ErrUnavailable
	}
	g, ok := f.users[user]
	if !ok || password != "pw" {
		return ldapdir.Result{}, ldapdir.ErrCredentials
	}
	return ldapdir.Result{DN: "uid=" + user, Groups: g}, nil
}

func (f *fakeLDAP) Cached(user string) ([]string, bool) {
	g, ok := f.users[user]
	return g, ok
}

// LDAP users (ADR-0152): admitted by a named group only ("*" is the appliance's own users),
// after the appliance's directory; a directory that is down is "no answer".
func TestLDAPUsers(t *testing.T) {
	cfg := &appconfig.Config{Identity: &appconfig.Identity{LDAP: &appconfig.LDAP{Servers: []string{"ldaps://dc"}}}}
	f := &fakeLDAP{users: map[string][]string{"alice": {"Finance"}, "bob": {"Staff"}}}
	c := &Checker{LDAP: f}
	p := Policy{Service: appconfig.ServicePortal, Groups: []string{"*", "finance"}}
	ctx := context.Background()
	if m, n, err := c.Check(ctx, cfg, p, Attempt{User: "alice", Password: "pw"}); err != nil || m != MethodLDAP || n != "alice" {
		t.Fatalf("alice: %s %s %v", m, n, err)
	}
	for _, a := range []Attempt{{User: "alice", Password: "nope"}, {User: "bob", Password: "pw"}, {User: "mallory", Password: "pw"}} {
		if _, _, err := c.Check(ctx, cfg, p, a); !errors.Is(err, ErrCredentials) {
			t.Errorf("%+v: %v", a, err)
		}
	}
	if _, _, err := c.Check(ctx, cfg, Policy{Groups: []string{"*"}}, Attempt{User: "alice", Password: "pw"}); !errors.Is(err, ErrCredentials) {
		t.Errorf(`"*" admitted an LDAP user: %v`, err)
	}
	f.down = true
	if _, _, err := c.Check(ctx, cfg, p, Attempt{User: "alice", Password: "pw"}); !errors.Is(err, radclient.ErrNoAnswer) {
		t.Errorf("directory down: %v", err)
	}
	f.down = false
	if !c.Admitted(cfg, p, MethodLDAP, "alice") || !c.Admitted(cfg, p, MethodLDAP, "carol") {
		t.Error("alice (cached, admitted) or carol (not cached yet) not admitted")
	}
	f.users["alice"] = nil // removed from her groups
	if c.Admitted(cfg, p, MethodLDAP, "alice") {
		t.Error("alice admitted without an admitted group")
	}
	if c.Admitted(&appconfig.Config{}, p, MethodLDAP, "bob") {
		t.Error("LDAP user admitted after the directory was removed")
	}
}
