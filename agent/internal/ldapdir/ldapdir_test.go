package ldapdir

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestNames(t *testing.T) {
	for in, want := range map[string][2]string{
		"alice":             {"alice", "alice"},
		`CORP\alice`:        {"alice", "alice"},
		"alice@corp.local":  {"alice", "alice@corp.local"},
		`CORP\bob@corp.loc`: {"bob", "bob@corp.loc"},
	} {
		if s, f := Names(in); s != want[0] || f != want[1] {
			t.Errorf("%q: %q %q", in, s, f)
		}
	}
	l := &appconfig.LDAP{}
	if f := userFilter(l, "a*)(uid=*"); f != `(&(objectClass=person)(sAMAccountName=a\2a\29\28uid=\2a))` {
		t.Errorf("escaped filter: %s", f)
	}
	if f := userFilter(&appconfig.LDAP{UserAttribute: "uid"}, "alice@corp"); f != "(&(objectClass=person)(|(uid=alice)(uid=alice@corp)(userPrincipalName=alice@corp)))" {
		t.Errorf("realm filter: %s", f)
	}
	if g := groupName("CN=Finance\\, EU,OU=Groups,DC=corp,DC=example"); g != "Finance, EU" {
		t.Errorf("group name: %q", g)
	}
	if g := groupName("OU=Groups,DC=corp"); g != "" {
		t.Errorf("not a CN: %q", g)
	}
	if got := tidy([]string{"b", "", "A", "a", "B"}); !slices.Equal(got, []string{"A", "b"}) {
		t.Errorf("tidy: %v", got)
	}
}

// testLDAP is the server of tools/ldap-dev/slapd.sh: GENCORE_LDAP_CA names its CA file.
func testLDAP(t *testing.T) *appconfig.LDAP {
	t.Helper()
	caFile := os.Getenv("GENCORE_LDAP_CA")
	if caFile == "" {
		t.Skip("GENCORE_LDAP_CA not set (tools/ldap-dev/slapd.sh)")
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	return &appconfig.LDAP{Servers: []string{"ldaps://localhost:16360"}, CA: string(ca), BindDN: "cn=svc-fw,dc=corp,dc=example",
		BindPassword: "secret://ldap-bind", BaseDN: "dc=corp,dc=example", UserAttribute: "uid"}
}

func secrets(ref string) (string, error) {
	if ref == "secret://ldap-bind" {
		return "svcpass", nil
	}
	return "", errors.New("no such secret")
}

// TestRealDirectory runs against OpenLDAP 2.6: lookups (groupOfNames and posixGroup without
// the memberof overlay), realms, StartTLS, failover, passwords and the background cache.
func TestRealDirectory(t *testing.T) {
	l := testLDAP(t)
	ctx := context.Background()
	r, err := Lookup(ctx, l, secrets, "alice")
	if err != nil || r.DN != "uid=alice,ou=people,dc=corp,dc=example" || !slices.Equal(r.Groups, []string{"Finance", "Staff"}) {
		t.Fatalf("alice: %+v %v", r, err)
	}
	if r, err = Lookup(ctx, l, secrets, `CORP\bob`); err != nil || !slices.Equal(r.Groups, []string{"Staff", "wifi"}) {
		t.Fatalf("bob: %+v %v", r, err)
	}
	if _, err = Lookup(ctx, l, secrets, "mallory"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
	if _, err = Lookup(ctx, l, secrets, "*"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a wildcard must not match: %v", err)
	}
	// StartTLS on 389, after a server that does not answer.
	st := *l
	st.Servers, st.StartTLS = []string{"ldap://127.0.0.1:1", "ldap://localhost:13890"}, true
	if r, err = Lookup(ctx, &st, secrets, "alice"); err != nil || len(r.Groups) != 2 {
		t.Fatalf("StartTLS with failover: %+v %v", r, err)
	}
	// The server's certificate must chain to the CA.
	bad := *l
	bad.CA = ""
	if _, err = Lookup(ctx, &bad, secrets, "alice"); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted certificate accepted: %v", err)
	}
	wrong := *l
	wrong.BindPassword = "secret://nope"
	if _, err = Lookup(ctx, &wrong, secrets, "alice"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing bind secret: %v", err)
	}

	if r, err = Authenticate(ctx, l, secrets, "alice", "alicepw"); err != nil || len(r.Groups) != 2 {
		t.Fatalf("alice's password: %+v %v", r, err)
	}
	for _, pw := range []string{"wrong", ""} {
		if _, err = Authenticate(ctx, l, secrets, "alice", pw); !errors.Is(err, ErrCredentials) {
			t.Fatalf("password %q: %v", pw, err)
		}
	}
	if _, err = Authenticate(ctx, l, secrets, "mallory", "x"); !errors.Is(err, ErrCredentials) {
		t.Fatalf("unknown user: %v", err)
	}

	// The cache: the first call queues, the lookup fills it, Changed fires.
	var changed atomic.Int32
	var cur atomic.Pointer[appconfig.LDAP]
	cur.Store(l)
	d := New(Options{Config: cur.Load, Secret: secrets, Changed: func() { changed.Add(1) }})
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go d.Run(rctx)
	if g := d.Groups("alice"); g != nil {
		t.Fatalf("first call: %v", g)
	}
	deadline := time.Now().Add(10 * time.Second)
	for changed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if g := d.Groups("ALICE"); !slices.Equal(g, []string{"Finance", "Staff"}) {
		t.Fatalf("cached: %v", g)
	}
	if st := d.Status(); st == nil || st.Cached != 1 || st.Error != "" {
		t.Fatalf("status: %+v", st)
	}
	// Unreachable: groups stay, the status says why.
	down := *l
	down.Servers = []string{"ldaps://127.0.0.1:1"}
	d.mu.Lock()
	d.key = settingsKey(&down) // same cache, servers gone
	d.cache["alice"] = entry{groups: []string{"Finance", "Staff"}, found: true}
	d.mu.Unlock()
	cur.Store(&down)
	d.lookupOne(ctx, "alice")
	if g := d.Groups("alice"); len(g) != 2 {
		t.Fatalf("groups lost while the directory is down: %v", g)
	}
	if st := d.Status(); st == nil || !strings.Contains(st.Error, "not available") {
		t.Fatalf("status while down: %+v", st)
	}
	// Other settings: the cache is emptied.
	other := *l
	other.BaseDN = "ou=people,dc=corp,dc=example"
	cur.Store(&other)
	if g := d.Groups("alice"); g != nil {
		t.Fatalf("cache kept across settings: %v", g)
	}
	cur.Store(nil)
	if d.Status() != nil || d.Groups("alice") != nil {
		t.Fatal("no directory, yet groups")
	}
}
