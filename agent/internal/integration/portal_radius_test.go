package integration

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/access"
	"github.com/gencore/ngfw/agent/internal/radclient"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestPortalRADIUS: a captive-portal login checked by a real RADIUS server (FreeRADIUS 3.2 with
// user alice/s3cret and secret testing123, GENCORE_FREERADIUS=host:port) through the access
// service, as the portal asks it (FW-15, ADR-0112). FreeRADIUS answers with a
// Message-Authenticator, which the client requires.
func TestPortalRADIUS(t *testing.T) {
	srv := os.Getenv("GENCORE_FREERADIUS")
	if srv == "" {
		t.Skip("GENCORE_FREERADIUS not set")
	}
	ap, err := netip.ParseAddrPort(srv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cl := &radclient.Client{Timeout: 2 * time.Second, Tries: 1}
	servers := []radclient.Server{{Addr: ap, Secret: []byte("testing123")}}
	if err := cl.Authenticate(ctx, servers, radclient.Request{User: "alice", Password: "s3cret", CallingStation: "02-00-00-00-00-01"}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := cl.Authenticate(ctx, servers, radclient.Request{User: "alice", Password: "wrong"}); !errors.Is(err, radclient.ErrRejected) {
		t.Fatalf("reject: %v", err)
	}

	cfg := &appconfig.Config{Policy: &policy.Policy{}}
	cfg.Identity = &appconfig.Identity{AccessControl: &appconfig.AccessControl{Zones: []string{"guest"}, Mode: appconfig.AccessPortal,
		Portal: &appconfig.CaptivePortal{RADIUS: []appconfig.PortalRADIUS{{Address: ap.Addr().String(), Port: int(ap.Port()), Secret: "secret://portal/radius"}}}}}
	st, _ := access.Open(filepath.Join(t.TempDir(), "state.json"), nil)
	svc := access.NewService(access.Options{Store: st, Config: func() *appconfig.Config { return cfg }, RADIUS: cl,
		MACOf:  func(netip.Addr) string { return "02:00:00:00:00:01" },
		Secret: func(string) (string, error) { return "testing123", nil }})
	r := svc.Handle(ctx, access.Request{Op: "login", Client: "10.0.2.50", User: "alice", Password: "s3cret"})
	if r.Error != "" || r.State != access.StateAuthorized || r.User != "alice" {
		t.Fatalf("portal login: %+v", r)
	}
	if got := st.Authorized(func(string) []netip.Addr { return []netip.Addr{netip.MustParseAddr("10.0.2.50")} }); len(got) != 1 {
		t.Fatalf("authorized %v", got)
	}
	if s := st.Sessions(); len(s) != 1 || s[0].Method != access.MethodRADIUS {
		t.Fatalf("session %+v", s)
	}
}
