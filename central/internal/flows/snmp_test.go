package flows

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/tenancy"
)

// TestLiveSNMP needs GENCORE_SNMP_TARGET=host:port of a net-snmp agent with the v2c community
// gc-test-community and the v3 users gcv3 (SHA-256) and gcv3sha (SHA), both with auth
// "gc-auth-pass-1" and AES "gc-priv-pass-1".
func TestLiveSNMP(t *testing.T) {
	target := os.Getenv("GENCORE_SNMP_TARGET")
	if target == "" {
		t.Skip("GENCORE_SNMP_TARGET not set")
	}
	host, port, _ := strings.Cut(target, ":")
	p, _ := strconv.Atoi(port)
	ctx := tenancy.Default(context.Background())
	for _, c := range []SNMPCreds{
		{Version: "2c", Community: "gc-test-community"},
		{Version: "3", User: "gcv3", AuthProto: "SHA256", AuthPass: "gc-auth-pass-1", PrivProto: "AES", PrivPass: "gc-priv-pass-1"},
		{Version: "3", User: "gcv3sha", AuthProto: "SHA", AuthPass: "gc-auth-pass-1", PrivProto: "AES", PrivPass: "gc-priv-pass-1"},
	} {
		c.Target, c.Port = host, p
		ifs, err := PollInterfaces(ctx, c)
		if err != nil {
			t.Fatalf("v%s: %v", c.Version, err)
		}
		found := false
		for idx, i := range ifs {
			if i.Name == "lo" {
				found = true
			}
			if _, err := strconv.Atoi(idx); err != nil || i.Name == "" {
				t.Fatalf("v%s: %q %+v", c.Version, idx, i)
			}
		}
		if !found {
			t.Fatalf("v%s: no lo in %+v", c.Version, ifs)
		}
		t.Logf("v%s: %+v", c.Version, ifs)
	}
	bad := SNMPCreds{Target: host, Port: p, Version: "2c", Community: "wrong", Timeout: 500 * time.Millisecond}
	if _, err := PollInterfaces(ctx, bad); err == nil {
		t.Fatal("wrong community answered")
	}
}
