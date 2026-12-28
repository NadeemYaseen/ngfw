package alerting

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/license"
)

// DOC-04, ADR-0173: a device fires while its assigned licence expires within the rule's days or
// has expired.
func TestLicenseExpiringRule(t *testing.T) {
	if p, err := ParseParams("license_expiring", nil); err != nil || p.Days != 30 {
		t.Fatalf("default: %+v %v", p, err)
	}
	if _, err := ParseParams("license_expiring", json.RawMessage(`{"days":400}`)); err == nil {
		t.Fatal("more than a year accepted")
	}

	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	soon, later, none := "6f1c2a3e-1b2c-4d5e-8f90-0000000000c1", "6f1c2a3e-1b2c-4d5e-8f90-0000000000c2", "6f1c2a3e-1b2c-4d5e-8f90-0000000000c3"
	for i, id := range []string{soon, later, none} {
		_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: id, Name: []string{"lhr-fw-1", "fra-fw-2", "nyc-fw-3"}[i]})
		if _, err := st.Enroll(ctx, enrollReq(t, st, id), signer(t)); err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := license.Keyring{{ID: license.KeyID(pub), Public: pub}}
	now := time.Now().UTC()
	issue := func(id string, expires time.Time) *license.License {
		start := now.AddDate(-1, 0, 0)
		b, err := license.Sign(priv, license.Payload{ID: id, Customer: "Example", Kind: license.KindAppliance, Tier: license.TierVirtual, Appliances: 1,
			Features: []string{license.FeatureIPSUpdates}, IssuedAt: start, NotBefore: start, ExpiresAt: expires, GraceDays: 30})
		if err != nil {
			t.Fatal(err)
		}
		l, err := keys.Verify(b)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, a := range []struct {
		dev, id string
		exp     time.Time
	}{{soon, "GC-SOON", now.AddDate(0, 0, 10).Add(time.Hour)}, {later, "GC-LATER", now.AddDate(0, 0, 200)}} {
		if _, err := st.AddLicense(ctx, issue(a.id, a.exp), "test"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AssignLicense(ctx, a.dev, a.id, "test", now); err != nil {
			t.Fatal(err)
		}
	}
	rule, err := st.SaveRule(ctx, "", store.AlertRule{Name: "licences", Kind: "license_expiring", Params: json.RawMessage(`{"days":30}`), Severity: "warning", Enabled: true})
	if err != nil {
		t.Fatalf("rule kind refused by the database: %v", err)
	}
	subs, err := st.LicenseExpiringDevices(ctx, nil, 30)
	if err != nil || len(subs) != 1 || subs[0].ID != soon || subs[0].Value != 10 {
		t.Fatalf("subjects %+v %v", subs, err)
	}
	if m := licenseMessage(subs[0], 30); m != "device lhr-fw-1 licence expires in 10 days" {
		t.Errorf("message %q", m)
	}
	e := &Engine{St: st, Box: box, Log: slog.New(slog.DiscardHandler), Retry: time.Millisecond}
	defer e.Close()
	if err := e.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	active, _ := st.ActiveAlerts(ctx)
	if len(active) != 1 || active[0].RuleID != rule.ID || active[0].Subject != soon {
		t.Fatalf("active: %+v", active)
	}
	if m := licenseMessage(store.Subject{Name: "x", Value: -3}, 30); !strings.Contains(m, "expired 3 days ago") {
		t.Errorf("expired message %q", m)
	}
}
