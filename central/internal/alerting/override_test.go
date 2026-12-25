package alerting

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/enroll"
)

func TestLocalOverrideRule(t *testing.T) {
	if p, err := ParseParams("local_override", nil); err != nil || p.Minutes != 1440 {
		t.Fatalf("default: %+v %v", p, err)
	}
	if _, err := ParseParams("local_override", json.RawMessage(`{"minutes":50000}`)); err == nil {
		t.Fatal("more than 30 days accepted")
	}

	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	old, fresh := "6f1c2a3e-1b2c-4d5e-8f90-0000000000b1", "6f1c2a3e-1b2c-4d5e-8f90-0000000000b2"
	for i, id := range []string{old, fresh} {
		_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: id, Name: []string{"lhr-fw-1", "fra-fw-2"}[i]})
		if _, err := st.Enroll(ctx, enrollReq(t, st, id), signer(t)); err != nil {
			t.Fatal(err)
		}
	}
	since := func(ago time.Duration) enroll.Heartbeat {
		hb := heartbeat()
		hb.LocalOverride = &enroll.LocalOverride{Since: time.Now().Add(-ago).UTC(), By: "admin", Reason: "freeze"}
		return hb
	}
	if err := st.RecordHeartbeat(ctx, old, since(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_ = st.RecordHeartbeat(ctx, fresh, since(10*time.Minute))

	rule, err := st.SaveRule(ctx, "", store.AlertRule{Name: "long override", Kind: "local_override", Params: json.RawMessage(`{"minutes":120}`), Severity: "warning", Enabled: true})
	if err != nil {
		t.Fatalf("rule kind refused by the database: %v", err)
	}
	e := &Engine{St: st, Box: box, Log: slog.New(slog.DiscardHandler), Retry: time.Millisecond}
	defer e.Close()
	if err := e.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	active, _ := st.ActiveAlerts(ctx)
	if len(active) != 1 || active[0].RuleID != rule.ID || active[0].Subject != old {
		t.Fatalf("active: %+v", active)
	}

	// The operator turns the override off: the next heartbeat carries none and the alert resolves.
	_ = st.RecordHeartbeat(ctx, old, heartbeat())
	if err := e.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if active, _ := st.ActiveAlerts(ctx); len(active) != 0 {
		t.Fatalf("still active: %+v", active)
	}
}
