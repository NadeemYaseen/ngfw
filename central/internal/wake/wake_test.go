package wake

import (
	"context"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
)

func woken(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestHub(t *testing.T) {
	h := NewHub()
	a1, cancelA1, _ := h.Subscribe("a")
	a2, _, _ := h.Subscribe("a")
	b, cancelB, _ := h.Subscribe("b")
	if h.Waiting() != 3 {
		t.Fatalf("waiting %d", h.Waiting())
	}
	h.Notify("a")
	if !woken(a1) || !woken(a2) || woken(b) {
		t.Fatal("notify a must wake a's waits only")
	}
	cancelA1() // after the wake: harmless
	if h.Waiting() != 1 {
		t.Fatalf("woken waits must be removed: %d", h.Waiting())
	}
	cancelB()
	h.Notify(All)
	if woken(b) || h.Waiting() != 0 {
		t.Fatal("a cancelled wait must not be woken")
	}

	c, _, _ := h.Subscribe("c")
	d, _, _ := h.Subscribe("d")
	h.Notify(All)
	if !woken(c) || !woken(d) {
		t.Fatal("All must wake every device")
	}

	for i := range MaxPerDevice {
		if _, _, ok := h.Subscribe("e"); !ok {
			t.Fatalf("wait %d refused", i)
		}
	}
	if _, _, ok := h.Subscribe("e"); ok {
		t.Fatal("a wait beyond MaxPerDevice must be refused")
	}
}

// The triggers of migration 027 notify the listener for every change a device must fetch.
func TestListenTriggers(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	h := NewHub()
	dev := "6f1c2a3e-1b2c-4d5e-8f90-0000000000bb"
	other := "6f1c2a3e-1b2c-4d5e-8f90-0000000000cc"
	const tenant = "00000000-0000-0000-0000-000000000001" // the default tenant (025)
	for _, id := range []string{dev, other} {
		if _, err := pool.Exec(ctx, `INSERT INTO devices (id, name, tenant_id) VALUES ($1, $2, $3)`, id, "d-"+id[len(id)-2:], tenant); err != nil {
			t.Fatal(err)
		}
	}
	go Listen(ctx, pool, h, nil)
	// Listen wakes everyone once it listens; a wait that sees that wake knows it is ready.
	deadline := time.Now().Add(10 * time.Second)
	for {
		ch, cancel, _ := h.Subscribe("probe")
		select {
		case <-ch:
		case <-time.After(200 * time.Millisecond):
			cancel()
			if time.Now().After(deadline) {
				t.Fatal("listener did not start")
			}
			continue
		}
		break
	}

	expect := func(what string, wantDev, wantOther bool, sql string, args ...any) {
		t.Helper()
		d, cd, _ := h.Subscribe(dev)
		o, co, _ := h.Subscribe(other)
		defer cd()
		defer co()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		wait := func(ch <-chan struct{}, want bool) bool {
			if !want {
				time.Sleep(300 * time.Millisecond)
				return woken(ch)
			}
			select {
			case <-ch:
				return true
			case <-time.After(5 * time.Second):
				return false
			}
		}
		if got := wait(d, wantDev); got != wantDev {
			t.Fatalf("%s: device woken %v, want %v", what, got, wantDev)
		}
		if got := wait(o, wantOther); got != wantOther {
			t.Fatalf("%s: other device woken %v, want %v", what, got, wantOther)
		}
	}
	expect("deploy", true, false, `UPDATE devices SET desired_version = desired_version + 1 WHERE id = $1`, dev)
	expect("unrelated column", false, false, `UPDATE devices SET labels = '{"a":"b"}' WHERE id = $1`, dev)
	expect("rollout", true, true, `INSERT INTO rollouts (name, target, class, version, stages, created_by, tenant_id) VALUES ('r', 'os/x.raucb', 'os', '1', '[{"percent":100,"soak_minutes":0}]', 't', $1)`, tenant)
}
