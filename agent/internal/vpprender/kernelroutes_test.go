package vpprender

import (
	"context"
	"net/netip"
	"testing"

	"github.com/gencore/ngfw/agent/internal/hostroute"
)

// fakeKernelRoutes answers KernelRoutes from a script, one step per call, and records deletes.
type fakeKernelRoutes struct {
	Dataplane
	steps   [][]KernelRoute
	calls   int
	deleted []netip.Prefix
}

func (f *fakeKernelRoutes) KernelRoutes(_ context.Context, _ uint32, _ bool) ([]KernelRoute, error) {
	i := min(f.calls, len(f.steps)-1)
	f.calls++
	return f.steps[i], nil
}

func (f *fakeKernelRoutes) DeleteKernelRoute(_ context.Context, _ uint32, r KernelRoute) error {
	f.deleted = append(f.deleted, r.Prefix)
	return nil
}

func TestSettleKernelRoutes(t *testing.T) {
	pool, other, aggregate := netip.MustParsePrefix("100.64.0.0/24"), netip.MustParsePrefix("10.9.0.0/16"), netip.MustParsePrefix("100.65.0.0/24")
	gone := []hostroute.Route{{Prefix: pool, Dev: "subs", Metric: 1}, {Prefix: aggregate, Dev: "subs", Metric: 1}}
	f := &fakeKernelRoutes{steps: [][]KernelRoute{
		// linux-cp has not handled the withdrawal yet: the pool still forwards.
		{{Prefix: pool, Src: 30, Live: true}, {Prefix: other, Src: 30}},
		// Then only VPP's special drop path is left of it. The aggregate is a blackhole the
		// kernel still has (FRR's, say), and the other prefix was not withdrawn.
		{{Prefix: pool, Src: 30}, {Prefix: aggregate, Src: 30, Drop: true}, {Prefix: other, Src: 30}},
	}}
	left, err := settleKernelRoutes(context.Background(), f, gone)
	if err != nil || len(left) != 0 {
		t.Fatalf("left %v, %v", left, err)
	}
	if f.calls < 2 || len(f.deleted) != 1 || f.deleted[0] != pool {
		t.Fatalf("after %d reads, deleted %v; want the pool's copy only, once it no longer forwards", f.calls, f.deleted)
	}

	// Still live after the wait: reported, nothing deleted.
	f = &fakeKernelRoutes{steps: [][]KernelRoute{{{Prefix: pool, Src: 30, Live: true}}}}
	if left, _ := settleKernelRoutes(context.Background(), f, gone[:1]); len(left) != 1 || len(f.deleted) != 0 {
		t.Fatalf("left %v, deleted %v", left, f.deleted)
	}

	// A data plane without linux-cp access, or nothing withdrawn: nothing to do.
	if left, err := settleKernelRoutes(context.Background(), NewFakeDataplane(), gone); left != nil || err != nil {
		t.Fatalf("fake data plane: %v %v", left, err)
	}
}
