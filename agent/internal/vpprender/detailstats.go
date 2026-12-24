package vpprender

import (
	"context"
	"fmt"
	"strings"

	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
)

// EnsureDetailedStats turns on VPP's per-type receive counters (unicast, multicast, broadcast)
// on the named owned interfaces that lack them, for the L2 guard's broadcast storm detection
// (FW-14, ADR-0103). VPP keeps no broadcast counter otherwise. Enabling is not idempotent in VPP
// (a second enable adds the stats-collect feature again and counts twice), so each interface's
// feature list is read first; this also re-enables the counters on an interface that was
// re-created or after VPP restarted. Unknown names are skipped.
func (g *GoVPP) EnsureDetailedStats(ctx context.Context, names []string) error {
	ifc := interfaces.NewServiceClient(g.conn)
	for _, name := range names {
		sw, err := g.idx(name)
		if err != nil {
			continue
		}
		ds, err := ifc.SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: sw})
		if err != nil {
			return err
		}
		all, err := collect(ds.Recv)
		if err != nil || len(all) == 0 {
			return fmt.Errorf("interface %s: %v", name, err)
		}
		out, err := g.cli(ctx, "show interface features "+all[0].InterfaceName)
		if err != nil {
			return err
		}
		if strings.Contains(out, "stats-collect-rx") {
			continue
		}
		if _, err := ifc.CollectDetailedInterfaceStats(ctx, &interfaces.CollectDetailedInterfaceStats{SwIfIndex: sw, EnableDisable: true}); err != nil {
			return fmt.Errorf("detailed stats on %s: %w", name, err)
		}
	}
	return nil
}
