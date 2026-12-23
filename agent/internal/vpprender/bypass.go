package vpprender

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// IPS flow bypass (ADR-0090): per IPS profile, gdpi stops marking a flow for inspection once it
// carried a number of bytes or was identified as one of the profile's applications.

// IPSBypass is one IPS profile's bypass policy in gdpi, by the profile's position in
// security.ips_profiles (the index of ADR-0054).
type IPSBypass struct {
	Bytes uint64 // 0 never
	Apps  string // nDPI names, comma-separated, as gdpi_app_rule_set takes them
}

// BypassCount is what gdpi bypassed for one profile since VPP started.
type BypassCount struct {
	Profile       uint8
	IPSBypass     IPSBypass
	BySize, ByApp uint64
}

// compileBypass sets the bypass policies of the profiles that have one, while gdpi runs.
func compileBypass(cfg *appconfig.Config, st *State) {
	st.Bypass = map[uint8]IPSBypass{}
	if cfg.Security.DPI.Disabled {
		return
	}
	for i, p := range cfg.Security.IPSProfiles {
		if i >= appconfig.MaxIPSProfiles || (p.BypassAfterMB <= 0 && len(p.BypassApps) == 0) {
			continue
		}
		st.Bypass[uint8(i)] = IPSBypass{Bytes: uint64(max(p.BypassAfterMB, 0)) << 20, Apps: strings.Join(p.BypassApps, ",")}
	}
}

// diffBypass sets changed policies and clears those no longer wanted.
func diffBypass(cur, want *State, add func(Op)) {
	if cur.NoDPI || cur.NoBypass {
		return
	}
	for _, k := range slices.Sorted(maps.Keys(want.Bypass)) {
		if c, ok := cur.Bypass[k]; !ok || c != want.Bypass[k] {
			add(Op{Kind: OpSetIPSBypass, Profile: k, Bypass: want.Bypass[k]})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(cur.Bypass)) {
		if _, ok := want.Bypass[k]; !ok {
			add(Op{Kind: OpSetIPSBypass, Profile: k}) // zero clears it
		}
	}
}

// bypassCounts reads gdpi's bypass policies and counters; ok is false when gdpi has no bypass
// messages (older than 0.12.0).
func (g *GoVPP) bypassCounts(ctx context.Context) (out []BypassCount, ok bool, err error) {
	s, err := gdpi.NewServiceClient(g.conn).GdpiIpsBypassDump(ctx, &gdpi.GdpiIpsBypassDump{})
	var ds []*gdpi.GdpiIpsBypassDetails
	if err == nil {
		ds, err = collect(s.Recv)
	}
	if isUnknownMsg(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("gdpi_ips_bypass_dump: %w", err)
	}
	for _, d := range ds {
		out = append(out, BypassCount{Profile: d.Profile, IPSBypass: IPSBypass{Bytes: d.Bytes, Apps: d.Apps}, BySize: d.BypassedSize, ByApp: d.BypassedApp})
	}
	return out, true, nil
}

// dumpBypass reads the policies into st.Bypass.
func (g *GoVPP) dumpBypass(ctx context.Context, st *State) error {
	cs, ok, err := g.bypassCounts(ctx)
	if err != nil {
		return err
	}
	st.NoBypass = !ok
	for _, c := range cs {
		if c.IPSBypass != (IPSBypass{}) {
			st.Bypass[c.Profile] = c.IPSBypass
		}
	}
	return nil
}

// BypassCounts reports, per IPS profile index, the bypass policy and the flows bypassed.
func (g *GoVPP) BypassCounts(ctx context.Context) ([]BypassCount, error) {
	cs, _, err := g.bypassCounts(ctx)
	return cs, err
}

func (g *GoVPP) execBypass(ctx context.Context, op Op) error {
	req := &gdpi.GdpiIpsBypassSet{Profile: op.Profile, Bytes: op.Bypass.Bytes, Apps: op.Bypass.Apps}
	if _, err := gdpi.NewServiceClient(g.conn).GdpiIpsBypassSet(ctx, req); err != nil {
		return fmt.Errorf("gdpi ips bypass of profile %d (%q): %w (VPP's log names an unknown application)", op.Profile, op.Bypass.Apps, err)
	}
	return nil
}
