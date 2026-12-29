package vpprender

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/gshape"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Shaping and priority queues (ADR-0059): gshape shapes one direction of an interface below the
// line rate and orders the queue in four tins. A rule's priority reaches the shaper through its
// gdpi QoS class (qos.go).

// ShaperKey names one shaped direction of an interface.
type ShaperKey struct {
	Interface string
	Download  bool // the interface's ingress; false: its egress (upload)
}

func (k ShaperKey) String() string {
	if k.Download {
		return k.Interface + " download"
	}
	return k.Interface + " upload"
}

// Shaper is the rate of one shaped direction and the link overhead counted per packet.
type Shaper struct {
	Kbps     uint32
	Overhead uint16
}

// NoPriority marks a QoS class without a shaper tin.
const NoPriority uint8 = 0xff

// priorityTin numbers the policy's priorities as gshape's tins.
func priorityTin(p policy.Priority) uint8 {
	for i, q := range policy.Priorities {
		if q == p {
			return uint8(i)
		}
	}
	return NoPriority
}

// compileShapers fills st.Shapers from network.shapers. It runs after the interfaces exist in
// st (PPPoE included).
func compileShapers(cfg *appconfig.Config, st *State) appconfig.Problems {
	var probs appconfig.Problems
	for i, s := range cfg.Network.Shapers {
		ifc, ok := st.Interfaces[s.Interface]
		if !ok {
			probs = append(probs, problem(fmt.Sprintf("/network/shapers/%d/interface", i), "dataplane.shaper_interface",
				"interface %q is not in the data plane", s.Interface))
			continue
		}
		oh := s.Overhead(ifc.Kind == KindPPPoE)
		if s.UploadKbps > 0 {
			st.Shapers[ShaperKey{Interface: s.Interface}] = Shaper{Kbps: s.UploadKbps, Overhead: oh}
		}
		if s.DownloadKbps > 0 {
			st.Shapers[ShaperKey{Interface: s.Interface, Download: true}] = Shaper{Kbps: s.DownloadKbps, Overhead: oh}
		}
	}
	return probs
}

// priorityWarnings says, per rule with a priority, that it has no effect when nothing is shaped.
func priorityWarnings(cfg *appconfig.Config, st *State) appconfig.Problems {
	if cfg.Policy == nil || len(st.Shapers) > 0 {
		return nil
	}
	var probs appconfig.Problems
	for k, r := range cfg.Policy.Rules {
		if r.Enabled && r.Action == policy.ActionAllow && r.Priority != "" {
			probs = append(probs, warning(fmt.Sprintf("/policy/rules/%d/priority", k), "dataplane.priority_unshaped",
				"rule %q: a priority orders traffic on shaped interfaces only; no interface is shaped (network.shapers)", r.Name))
		}
	}
	return probs
}

// lowerShapers drops the shapers when VPP has no gshape plugin; forwarding is unchanged.
func lowerShapers(want *State, noShape bool) bool {
	if !noShape || len(want.Shapers) == 0 {
		return false
	}
	want.Shapers = map[ShaperKey]Shaper{}
	return true
}

func cloneShapers(m map[ShaperKey]Shaper) map[ShaperKey]Shaper {
	c := maps.Clone(m)
	if c == nil {
		c = map[ShaperKey]Shaper{}
	}
	return c
}

func sortedShaperKeys(m map[ShaperKey]Shaper) []ShaperKey {
	out := slices.Collect(maps.Keys(m))
	slices.SortFunc(out, func(a, b ShaperKey) int {
		if c := strings.Compare(a.Interface, b.Interface); c != 0 {
			return c
		}
		if a.Download == b.Download {
			return 0
		}
		if a.Download {
			return 1
		}
		return -1
	})
	return out
}

// setShaper programs (or with del removes) one shaped direction.
func (g *GoVPP) setShaper(ctx context.Context, k ShaperKey, s Shaper, del bool) error {
	sw, err := g.idx(k.Interface)
	if err != nil {
		return err
	}
	dir := uint8(0)
	if k.Download {
		dir = 1
	}
	_, err = gshape.NewServiceClient(g.conn).GshapeShaperSet(ctx, &gshape.GshapeShaperSet{IsAdd: !del,
		SwIfIndex: sw, Direction: dir, RateKbps: s.Kbps, OverheadBytes: s.Overhead})
	if err != nil {
		return fmt.Errorf("gshape shaper %s: %w", k, err)
	}
	return nil
}

func (g *GoVPP) shaperDump(ctx context.Context) ([]*gshape.GshapeShaperDetails, error) {
	s, err := gshape.NewServiceClient(g.conn).GshapeShaperDump(ctx, &gshape.GshapeShaperDump{})
	if err != nil {
		return nil, err
	}
	return collect(s.Recv)
}

// dumpShapers reads the shapers back; without the gshape plugin it sets NoShape.
func (g *GoVPP) dumpShapers(ctx context.Context, st *State) error {
	ds, err := g.shaperDump(ctx)
	if isUnknownMsg(err) {
		st.NoShape = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gshape_shaper_dump: %w", err)
	}
	for _, d := range ds {
		n := g.Name(uint32(d.SwIfIndex))
		if n == "" {
			continue
		}
		st.Shapers[ShaperKey{Interface: n, Download: d.Direction == 1}] = Shaper{Kbps: d.RateKbps, Overhead: d.OverheadBytes}
	}
	return nil
}

// ShaperTin is one class of a shaper: what it sent and dropped, its backlog, and the longest
// queueing delay since the previous read.
type ShaperTin struct {
	Class          policy.Priority `json:"class"`
	SentPackets    uint64          `json:"sent_packets"`
	SentBytes      uint64          `json:"sent_bytes" jsonschema:"description=Bytes sent\\, counting the link overhead"`
	CoDelDrops     uint64          `json:"codel_drops" jsonschema:"description=Packets dropped to keep the queue delay down"`
	OverflowDrops  uint64          `json:"overflow_drops" jsonschema:"description=Packets dropped because the queue was full"`
	ECNMarks       uint64          `json:"ecn_marks" jsonschema:"description=Packets of ECN-capable connections marked Congestion Experienced instead of dropped (RFC 3168)"`
	BacklogPackets uint32          `json:"backlog_packets"`
	BacklogBytes   uint32          `json:"backlog_bytes"`
	MaxDelayMicros uint32          `json:"max_delay_us" jsonschema:"description=Longest queueing delay of a sent packet since the previous read"`
}

// ShaperStatus is one shaped direction with its counters.
type ShaperStatus struct {
	Interface     string      `json:"interface"`
	Direction     string      `json:"direction" jsonschema:"enum=upload,enum=download"`
	RateKbps      uint32      `json:"rate_kbps"`
	OverheadBytes uint16      `json:"overhead_bytes"`
	Thread        uint32      `json:"thread" jsonschema:"description=VPP thread that runs the shaper"`
	LimitBytes    uint32      `json:"limit_bytes"`
	Tins          []ShaperTin `json:"classes"`
}

// ShaperStats reads the shapers and their counters; available is false without the gshape
// plugin.
func (g *GoVPP) ShaperStats(ctx context.Context) (stats []ShaperStatus, available bool, err error) {
	ds, err := g.shaperDump(ctx)
	if isUnknownMsg(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := make([]ShaperStatus, 0, len(ds))
	for _, d := range ds {
		n := g.Name(uint32(d.SwIfIndex))
		if n == "" {
			n = fmt.Sprintf("sw_if_index %d", d.SwIfIndex)
		}
		s := ShaperStatus{Interface: n, Direction: "upload", RateKbps: d.RateKbps, OverheadBytes: d.OverheadBytes,
			Thread: d.ThreadIndex, LimitBytes: d.LimitBytes}
		if d.Direction == 1 {
			s.Direction = "download"
		}
		for i, t := range d.Tins {
			if i >= len(policy.Priorities) {
				break
			}
			s.Tins = append(s.Tins, ShaperTin{Class: policy.Priorities[i], SentPackets: t.SentPackets, SentBytes: t.SentBytes,
				CoDelDrops: t.CodelDrops, OverflowDrops: t.OverflowDrops, ECNMarks: t.EcnMarks, BacklogPackets: t.BacklogPackets,
				BacklogBytes: t.BacklogBytes, MaxDelayMicros: t.MaxDelayUs})
		}
		out = append(out, s)
	}
	return out, true, nil
}
