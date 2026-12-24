package vpprender

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"

	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Capture (ADR-0060): gdpi copies the packets of flows whose rule has a capture profile to a
// shared-memory ring per thread, which gencore-agent capd writes to pcapng files. A rule's
// profile reaches gdpi as a field of its QoS class (qos.go), as limits and priority do.

// NoCapture marks a QoS class without a capture profile.
const NoCapture uint8 = 0xff

// MaxCaptureProfiles is gdpi's limit (GDPI_CAP_MAX_PROFILES).
const MaxCaptureProfiles = 64

// Default ring and window sizes per thread, MB (ADR-0060 §3, §4).
const (
	DefaultCaptureRingMB   = 16
	DefaultCaptureWindowMB = 16
)

// CaptureProfile is a profile as gdpi holds it.
type CaptureProfile struct {
	Snaplen uint16
	OnAlert bool
}

// Capture is gdpi's capture state.
type Capture struct {
	Enabled          bool
	RingMB, WindowMB uint32
	// Profiles by index: the position of the profile's name in sorted order.
	Profiles map[uint8]CaptureProfile
}

func newCapture() Capture { return Capture{Profiles: map[uint8]CaptureProfile{}} }

func (c Capture) clone() Capture {
	o := c
	o.Profiles = maps.Clone(c.Profiles)
	if o.Profiles == nil {
		o.Profiles = map[uint8]CaptureProfile{}
	}
	return o
}

// CaptureProfileIndex numbers the capture profiles by name (the index gdpi and capd share).
func CaptureProfileIndex(cfg *appconfig.Config) map[string]uint8 {
	names := make([]string, 0, len(cfg.Security.CaptureProfiles))
	for _, p := range cfg.Security.CaptureProfiles {
		names = append(names, p.Name)
	}
	sort.Strings(names)
	out := make(map[string]uint8, len(names))
	for i, n := range names {
		if i < MaxCaptureProfiles {
			out[n] = uint8(i)
		}
	}
	return out
}

// compileCapture fills st.Capture from security.capture_profiles; capture is on when a class
// captures (compileQoS ran first).
func compileCapture(cfg *appconfig.Config, st *State) {
	st.Capture = newCapture()
	index := CaptureProfileIndex(cfg)
	for _, p := range cfg.Security.CaptureProfiles {
		i, ok := index[p.Name]
		if !ok {
			continue
		}
		snap := p.Snaplen
		if snap == 0 {
			snap = 1600
		}
		st.Capture.Profiles[i] = CaptureProfile{Snaplen: uint16(snap), OnAlert: p.OnAlertOnly}
	}
	for _, c := range st.QoS.Classes {
		if c.Capture != NoCapture {
			st.Capture.Enabled = true
		}
	}
	if st.Capture.Enabled {
		st.Capture.RingMB, st.Capture.WindowMB = DefaultCaptureRingMB, DefaultCaptureWindowMB
	} else {
		st.Capture.Profiles = map[uint8]CaptureProfile{}
	}
}

// captureNotOnAllow warns about rules that name a capture profile but are not allow rules: their
// packets are dropped before gdpi sees them.
func captureNotOnAllow(r policy.Rule) bool {
	return r.CaptureProfile != "" && r.Action != policy.ActionAllow
}

// lowerCapture drops capture when VPP's gdpi has no capture messages; classes keep their other
// fields.
func lowerCapture(want *State, noCapture bool) bool {
	if !noCapture || !want.Capture.Enabled {
		return false
	}
	want.Capture = newCapture()
	for i, c := range want.QoS.Classes {
		c.Capture = NoCapture
		want.QoS.Classes[i] = c
	}
	return true
}

func sortedCaptureProfiles(m map[uint8]CaptureProfile) []uint8 {
	out := slices.Collect(maps.Keys(m))
	slices.Sort(out)
	return out
}

// dumpCapture reads gdpi's capture state; without the messages it sets NoCapture.
func (g *GoVPP) dumpCapture(ctx context.Context, st *State) error {
	c := gdpi.NewServiceClient(g.conn)
	r, err := c.GdpiCaptureGet(ctx, &gdpi.GdpiCaptureGet{})
	if isUnknownMsg(err) {
		st.NoCapture = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gdpi_capture_get: %w", err)
	}
	st.Capture.Enabled, st.Capture.RingMB, st.Capture.WindowMB = r.Enabled, r.RingMb, r.WindowMb
	ps, err := func() ([]*gdpi.GdpiCaptureProfileDetails, error) {
		s, err := c.GdpiCaptureProfileDump(ctx, &gdpi.GdpiCaptureProfileDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if err != nil {
		return fmt.Errorf("gdpi_capture_profile_dump: %w", err)
	}
	for _, p := range ps {
		st.Capture.Profiles[p.Index] = CaptureProfile{Snaplen: p.Snaplen, OnAlert: p.OnAlert}
	}
	return nil
}

func (g *GoVPP) execCapture(ctx context.Context, op Op) error {
	c := gdpi.NewServiceClient(g.conn)
	switch op.Kind {
	case OpCaptureOn:
		_, err := c.GdpiCaptureEnable(ctx, &gdpi.GdpiCaptureEnable{Enable: op.On, RingMb: op.Capture.RingMB, WindowMb: op.Capture.WindowMB})
		if err != nil {
			return fmt.Errorf("gdpi capture enable %t: %w", op.On, err)
		}
	case OpSetCaptureProfile, OpDelCaptureProfile:
		_, err := c.GdpiCaptureProfileSet(ctx, &gdpi.GdpiCaptureProfileSet{Index: op.CaptureIndex, IsAdd: op.Kind == OpSetCaptureProfile,
			Snaplen: op.CaptureProfile.Snaplen, OnAlert: op.CaptureProfile.OnAlert})
		if err != nil {
			return fmt.Errorf("gdpi capture profile %d: %w", op.CaptureIndex, err)
		}
	}
	return nil
}

// CaptureFlow tells gdpi that an alert named the flow with this 5-tuple (either direction):
// when its rule's profile captures on alerts, gdpi writes out the pre-alert window and captures
// what follows (ADR-0060 §3).
func (g *GoVPP) CaptureFlow(ctx context.Context, proto uint8, src, dst netip.Addr, sport, dport uint16) (found, captured bool, windowPackets uint32, session uint64, err error) {
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() {
		return false, false, 0, 0, fmt.Errorf("capture flow: %s and %s are of different families", src, dst)
	}
	r, err := gdpi.NewServiceClient(g.conn).GdpiCaptureFlow(ctx, &gdpi.GdpiCaptureFlow{Src: toAddress(src), Dst: toAddress(dst), SrcPort: sport, DstPort: dport, Proto: proto})
	if err != nil {
		return false, false, 0, 0, fmt.Errorf("gdpi_capture_flow: %w", err)
	}
	return r.Found, r.Captured, r.WindowPackets, r.SessionID, nil
}

// CaptureStats is gdpi's capture state and counters.
type CaptureStats struct {
	Available     bool   `json:"available"`
	Enabled       bool   `json:"enabled"`
	RingMB        uint32 `json:"ring_mb"`
	WindowMB      uint32 `json:"window_mb"`
	Generation    uint64 `json:"generation"`
	Records       uint64 `json:"records"`
	Dropped       uint64 `json:"dropped"`
	Alerts        uint64 `json:"alerts"`
	WindowPackets uint64 `json:"window_packets"`
}

// CaptureStats reads gdpi's capture counters; Available is false without the messages.
func (g *GoVPP) CaptureStats(ctx context.Context) (CaptureStats, error) {
	r, err := gdpi.NewServiceClient(g.conn).GdpiCaptureGet(ctx, &gdpi.GdpiCaptureGet{})
	if isUnknownMsg(err) {
		return CaptureStats{}, nil
	}
	if err != nil {
		return CaptureStats{}, fmt.Errorf("gdpi_capture_get: %w", err)
	}
	return CaptureStats{Available: true, Enabled: r.Enabled, RingMB: r.RingMb, WindowMB: r.WindowMb, Generation: r.Generation,
		Records: r.Records, Dropped: r.Dropped, Alerts: r.Alerts, WindowPackets: r.WindowPackets}, nil
}
