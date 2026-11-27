// Package learned reads the routes FRR installed in the data-plane namespace (BGP and OSPF), so
// the firewall can place their prefixes in the zone of their egress interface (ADR-0048). The
// kernel table of the namespace is the source: linux-cp copies the same routes into VPP, and
// reading it needs no FRR interface.
package learned

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/gencore/ngfw/agent/internal/vpprender"
)

// Protocols are the route protocols (iproute2 names) whose routes are learned.
var Protocols = []string{"bgp", "ospf"}

// Runner runs a command and returns its standard output (tests replace it).
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

// Reader reads and keeps the learned routes.
type Reader struct {
	Netns string
	Run   Runner

	mu   sync.RWMutex
	last []vpprender.LearnedRoute
}

// New creates a reader for the namespace.
func New(netns string) *Reader { return &Reader{Netns: netns, Run: execRunner} }

// Routes returns the routes of the last successful Refresh.
func (r *Reader) Routes() []vpprender.LearnedRoute {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.last)
}

// Refresh reads the routes again and reports whether they changed.
func (r *Reader) Refresh(ctx context.Context) (bool, error) {
	var all []vpprender.LearnedRoute
	for _, fam := range []string{"-4", "-6"} {
		for _, p := range Protocols {
			out, err := r.Run(ctx, "ip", fam, "-j", "-n", r.Netns, "route", "show", "proto", p)
			if err != nil {
				return false, fmt.Errorf("reading %s routes: %w", p, err)
			}
			rs, err := Parse(out)
			if err != nil {
				return false, fmt.Errorf("reading %s routes: %w", p, err)
			}
			all = append(all, rs...)
		}
	}
	sortRoutes(all)
	all = slices.Compact(all)
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Equal(all, r.last) {
		return false, nil
	}
	r.last = all
	return true, nil
}

type route struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Nexthops []struct {
		Dev string `json:"dev"`
	} `json:"nexthops"`
}

// Parse turns `ip -j route show` output (either family) into learned routes, one per egress
// interface: an ECMP route yields one entry per path.
func Parse(out []byte) ([]vpprender.LearnedRoute, error) {
	if len(strings.TrimSpace(string(out))) == 0 {
		return nil, nil
	}
	var rs []route
	if err := json.Unmarshal(out, &rs); err != nil {
		return nil, err
	}
	var res []vpprender.LearnedRoute
	for _, r := range rs {
		dst := r.Dst
		var p netip.Prefix
		switch {
		case dst == "default":
			// A default route's family shows only in its gateway.
			p = netip.MustParsePrefix("0.0.0.0/0")
			if strings.Contains(r.Gateway, ":") {
				p = netip.MustParsePrefix("::/0")
			}
		case strings.Contains(dst, "/"):
			var err error
			if p, err = netip.ParsePrefix(dst); err != nil {
				continue
			}
		default:
			a, err := netip.ParseAddr(dst)
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		devs := []string{r.Dev}
		for _, nh := range r.Nexthops {
			devs = append(devs, nh.Dev)
		}
		for _, d := range devs {
			if d != "" {
				res = append(res, vpprender.LearnedRoute{Prefix: p.Masked(), Interface: d})
			}
		}
	}
	sortRoutes(res)
	return slices.Compact(res), nil
}

func sortRoutes(rs []vpprender.LearnedRoute) {
	slices.SortFunc(rs, func(a, b vpprender.LearnedRoute) int {
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c
		}
		if c := a.Prefix.Bits() - b.Prefix.Bits(); c != 0 {
			return c
		}
		return strings.Compare(a.Interface, b.Interface)
	})
}
