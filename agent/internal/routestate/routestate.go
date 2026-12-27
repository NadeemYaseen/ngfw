// Package routestate reads the state of the routing daemons (FRR in the data-plane namespace):
// BGP sessions and OSPF adjacencies, for Network › Routing (UI-03, ADR-0048).
package routestate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/runner"
)

// BGPPeer is one BGP session.
type BGPPeer struct {
	Address     string `json:"address"`
	Family      string `json:"family" jsonschema:"enum=ipv4,enum=ipv6"`
	RemoteAS    uint32 `json:"remote_as"`
	Description string `json:"description,omitempty"`
	// State is FRR's: Idle, Connect, Active, OpenSent, OpenConfirm, Established.
	State         string `json:"state"`
	UptimeSeconds int64  `json:"uptime_seconds" jsonschema:"description=Time in the current state when Established"`
	PrefixesIn    int    `json:"prefixes_received"`
	PrefixesOut   int    `json:"prefixes_sent"`
	MessagesIn    int    `json:"messages_received"`
	MessagesOut   int    `json:"messages_sent"`
	// BFD is the BFD session state (up, down, init, ...) when the neighbor uses BFD.
	BFD             string `json:"bfd,omitempty"`
	ConnectionsUp   int    `json:"connections_established"`
	ConnectionsLost int    `json:"connections_dropped"`
}

// OSPFNeighbor is one OSPF adjacency.
type OSPFNeighbor struct {
	RouterID  string `json:"router_id"`
	Address   string `json:"address"`
	Interface string `json:"interface"`
	// State is FRR's, e.g. Full/DR, 2-Way/DROther.
	State string `json:"state"`
	// BFD is the BFD session state (up, down, init, ...) when the area uses BFD.
	BFD string `json:"bfd,omitempty"`
}

// Status is the routing state.
type Status struct {
	// Running is false when FRR is not running (no routing configured, or it failed).
	Running  bool           `json:"running"`
	RouterID string         `json:"router_id,omitempty"`
	LocalAS  uint32         `json:"local_as,omitempty"`
	BGP      []BGPPeer      `json:"bgp"`
	OSPF     []OSPFNeighbor `json:"ospf"`
	TakenAt  time.Time      `json:"taken_at"`
}

// Runner runs a command and returns its standard output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Reader reads the state through vtysh in the namespace.
type Reader struct {
	Netns string
	Run   Runner
}

// New creates a reader.
func New(netns string) *Reader {
	return &Reader{Netns: netns, Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).Output()
	}}
}

// ErrNotRunning means FRR's daemons cannot be reached.
var ErrNotRunning = errors.New("routing daemons not running")

func (r *Reader) vtysh(ctx context.Context, cmd string) ([]byte, error) {
	out, err := r.Run(ctx, "ip", "netns", "exec", r.Netns, "vtysh", "-c", cmd)
	if err != nil {
		if runner.Exited(err) || errors.Is(err, exec.ErrNotFound) {
			return nil, ErrNotRunning
		}
		return nil, err
	}
	return out, nil
}

// Read returns the current state. FRR not running is not an error: Running is false.
func (r *Reader) Read(ctx context.Context) (*Status, error) {
	st := &Status{BGP: []BGPPeer{}, OSPF: []OSPFNeighbor{}, TakenAt: time.Now().UTC()}
	for _, fam := range []string{"ipv4", "ipv6"} {
		out, err := r.vtysh(ctx, "show bgp "+fam+" unicast summary json")
		if errors.Is(err, ErrNotRunning) {
			return st, nil
		}
		if err != nil {
			return nil, err
		}
		st.Running = true
		if err := parseBGP(out, fam, st); err != nil {
			return nil, fmt.Errorf("bgp %s summary: %w", fam, err)
		}
	}
	out, err := r.vtysh(ctx, "show ip ospf neighbor json")
	switch {
	case errors.Is(err, ErrNotRunning):
	case err != nil:
		return nil, err
	default:
		if err := parseOSPF(out, st); err != nil {
			return nil, fmt.Errorf("ospf neighbors: %w", err)
		}
	}
	// BFD sessions (bfdd may not run: then no state), by the BGP or OSPF neighbor's address.
	if out, err := r.vtysh(ctx, "show bfd peers json"); err == nil {
		bfd := parseBFD(out)
		for i := range st.BGP {
			st.BGP[i].BFD = bfd[st.BGP[i].Address]
		}
		for i := range st.OSPF {
			st.OSPF[i].BFD = bfd[st.OSPF[i].Address]
		}
	}
	sort.Slice(st.BGP, func(i, j int) bool { return st.BGP[i].Address < st.BGP[j].Address })
	sort.Slice(st.OSPF, func(i, j int) bool { return st.OSPF[i].RouterID < st.OSPF[j].RouterID })
	return st, nil
}

// parseBGP reads `show bgp <afi> unicast summary json` (FRR 10). The output is the summary
// object itself, or wrapped in its address family ("ipv4Unicast") for `show bgp summary json`;
// both are accepted. No BGP gives {}.
func parseBGP(out []byte, family string, st *Status) error {
	type peer struct {
		RemoteAS        uint32 `json:"remoteAs"`
		State           string `json:"state"`
		UptimeMsec      int64  `json:"peerUptimeMsec"`
		PfxRcd          int    `json:"pfxRcd"`
		PfxSnt          int    `json:"pfxSnt"`
		MsgRcvd         int    `json:"msgRcvd"`
		MsgSent         int    `json:"msgSent"`
		Desc            string `json:"desc"`
		ConnEstablished int    `json:"connectionsEstablished"`
		ConnDropped     int    `json:"connectionsDropped"`
	}
	type summary struct {
		RouterID string          `json:"routerId"`
		AS       uint32          `json:"as"`
		Peers    map[string]peer `json:"peers"`
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(out, &raw); err != nil {
		return err
	}
	body := out
	for k, v := range raw {
		if strings.HasSuffix(k, "Unicast") {
			body = v
		}
	}
	var s summary
	if err := json.Unmarshal(body, &s); err != nil {
		return err
	}
	if s.RouterID != "" {
		st.RouterID, st.LocalAS = s.RouterID, s.AS
	}
	for addr, p := range s.Peers {
		b := BGPPeer{Address: addr, Family: family, RemoteAS: p.RemoteAS, Description: p.Desc, State: p.State,
			PrefixesIn: p.PfxRcd, PrefixesOut: p.PfxSnt, MessagesIn: p.MsgRcvd, MessagesOut: p.MsgSent,
			ConnectionsUp: p.ConnEstablished, ConnectionsLost: p.ConnDropped}
		if p.State == "Established" {
			b.UptimeSeconds = p.UptimeMsec / 1000
		}
		st.BGP = append(st.BGP, b)
	}
	return nil
}

// parseOSPF reads `show ip ospf neighbor json` (FRR 10: {"neighbors": {"<router id>": [ ... ]}}).
func parseOSPF(out []byte, st *Status) error {
	var s struct {
		Neighbors map[string][]struct {
			State        string `json:"nbrState"`
			StateOld     string `json:"state"`
			IfaceAddress string `json:"ifaceAddress"`
			Address      string `json:"address"`
			IfaceName    string `json:"ifaceName"`
		} `json:"neighbors"`
	}
	if err := json.Unmarshal(out, &s); err != nil {
		return err
	}
	for id, ns := range s.Neighbors {
		for _, n := range ns {
			o := OSPFNeighbor{RouterID: id, Address: n.IfaceAddress, State: n.State}
			if o.Address == "" {
				o.Address = n.Address
			}
			if o.State == "" {
				o.State = n.StateOld
			}
			// "wan:10.2.0.1": the interface and the appliance's address on it.
			o.Interface, _, _ = strings.Cut(n.IfaceName, ":")
			st.OSPF = append(st.OSPF, o)
		}
	}
	return nil
}

// parseBFD reads `show bfd peers json`: a list of sessions with "peer" and "status".
func parseBFD(out []byte) map[string]string {
	var ps []struct {
		Peer   string `json:"peer"`
		Status string `json:"status"`
	}
	m := map[string]string{}
	if json.Unmarshal(out, &ps) == nil {
		for _, p := range ps {
			m[p.Peer] = p.Status
		}
	}
	return m
}
