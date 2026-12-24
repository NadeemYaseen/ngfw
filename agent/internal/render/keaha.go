package render

import (
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Kea HA (ADR-0122 §3): in an HA pair both nodes run the DHCP servers with Kea's HA hook in
// hot-standby mode. The primary's server answers; the secondary's receives every lease and
// answers when the primary is gone. The agent moves the service with the VRRP state
// (ha-maintenance-start on the node that became active), so DHCP follows the virtual address
// also when only a tracked link failed. The peers talk HTTP on the sync link, with the pair
// key as basic-auth password, through Kea's own listener (no control agent).

// KeaHAPort4 and KeaHAPort6 are the HA listeners of kea-dhcp4 and kea-dhcp6.
const (
	KeaHAPort4 = 8005
	KeaHAPort6 = 8006
)

// keaHAUser is the basic-auth user both nodes use.
const keaHAUser = "gencore-ha"

// keaHAName is a node's server name in Kea's HA configuration.
func keaHAName(role string) string {
	if role == appconfig.HASecondary {
		return "secondary"
	}
	return "primary"
}

// keaHAHook returns the HA hook library of a pair, or nil standalone.
func keaHAHook(c *Context, hookDir string, port int) (map[string]any, error) {
	h := c.Config.HA
	if h.Mode != "active-passive" {
		return nil, nil
	}
	own, _, ok := c.Config.SyncAddr()
	if !ok {
		return nil, fmt.Errorf("ha: peer_addr %s is not on a subnet of this node", h.PeerAddr)
	}
	peer, err := netip.ParseAddr(h.PeerAddr)
	if err != nil {
		return nil, fmt.Errorf("ha: peer_addr: %w", err)
	}
	if c.Secret == nil {
		return nil, fmt.Errorf("ha: pair_key %s cannot be resolved here", h.PairKey)
	}
	key, err := c.Secret(h.PairKey)
	if err != nil {
		return nil, fmt.Errorf("ha: pair_key: %w", err)
	}
	url := func(a netip.Addr) string {
		return "http://" + netip.AddrPortFrom(a, uint16(port)).String() + "/"
	}
	other := appconfig.HASecondary
	if h.Role == appconfig.HASecondary {
		other = appconfig.HAPrimary
	}
	peerOf := func(role string, a netip.Addr) map[string]any {
		r := "primary"
		if role == appconfig.HASecondary {
			r = "standby"
		}
		return map[string]any{"name": keaHAName(role), "url": url(a), "role": r, "auto-failover": true,
			"basic-auth-user": keaHAUser, "basic-auth-password": key}
	}
	return map[string]any{
		"library": filepath.Join(hookDir, "libdhcp_ha.so"),
		"parameters": map[string]any{"high-availability": []map[string]any{{
			"this-server-name": keaHAName(h.Role),
			"mode":             "hot-standby",
			// Kea's own failure detection is the backstop: the agent moves the service with VRRP.
			"heartbeat-delay":     5000,
			"max-response-delay":  15000,
			"max-ack-delay":       5000,
			"max-unacked-clients": 5,
			"multi-threading": map[string]any{"enable-multi-threading": true, "http-dedicated-listener": true,
				"http-listener-threads": 0, "http-client-threads": 0},
			// This node first, as Kea lists them in its status.
			"peers": []map[string]any{peerOf(h.Role, own), peerOf(other, peer)},
		}}},
	}, nil
}

// HASync is the exposure of the configuration sync listener (ADR-0122 §4): the peer only, on
// the sync link.
type HASync struct{}

// Exposures implements Exposer.
func (HASync) Exposures(c *Context) []Exposure {
	return keaHAExposure(c, "ha-sync", appconfig.HASyncPort)
}

// keaHAExposure lets the peer reach a listener of the pair on the sync link (ADR-0068: only
// declared exposures).
func keaHAExposure(c *Context, service string, port int) []Exposure {
	if c.Config.HA.Mode != "active-passive" {
		return nil
	}
	peer, err := netip.ParseAddr(c.Config.HA.PeerAddr)
	if err != nil {
		return nil
	}
	_, iface, ok := c.Config.SyncAddr()
	if !ok {
		return nil
	}
	return []Exposure{{Service: service + "-ha", Proto: ProtoTCP, Ports: []uint16{uint16(port)}, Interfaces: []string{iface},
		Sources: []netip.Prefix{netip.PrefixFrom(peer, peer.BitLen())}}}
}

// keaHooks are the hook libraries of a Kea server: lease commands, and HA in a pair.
func keaHooks(c *Context, hookDir string, port int) ([]map[string]any, error) {
	hooks := []map[string]any{{"library": filepath.Join(hookDir, "libdhcp_lease_cmds.so")}}
	ha, err := keaHAHook(c, hookDir, port)
	if err != nil {
		return nil, err
	}
	if ha != nil {
		hooks = append(hooks, ha)
	}
	return hooks, nil
}
