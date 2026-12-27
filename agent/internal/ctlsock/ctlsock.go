// Package ctlsock connects the agent to the engines' control sockets (Kea, Unbound, strongSwan
// VICI, OpenVPN management, snmpd AgentX, Suricata), ADR-0165. Each engine creates its socket
// with its own owner and mode. With renderers.privsep the agent runs as its own user (OS-06 B4)
// and gencore-privd, which may connect to the sockets listed in Paths only, connects for it and
// passes the connected descriptor: no engine's socket permissions change.
package ctlsock

import (
	"context"
	"net"
	"slices"
	"sync/atomic"
)

// The control sockets. The renderers write the engines' configuration with these paths.
const (
	Kea4         = "/run/kea/kea4-ctrl-socket"
	Kea6         = "/run/kea/kea6-ctrl-socket"
	Unbound      = "/run/unbound.ctl"
	Charon       = "/run/charon.vici"
	OpenVPN      = "/run/gencore/openvpn/management.sock"
	AgentX       = "/run/gencore-snmp/agentx"
	SuricataCtrl = "/run/gencore-suricata/command.socket"
)

// Paths are the only sockets privd connects to.
var Paths = []string{Kea4, Kea6, Unbound, Charon, OpenVPN, AgentX, SuricataCtrl}

// Allowed reports whether path is one of Paths.
func Allowed(path string) bool { return slices.Contains(Paths, path) }

// DialFunc connects to the unix stream socket at path.
type DialFunc func(ctx context.Context, path string) (net.Conn, error)

var dialer atomic.Pointer[DialFunc]

// Local connects directly (the agent as root, or a test).
func Local(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

// SetDialer routes the control sockets in Paths through f (privd's client with
// renderers.privsep); nil restores Local.
func SetDialer(f DialFunc) {
	if f == nil {
		dialer.Store(nil)
		return
	}
	dialer.Store(&f)
}

// Dial connects to a control socket: through the dialer set by SetDialer when path is one of
// Paths, directly otherwise (a test's socket, a path the configuration chose).
func Dial(ctx context.Context, path string) (net.Conn, error) {
	if f := dialer.Load(); f != nil && Allowed(path) {
		return (*f)(ctx, path)
	}
	return Local(ctx, path)
}

// DialContext has the shape of net.Dialer.DialContext, for clients that take one (govici): the
// network must be "unix".
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "unix" {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	return Dial(ctx, addr)
}
