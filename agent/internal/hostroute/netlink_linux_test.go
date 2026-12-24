package hostroute

import (
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestStaleTunnel: a tunnel no longer wanted is deleted only once no process holds it open.
// On the lab appliance, removing vpn.openvpn deleted ovpn0 under the running OpenVPN, which then
// spun on the dead descriptor and ignored SIGTERM: the commit failed and its rollback too.
func TestStaleTunnel(t *testing.T) {
	want := []Tunnel{{Name: "ovpn1"}}
	attached := uint32(unix.IFF_UP | unix.IFF_LOWER_UP)
	for _, c := range []struct {
		name  string
		attrs netlink.LinkAttrs
		stale bool
	}{
		{"unwanted, detached", netlink.LinkAttrs{Name: "ovpn0", Alias: TunnelAlias, RawFlags: unix.IFF_UP}, true},
		{"unwanted, still attached", netlink.LinkAttrs{Name: "ovpn0", Alias: TunnelAlias, RawFlags: attached}, false},
		{"wanted", netlink.LinkAttrs{Name: "ovpn1", Alias: TunnelAlias}, false},
		{"not the agent's", netlink.LinkAttrs{Name: "tun9"}, false},
	} {
		if got := staleTunnel(&c.attrs, want); got != c.stale {
			t.Errorf("%s: stale %v, want %v", c.name, got, c.stale)
		}
	}
}
