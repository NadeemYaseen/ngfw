package pppoe

import (
	"net"
	"os"

	"github.com/gencore/ngfw/agent/internal/netns"
)

// NetnsProbe looks into the network namespace at Path (e.g. /run/netns/dataplane).
type NetnsProbe struct{ Path string }

// IfIndex implements Probe.
func (p NetnsProbe) IfIndex(name string) int {
	idx := 0
	_ = netns.Do(p.Path, func() error {
		if i, err := net.InterfaceByName(name); err == nil {
			idx = i.Index
		}
		return nil
	})
	return idx
}

// ProcNetPPPoE implements Probe. /proc/thread-self/net shows the namespace of the reading
// thread, which netns.Do has switched.
func (p NetnsProbe) ProcNetPPPoE() ([]byte, error) {
	var b []byte
	err := netns.Do(p.Path, func() error {
		var err error
		b, err = os.ReadFile("/proc/thread-self/net/pppoe")
		if os.IsNotExist(err) { // the pppoe kernel module is not loaded: no sessions
			b, err = []byte{}, nil
		}
		return err
	})
	return b, err
}
