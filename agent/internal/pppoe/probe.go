package pppoe

import (
	"context"
	"os"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/netns"
)

// NetnsProbe looks into the network namespace at Path (e.g. /run/netns/dataplane).
type NetnsProbe struct {
	Path string
	// Sessions replaces reading /proc/net/pppoe here (privd's pppoe.sessions once the agent runs
	// without root, ADR-0158); nil: read here.
	Sessions func() ([]byte, error)
}

// IfIndex implements Probe: asked through a socket in the namespace (netns.Socket: the agent's
// or privd's), which answers for that namespace.
func (p NetnsProbe) IfIndex(name string) int {
	fd, err := netns.Socket(context.Background(), p.Path, netns.UDP4)
	if err != nil {
		return 0
	}
	defer unix.Close(fd)
	idx, err := netns.IfIndex(fd, name)
	if err != nil {
		return 0
	}
	return idx
}

// ProcNetPPPoE implements Probe.
func (p NetnsProbe) ProcNetPPPoE() ([]byte, error) {
	if p.Sessions != nil {
		return p.Sessions()
	}
	return ReadProcNetPPPoE(p.Path)
}

// ReadProcNetPPPoE reads the namespace's /proc/net/pppoe: /proc/thread-self/net shows the
// namespace of the reading thread, which netns.Do has switched. A kernel without the pppoe
// module has no sessions.
func ReadProcNetPPPoE(path string) ([]byte, error) {
	var b []byte
	err := netns.Do(path, func() error {
		var err error
		b, err = os.ReadFile("/proc/thread-self/net/pppoe")
		if os.IsNotExist(err) {
			b, err = []byte{}, nil
		}
		return err
	})
	return b, err
}
