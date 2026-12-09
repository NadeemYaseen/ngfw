package radius

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/gencore/ngfw/agent/internal/netns"
)

// Settings is what the listener needs from the running configuration; Port 0 means off.
type Settings struct {
	Port    int
	Clients []Client
	Timeout time.Duration
}

// Serve runs the accounting listener in the data-plane namespace (netnsPath) and follows the
// configuration: it opens, moves or closes the socket when settings changes the port, checked
// every few seconds; clients and their secrets are read on every packet.
func (t *Table) Serve(ctx context.Context, netnsPath string, settings func() Settings, log *slog.Logger) {
	var conn *net.UDPConn
	port := 0
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		s := settings()
		t.setTimeout(s.Timeout)
		if s.Port != port {
			if conn != nil {
				_ = conn.Close()
				conn = nil
				log.Info("RADIUS accounting listener closed", "port", port)
			}
			port = s.Port
			if port != 0 {
				c, err := netns.ListenUDP(netnsPath, ":"+strconv.Itoa(port))
				if err != nil {
					log.Warn("RADIUS accounting listener failed; retrying", "port", port, "err", err)
					port = 0 // retried on the next tick
				} else {
					conn = c
					log.Info("RADIUS accounting listening in the data-plane namespace", "port", port)
					go t.read(c, settings, log)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (t *Table) read(c *net.UDPConn, settings func() Settings, log *slog.Logger) {
	buf := make([]byte, 4096)
	var refused uint64
	var warned time.Time
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Warn("RADIUS accounting read failed", "err", err)
			}
			return
		}
		resp, err := t.Handle(buf[:n], from.Addr(), settings().Clients)
		if err != nil {
			log.Debug("RADIUS accounting request dropped", "from", from, "err", err)
			continue
		}
		_, _ = c.WriteToUDPAddrPort(resp, from)
		if r := t.Refused(); r != refused && time.Since(warned) >= time.Minute {
			log.Warn("RADIUS login table full: logins not recorded", "max", MaxLogins, "refused", r)
			refused, warned = r, time.Now()
		}
	}
}

func (t *Table) setTimeout(d time.Duration) {
	if d <= 0 {
		d = 12 * time.Hour
	}
	t.mu.Lock()
	t.timeout = d
	t.mu.Unlock()
}
