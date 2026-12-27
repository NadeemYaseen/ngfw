// Package ispdns points the resolver at the DNS servers the WAN links learned (ADR-0151): with
// network.dns.resolver.isp_dns on and no upstreams, it keeps Unbound's root forwarders equal to
// the servers of the PPPoE sessions and DHCP leases, through Unbound's control socket, and turns
// forwarding off (recursion) while none are known. The check repeats, so a restart of Unbound,
// which forgets run-time forwarders, is repaired too.
package ispdns

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// DefaultSocket is Unbound's control socket (render.Unbound writes control-interface).
const DefaultSocket = ctlsock.Unbound

// Options configure a Controller.
type Options struct {
	// Config returns the running configuration.
	Config func() *appconfig.Config
	// Learned returns the DNS servers the WAN links learned, in any order.
	Learned func() []netip.Addr
	// Socket is Unbound's control socket (default DefaultSocket).
	Socket string
	Logger *slog.Logger
}

// Controller keeps Unbound's forwarders in step.
type Controller struct {
	opts Options
	last string // what was applied, for the log
}

// New returns a Controller.
func New(o Options) *Controller {
	if o.Socket == "" {
		o.Socket = DefaultSocket
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Controller{opts: o}
}

// Run checks every interval until ctx ends.
func (c *Controller) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := c.Sync(ctx); err != nil {
			c.opts.Logger.Debug("ISP DNS forwarders not applied", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Wanted returns the forwarders the configuration asks for, and whether this controller manages
// them at all: only with a resolver configured, isp_dns set and no upstreams.
func Wanted(cfg *appconfig.Config, learned []netip.Addr) ([]netip.Addr, bool) {
	if cfg == nil || cfg.Network.DNS.Resolver == nil {
		return nil, false
	}
	r := cfg.Network.DNS.Resolver
	if !r.ISPDNS || len(r.Upstreams) > 0 {
		return nil, false
	}
	var out []netip.Addr
	for _, a := range learned {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || slices.Contains(out, a) {
			continue
		}
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out, true
}

// Sync applies the wanted forwarders once, when Unbound's differ.
func (c *Controller) Sync(ctx context.Context) error {
	var learned []netip.Addr
	if c.opts.Learned != nil {
		learned = c.opts.Learned()
	}
	want, managed := Wanted(c.opts.Config(), learned)
	if !managed {
		c.last = ""
		return nil
	}
	reply, err := c.control(ctx, "forward")
	if err != nil {
		return err
	}
	cur, err := parseForwards(reply)
	if err != nil {
		return err
	}
	if slices.Equal(cur, want) {
		return nil
	}
	cmd := "forward off"
	if len(want) > 0 {
		parts := make([]string, len(want))
		for i, a := range want {
			parts[i] = a.String()
		}
		cmd = "forward " + strings.Join(parts, " ")
	}
	if reply, err = c.control(ctx, cmd); err != nil {
		return err
	}
	if strings.TrimSpace(reply) != "ok" {
		return fmt.Errorf("unbound %q: %s", cmd, strings.TrimSpace(reply))
	}
	if cmd != c.last {
		if len(want) == 0 {
			c.opts.Logger.Info("no DNS servers learned on the WAN links; the resolver recurses")
		} else {
			c.opts.Logger.Info("the resolver forwards to the DNS servers learned on the WAN links", "servers", fmt.Sprint(want))
		}
		c.last = cmd
	}
	return nil
}

// parseForwards reads the reply to "forward": "off (using root hints)" or the addresses,
// space separated, in any order.
func parseForwards(reply string) ([]netip.Addr, error) {
	reply = strings.TrimSpace(reply)
	if strings.HasPrefix(reply, "off") {
		return nil, nil
	}
	if strings.HasPrefix(reply, "error") {
		return nil, errors.New("unbound: " + reply)
	}
	var out []netip.Addr
	for _, f := range strings.Fields(reply) {
		// Unbound prints a port only when it is not 53 ("192.0.2.1@5353").
		a, err := netip.ParseAddr(strings.SplitN(f, "@", 2)[0])
		if err != nil {
			return nil, fmt.Errorf("unbound forwarders %q: %w", reply, err)
		}
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out, nil
}

// control sends one command over Unbound's plain control protocol on its unix socket
// ("UBCT1 <command>\n"; the reply runs to the end of the connection).
func (c *Controller) control(ctx context.Context, cmd string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := ctlsock.Dial(ctx, c.opts.Socket)
	if err != nil {
		return "", fmt.Errorf("unbound control socket: %w", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := fmt.Fprintf(conn, "UBCT1 %s\n", cmd); err != nil {
		return "", err
	}
	var b strings.Builder
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		b.WriteString(sc.Text())
		b.WriteByte('\n')
		if b.Len() > 64<<10 {
			return "", errors.New("unbound: reply too long")
		}
	}
	return b.String(), sc.Err()
}
