package routers

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/logins"
	"github.com/gencore/ngfw/pkg/rosapi"
)

// poll reads the users and leases of MikroTik routers every minute, on one replica.
func (s *Service) poll(ctx context.Context) {
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for only := ""; ; {
		if release == nil {
			if rel, ok, err := s.cfg.Store.TryLeader(ctx, leaderKey); err == nil && ok {
				// Another replica may have written since: the history is read again.
				tr := s.newTracker()
				var ids []string
				for id := range s.routers() {
					ids = append(ids, id)
				}
				if rows, err := s.openLogins(ctx, ids, "mikrotik", "dhcp"); err != nil {
					s.log.Warn("waiting for the database to continue the routers' logins", "err", err)
					rel()
				} else {
					tr.Restore(rows)
					release = rel
					s.mu.Lock()
					s.polled = tr
					s.mu.Unlock()
				}
			}
		}
		if release != nil {
			s.pollAll(ctx, only)
		}
		select {
		case <-ctx.Done():
			return
		case only = <-s.kick:
			_ = s.Reload(ctx)
		case <-t.C:
			only = ""
		}
	}
}

func (s *Service) pollAll(ctx context.Context, only string) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, r := range s.routers() {
		if !r.enabled || r.set.API == nil || only != "" && r.id != only {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			v := store.RouterSeen{Polled: true}
			x, err := s.Read(ctx, r.id, r.set.API, r.addrs)
			if err != nil {
				if v.PollError = clip(err.Error(), 300); ctx.Err() != nil {
					return
				}
			} else {
				now := s.cfg.Now()
				s.mu.Lock()
				tr := s.polled
				s.mu.Unlock()
				tr.Sync(natDevice(r), "mikrotik", r.name, x.Sessions, now)
				if x.DHCP {
					tr.Sync(natDevice(r), "dhcp", r.name, x.Leases, now)
				}
				v.LastLogin, v.Sessions, v.Leases = now, len(x.Sessions), len(x.Leases)
				if r.set.API.TLS && r.set.API.Pin == "" && x.Pin != "" {
					if err := s.cfg.Store.PinRouter(tenancy.Tenant(ctx, r.tenant), r.id, x.Pin); err != nil {
						s.log.Warn("the certificate of a router was not recorded", "router", r.name, "err", err)
					}
				}
			}
			s.note(r, func(o *store.RouterSeen) {
				o.Polled, o.PollError, o.Sessions, o.Leases = true, v.PollError, v.Sessions, v.Leases
				if !v.LastLogin.IsZero() {
					o.LastLogin = v.LastLogin
				}
			})
		})
	}
	wg.Wait()
	s.mu.Lock()
	tr := s.polled
	s.mu.Unlock()
	tr.Maintain()
}

// Reading is what a router's API said.
type Reading struct {
	Sessions, Leases []logins.Login
	DHCP             bool // the router has a DHCP server
	Pin              string
}

// Read asks a router for its users and leases.
func (s *Service) Read(ctx context.Context, id string, a *store.RouterAPI, addrs []string) (*Reading, error) {
	host := a.Address
	if host == "" {
		if len(addrs) == 0 {
			return nil, errors.New("the router has no address")
		}
		host = addrs[0]
	}
	port := a.Port
	if port == 0 {
		if port = 8728; a.TLS {
			port = 8729
		}
	}
	pw := ""
	if a.PasswordSealed != "" {
		var err error
		if pw, err = s.cfg.Open(id, SecretAPI, a.PasswordSealed); err != nil {
			return nil, err
		}
	}
	c, err := rosapi.Dial(ctx, rosapi.Options{Addr: net.JoinHostPort(host, strconv.Itoa(port)), TLS: a.TLS, User: a.User, Password: pw, Pin: a.Pin, Timeout: 50 * time.Second})
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	ppp, err := c.Print("/ppp/active", "name", "service", "caller-id", "address", "uptime", "session-id")
	if err != nil {
		return nil, err
	}
	out := &Reading{Pin: c.Pin}
	// Routers without these parts answer with an error: then there is nothing to read.
	pool, _ := c.Print("/ipv6/pool/used", "prefix", "owner", "info")
	bind, _ := c.Print("/ipv6/dhcp-server/binding", "address", "server", "status")
	out.Sessions = pppLogins(ppp, pool, bind, s.cfg.Now())
	if ls, err := c.Print("/ip/dhcp-server/lease", "address", "active-address", "mac-address", "active-mac-address", "host-name", "status"); err == nil {
		out.Leases, out.DHCP = leaseLogins(ls), true
	}
	return out, nil
}

var (
	reOwner  = regexp.MustCompile(`^PPP`)
	reServer = regexp.MustCompile(`^<(?:pppoe|l2tp|pptp|sstp|ovpn)-(.+)>$`)
)

// pppLogins joins the sessions with the IPv6 prefixes of their users: pool rows owned by PPP
// are the line's prefix, DHCPv6 bindings of the user's dynamic server the delegated one.
func pppLogins(ppp, pool, bind []map[string]string, now time.Time) []logins.Login {
	wan, pd := map[string]string{}, map[string]string{}
	for _, r := range pool {
		if p, err := netip.ParsePrefix(r["prefix"]); err == nil && reOwner.MatchString(r["owner"]) && r["info"] != "" {
			wan[r["info"]] = p.Masked().String()
		}
	}
	for _, r := range bind {
		m := reServer.FindStringSubmatch(r["server"])
		if p, err := netip.ParsePrefix(r["address"]); err == nil && m != nil && r["status"] == "bound" {
			pd[m[1]] = p.Masked().String()
		}
	}
	var out []logins.Login
	for _, r := range ppp {
		l := logins.Login{Session: r["session-id"], User: r["name"], MAC: r["caller-id"], Profile: r["service"], Prefix6: wan[r["name"]], PD6: pd[r["name"]]}
		l.Addr, _ = netip.ParseAddr(r["address"])
		if d, ok := rosapi.Duration(r["uptime"]); ok {
			l.Start = now.Add(-d).Truncate(time.Second)
		}
		out = append(out, l)
	}
	return out
}

func leaseLogins(rows []map[string]string) []logins.Login {
	var out []logins.Login
	for _, r := range rows {
		if r["status"] != "bound" {
			continue
		}
		pick := func(a, b string) string {
			if r[a] != "" {
				return r[a]
			}
			return r[b]
		}
		l := logins.Login{MAC: pick("active-mac-address", "mac-address"), Hostname: r["host-name"]}
		l.Addr, _ = netip.ParseAddr(pick("active-address", "address"))
		out = append(out, l)
	}
	return out
}
