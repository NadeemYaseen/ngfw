package ipsec

import (
	"context"
	"errors"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/strongswan/govici/vici"

	"github.com/gencore/ngfw/agent/internal/vpprender"
)

// Charon talks VICI to strongSwan's charon (ADR-0077 §2). Everything the agent loads is named
// with connPrefix, so what an operator loads by hand is left alone.
type Charon struct {
	s *vici.Session
	// mu serialises calls: govici releases its lock before a streamed reply is read, so two
	// list-sas streams on one session could take each other's events.
	mu sync.Mutex
}

// DialCharon connects to charon's VICI socket.
func DialCharon(socket string) (*Charon, error) {
	s, err := vici.NewSession(vici.WithAddr("unix", socket), vici.WithDialContext(ctlsock.DialContext))
	if err != nil {
		return nil, err
	}
	return &Charon{s: s}, nil
}

// Close closes the session.
func (c *Charon) Close() error { return c.s.Close() }

// Events subscribes to SA changes and returns the channel they arrive on (closed when the
// session ends, for example when charon restarts).
func (c *Charon) Events() (<-chan vici.Event, error) {
	if err := c.s.Subscribe("ike-updown", "ike-rekey", "child-updown", "child-rekey"); err != nil {
		return nil, err
	}
	ch := make(chan vici.Event, 64)
	c.s.NotifyEvents(ch)
	return ch, nil
}

func (c *Charon) call(ctx context.Context, cmd string, in *vici.Message) (*vici.Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if in == nil {
		in = vici.NewMessage()
	}
	m, err := c.s.Call(ctx, cmd, in)
	if err != nil {
		return nil, fmt.Errorf("charon %s: %w", cmd, err)
	}
	return m, nil
}

func msg(kv ...any) *vici.Message {
	m := vici.NewMessage()
	for i := 0; i+1 < len(kv); i += 2 {
		if err := m.Set(kv[i].(string), kv[i+1]); err != nil {
			panic(fmt.Sprintf("vici message %s: %v", kv[i], err)) // programming error: unsupported type
		}
	}
	return m
}

// Credentials are a certificate and its key (PEM): the remote-access server's, or a
// site-to-site connection's issued by the VPN CA (ADR-0083).
type Credentials struct {
	CertPEM, KeyPEM string
}

// Creds are what charon needs besides the plan: the remote-access server certificate and the
// issued certificates of site-to-site connections, by connection name.
type Creds struct {
	Server *Credentials
	Sites  map[string]*Credentials
}

// Load makes charon's connections, pools and secrets those of plan: what is new or changed is
// loaded (charon replaces a connection of the same name in place), the agent's leftovers are
// unloaded.
func (c *Charon) Load(ctx context.Context, plan vpprender.IPsecPlan, creds Creds) error {
	cred := creds.Server
	var errs []error
	wantConns := map[string]bool{}
	wantShared := map[string]bool{}
	wantPools := map[string]bool{}
	for _, conn := range plan.Conns {
		name := connName(conn.Name)
		wantConns[name] = true
		if conn.Cert {
			// ADR-0083: the key, the intermediates, then the connection naming its leaf.
			certs, key := conn.LocalCerts, conn.LocalKey
			if len(certs) == 0 {
				site := creds.Sites[conn.Name]
				if site == nil {
					errs = append(errs, fmt.Errorf("ipsec %s: no certificate issued", conn.Name))
					continue
				}
				certs, key = []string{site.CertPEM}, site.KeyPEM
			}
			if _, err := c.call(ctx, "load-key", msg("type", "any", "data", key)); err != nil {
				errs = append(errs, err)
				continue
			}
			for _, inter := range certs[1:] {
				if _, err := c.call(ctx, "load-cert", msg("type", "X509", "flag", "CA", "data", inter)); err != nil {
					errs = append(errs, err)
				}
			}
			if _, err := c.call(ctx, "load-conn", msg(name, s2sConn(conn, certs[0]))); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if _, err := c.call(ctx, "load-conn", msg(name, s2sConn(conn, ""))); err != nil {
			errs = append(errs, err)
		}
		id := "gc-psk-" + conn.Name
		wantShared[id] = true
		owners := []string{}
		if r := remoteID(conn); r != "%any" {
			owners = append(owners, r)
		}
		if _, err := c.call(ctx, "load-shared", msg("id", id, "type", "IKE", "data", string(conn.PSK), "owners", owners)); err != nil {
			errs = append(errs, err)
		}
	}
	if ra := plan.RemoteAccess; ra != nil {
		if cred == nil {
			errs = append(errs, errors.New("remote access: no server certificate"))
		} else {
			if _, err := c.call(ctx, "load-key", msg("type", "any", "data", cred.KeyPEM)); err != nil {
				errs = append(errs, err)
			}
			pool := raConn + "-pool"
			wantPools[pool] = true
			p := msg("addrs", clientRange(ra))
			if len(ra.DNS) > 0 {
				_ = p.Set("dns", addrStrings(ra.DNS))
			}
			if _, err := c.call(ctx, "load-pool", msg(pool, p)); err != nil {
				errs = append(errs, err)
			}
			for _, u := range ra.Users {
				id := "gc-eap-" + u.Name
				wantShared[id] = true
				if _, err := c.call(ctx, "load-shared", msg("id", id, "type", "EAP", "data", string(u.Password), "owners", []string{u.Name})); err != nil {
					errs = append(errs, err)
				}
			}
			wantConns[raConn] = true
			if _, err := c.call(ctx, "load-conn", msg(raConn, raConnMsg(ra, pool, cred.CertPEM))); err != nil {
				errs = append(errs, err)
			}
		}
	}
	// Leftovers: connections first (they reference pools and secrets).
	if m, err := c.call(ctx, "get-conns", nil); err != nil {
		errs = append(errs, err)
	} else {
		for _, name := range list(m, "conns") {
			if strings.HasPrefix(name, connPrefix) && !wantConns[name] {
				if _, err := c.call(ctx, "unload-conn", msg("name", name)); err != nil {
					errs = append(errs, err)
				}
				// Unloading a connection keeps its SAs: close them.
				_, _ = c.call(ctx, "terminate", msg("ike", name, "force", "yes", "timeout", "-1"))
			}
		}
	}
	if m, err := c.call(ctx, "get-shared", nil); err != nil {
		errs = append(errs, err)
	} else {
		for _, id := range list(m, "keys") {
			if strings.HasPrefix(id, connPrefix) && !wantShared[id] {
				if _, err := c.call(ctx, "unload-shared", msg("id", id)); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	if m, err := c.call(ctx, "get-pools", nil); err != nil {
		errs = append(errs, err)
	} else {
		for _, name := range m.Keys() {
			if strings.HasPrefix(name, connPrefix) && !wantPools[name] {
				if _, err := c.call(ctx, "unload-pool", msg("name", name)); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	return errors.Join(errs...)
}

func list(m *vici.Message, key string) []string {
	if v, ok := m.Get(key).([]string); ok {
		return v
	}
	return nil
}

func addrStrings(as []netip.Addr) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return out
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

func splitProposals(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func remoteID(c vpprender.IKEConn) string {
	switch {
	case c.RemoteID != "":
		return c.RemoteID
	case isIP(c.Remote):
		return c.Remote
	}
	return "%any"
}

func isIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

// s2sConn is a site-to-site connection: route-based (policies = no, the SA copier protects the
// interface), started at once and restarted when the peer goes away (ADR-0077 §4).
// With certificate authentication (ADR-0083) leaf is the appliance's certificate (PEM).
func s2sConn(c vpprender.IKEConn, leaf string) *vici.Message {
	local := c.LocalID
	if local == "" {
		local = c.Local.String()
	}
	start, dpd := "start", "restart"
	if c.Remote == "%any" {
		start, dpd = "none", "clear" // the peer's address is unknown: it initiates
	}
	child := msg(
		"local_ts", prefixStrings(c.LocalTS),
		"remote_ts", prefixStrings(c.RemoteTS),
		"esp_proposals", splitProposals(c.ESPProposal),
		"mode", "tunnel",
		"policies", "no",
		"start_action", start,
		"dpd_action", dpd,
		"close_action", start,
		"rekey_time", "1h",
	)
	localAuth, remoteAuth := msg("auth", "psk", "id", local), msg("auth", "psk", "id", remoteID(c))
	if c.Cert {
		localAuth = msg("auth", "pubkey", "certs", []string{leaf}, "id", local)
		remoteAuth = msg("auth", "pubkey", "cacerts", c.PeerCAs, "id", remoteID(c))
	}
	return msg(
		"version", "2",
		"local_addrs", []string{c.Local.String()},
		"remote_addrs", []string{c.Remote},
		"proposals", splitProposals(c.IKEProposal),
		"rekey_time", "4h",
		"dpd_delay", "10s",
		"keyingtries", "0",
		"local", localAuth,
		"remote", remoteAuth,
		"children", msg("net", child),
	)
}

// raConnMsg is the remote-access connection: the server authenticates with its certificate, the
// clients with EAP-MSCHAPv2, and each gets a pool address (ADR-0077 §5).
func raConnMsg(ra *vpprender.RemoteAccess, pool, certPEM string) *vici.Message {
	ts := []string{"0.0.0.0/0"}
	if len(ra.Networks) > 0 {
		// A split tunnel still reaches the appliance's own address on the tunnel (its DNS
		// resolver, DP-15).
		nets := slices.Clone(ra.Networks)
		if g := ra.Gateway; g.IsValid() && !slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(g) }) {
			nets = append(nets, netip.PrefixFrom(g, 32))
		}
		ts = prefixStrings(nets)
	}
	child := msg(
		"local_ts", ts,
		"esp_proposals", splitProposals(ra.ESPProposal),
		"mode", "tunnel",
		"policies", "no",
		"dpd_action", "clear",
		"rekey_time", "1h",
	)
	return msg(
		"version", "2",
		"local_addrs", []string{ra.Local.String()},
		"pools", []string{pool},
		"proposals", splitProposals(ra.IKEProposal),
		"send_certreq", "no",
		"send_cert", "always",
		"unique", "replace",
		"fragmentation", "yes",
		"dpd_delay", "30s",
		"rekey_time", "0s", // clients rekey IKE themselves; reauthentication would ask for the password
		"local", msg("auth", "pubkey", "certs", []string{certPEM}, "id", ra.ServerName),
		"remote", msg("auth", "eap-mschapv2", "eap_id", "%any"),
		"children", msg("net", child),
	)
}

// Children lists every CHILD_SA of the agent's connections.
func (c *Charon) Children(ctx context.Context) ([]Child, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Child
	for m, err := range c.s.CallStreaming(ctx, "list-sas", "list-sa", vici.NewMessage()) {
		if err != nil {
			return nil, fmt.Errorf("charon list-sas: %w", err)
		}
		for _, ikeName := range m.Keys() {
			ike, ok := m.Get(ikeName).(*vici.Message)
			if !ok || !strings.HasPrefix(ikeName, connPrefix) {
				continue
			}
			base := Child{Conn: ikeName, IKEID: str(ike, "uniqueid"), Local: parseAddr(str(ike, "local-host")), Remote: parseAddr(str(ike, "remote-host"))}
			// Identities come from the wire: no control characters reach logs or the UI (SEC-08).
			base.User = printable(str(ike, "remote-eap-id"))
			if base.User == "" {
				base.User = printable(str(ike, "remote-id"))
			}
			base.Established, _ = strconv.ParseInt(str(ike, "established"), 10, 64)
			for _, v := range list(ike, "remote-vips") {
				if a := parseAddr(v); a.IsValid() {
					base.VIPs = append(base.VIPs, a)
				}
			}
			children, _ := ike.Get("child-sas").(*vici.Message)
			if children == nil || len(children.Keys()) == 0 {
				x := base
				x.State = "IKE-" + str(ike, "state")
				out = append(out, x)
				continue
			}
			for _, key := range children.Keys() {
				ch, ok := children.Get(key).(*vici.Message)
				if !ok {
					continue
				}
				x := base
				x.VIPs = slices.Clone(base.VIPs)
				x.Name, x.State = str(ch, "name"), str(ch, "state")
				r, _ := strconv.ParseUint(str(ch, "reqid"), 10, 32)
				x.ReqID = uint32(r)
				in, _ := strconv.ParseUint(str(ch, "spi-in"), 16, 32)
				outSPI, _ := strconv.ParseUint(str(ch, "spi-out"), 16, 32)
				x.SPIIn, x.SPIOut = uint32(in), uint32(outSPI)
				out = append(out, x)
			}
		}
	}
	return out, nil
}

func str(m *vici.Message, key string) string {
	if v, ok := m.Get(key).(string); ok {
		return v
	}
	return ""
}

func parseAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// Initiate starts a site-to-site connection now (Network › VPN "connect").
func (c *Charon) Initiate(ctx context.Context, conn string) error {
	_, err := c.call(ctx, "initiate", msg("child", "net", "ike", connName(conn), "timeout", "-1"))
	return err
}

// Terminate closes a remote-access client's IKE SA (disconnect), by its EAP identity.
func (c *Charon) Terminate(ctx context.Context, user string) error {
	children, err := c.Children(ctx)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for _, ch := range children {
		if ch.Conn == raConn && strings.EqualFold(ch.User, user) && ch.IKEID != "" && !done[ch.IKEID] {
			done[ch.IKEID] = true
			if _, err := c.call(ctx, "terminate", msg("ike-id", ch.IKEID, "force", "yes", "timeout", "-1")); err != nil {
				return err
			}
		}
	}
	if len(done) == 0 {
		return fmt.Errorf("%s is not connected", user)
	}
	return nil
}

// clientRange is the pool's addresses after the gateway, without the broadcast address
// ("10.97.0.2-10.97.0.254").
func clientRange(ra *vpprender.RemoteAccess) string {
	b := ra.Pool.Addr().As4()
	host := uint32(1)<<(32-ra.Pool.Bits()) - 1
	v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | host
	last := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).Prev()
	return ra.Gateway.Next().String() + "-" + last.String()
}

// printable is text from a peer without control characters or invalid UTF-8, trimmed.
func printable(v string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return -1
		}
		return r
	}, v))
}
