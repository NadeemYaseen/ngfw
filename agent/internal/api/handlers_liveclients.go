package api

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/gencore/ngfw/agent/internal/identity"
)

// LiveClientsSource returns the data plane's per-client rates over the last second (gdpi,
// ADR-0064 §2), highest first; ErrNoLiveClients-like errors are reported as 503.
type LiveClientsSource interface {
	LiveClients(ctx context.Context, max int) ([]LiveClientRate, error)
}

// LiveClientRate is one client's traffic over the last second. Up is from the client (the side
// that opened the connections), down is to it.
type LiveClientRate struct {
	Addr    netip.Addr
	UpBps   uint64
	DownBps uint64
	UpPps   uint64
	DownPps uint64
	Flows   uint32
}

// LiveClients answers GET /api/v1/analytics/live/clients.
type LiveClients struct {
	At      time.Time    `json:"at"`
	Clients []LiveClient `json:"clients"`
}

// LiveClient is a client's rates now, with who it is (DHCP lease, logged-in user).
type LiveClient struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
	MAC      string `json:"mac,omitempty"`
	User     string `json:"user,omitempty"`
	UpBps    uint64 `json:"up_bps" jsonschema:"description=Bits per second from the client over the last second"`
	DownBps  uint64 `json:"down_bps" jsonschema:"description=Bits per second to the client over the last second"`
	UpPps    uint64 `json:"up_pps"`
	DownPps  uint64 `json:"down_pps"`
	Flows    uint32 `json:"flows" jsonschema:"description=Connections the client has open"`
}

// leaseTTL: leases are read from Kea at most this often for live views polled every second.
const leaseTTL = 15 * time.Second

func (s *Server) handleLiveClients(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			return nil, errf(http.StatusBadRequest, "request.bad_query", "limit must be 1 to 1000")
		}
		limit = n
	}
	if s.opts.LiveClients == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data-plane renderer is off on this appliance")
	}
	rates, err := s.opts.LiveClients.LiveClients(r.Context(), limit)
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	leases := s.leasesByIP(r.Context())
	users := map[netip.Addr]string{}
	if s.opts.Logins != nil {
		for _, l := range s.opts.Logins() {
			users[l.IP] = l.User
		}
	}
	out := LiveClients{At: time.Now().UTC(), Clients: make([]LiveClient, 0, len(rates))}
	for _, c := range rates {
		lc := LiveClient{IP: c.Addr.String(), User: users[c.Addr], UpBps: c.UpBps, DownBps: c.DownBps,
			UpPps: c.UpPps, DownPps: c.DownPps, Flows: c.Flows}
		if l, ok := leases[lc.IP]; ok {
			lc.Hostname, lc.MAC = l.Hostname, l.MAC
		}
		out.Clients = append(out.Clients, lc)
	}
	return out, nil
}

// leasesByIP returns the DHCP leases by address, read at most every leaseTTL; none without a
// DHCP server.
func (s *Server) leasesByIP(ctx context.Context) map[string]identity.Lease {
	if s.opts.DHCPLeases == nil {
		return nil
	}
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	if s.leases != nil && time.Since(s.leasesAt) < leaseTTL {
		return s.leases
	}
	m := map[string]identity.Lease{}
	if ls, err := s.opts.DHCPLeases(ctx); err == nil {
		for _, l := range ls {
			m[l.IP] = l
		}
	}
	s.leases, s.leasesAt = m, time.Now()
	return m
}
