package routers

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/natsyslog"
)

// ---- port blocks

type blockKey struct {
	device      string
	public      netip.Addr
	first, last uint16
}

type block struct {
	inside  netip.Addr
	user    string
	start   time.Time
	written time.Time
}

type release struct {
	blockKey
	inside netip.Addr
	at     time.Time
	since  time.Time
	user   string
}

const (
	// reorder is how much later a block's start may arrive than its end (UDP).
	reorder = 5 * time.Second
	// refreshBlock rewrites a block that lasts, so that its row does not age out.
	refreshBlock = 24 * time.Hour
)

// blocks follows the port blocks in use.
type blocks struct {
	push func(ipdr.BlockRow)
	// find reads the blocks the database has open at public addresses.
	find func(ctx context.Context, devices, publics []string) ([]openBlock, error)

	mu    sync.Mutex
	open  map[blockKey]*block
	early []release // ends without a known start
}

// openBlock is a block in the database without an end.
type openBlock struct {
	DeviceID string `json:"device_id"`
	Inside   string `json:"i"`
	Public   string `json:"p"`
	First    uint16 `json:"first_port"`
	Last     uint16 `json:"last_port"`
	User     string `json:"user"`
	Start    int64  `json:"start"`
}

// openBlocksSQL reads one of sixteen parts of the open blocks.
const openBlocksSQL = `SELECT toString(device_id) AS device_id, IPv6NumToString(inside) AS i, IPv6NumToString(public) AS p, first_port, last_port, user, toUnixTimestamp64Milli(start_ts) AS start
FROM nat_blocks FINAL WHERE kind = 'pba' AND device_id IN {ids:Array(String)} AND stop_ts = toDateTime64(0, 3, 'UTC') AND updated_at > now64(3) - INTERVAL 35 DAY
  AND cityHash64(public) % 16 = {part:UInt8} LIMIT 300000`

// findBlocksSQL reads the open blocks at some public addresses.
const findBlocksSQL = `SELECT toString(device_id) AS device_id, IPv6NumToString(inside) AS i, IPv6NumToString(public) AS p, first_port, last_port, user, toUnixTimestamp64Milli(start_ts) AS start
FROM nat_blocks FINAL WHERE kind = 'pba' AND device_id IN {ids:Array(String)} AND public IN arrayMap(x -> toIPv6(x), {publics:Array(String)}) AND stop_ts = toDateTime64(0, 3, 'UTC')
ORDER BY start_ts LIMIT 300000`

func (o openBlock) key() (blockKey, *block) {
	pub, _ := ipdr.ParseAddr(o.Public)
	in, _ := ipdr.ParseAddr(o.Inside)
	return blockKey{o.DeviceID, pub, o.First, o.Last}, &block{inside: in, user: o.User, start: time.UnixMilli(o.Start).UTC()}
}

// restore takes over blocks that were open when the service stopped.
func (b *blocks) restore(rows []openBlock) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range rows {
		k, v := r.key()
		if have := b.open[k]; have == nil || v.start.Before(have.start) && v.inside == have.inside {
			b.open[k] = v
		}
	}
}

func (b *blocks) row(k blockKey, v *block, stop, now time.Time) {
	r := ipdr.BlockRow{DeviceID: k.device, Kind: "pba", Inside: ipdr.IP6(v.inside), Public: ipdr.IP6(k.public), FirstPort: k.first, LastPort: k.last,
		User: v.user, StartTS: ipdr.Stamp(v.start), StopTS: ipdr.Open, UpdatedAt: ipdr.Stamp(now)}
	if !stop.IsZero() {
		r.StopTS = ipdr.Stamp(stop)
	}
	v.written = now
	b.push(r)
}

// since is a block's own start time when it is believable.
func since(t, at time.Time) time.Time {
	if t.IsZero() || t.After(at) || at.Sub(t) > 60*24*time.Hour {
		return at
	}
	return t
}

func (b *blocks) event(device string, e natsyslog.Event, user string, at time.Time) {
	at = at.Truncate(time.Millisecond)
	k := blockKey{device, e.Public, e.First, e.Last}
	b.mu.Lock()
	defer b.mu.Unlock()
	o := b.open[k]
	if e.Kind == natsyslog.BlockEnd {
		if o == nil || o.inside != e.Inside {
			b.early = append(b.early, release{k, e.Inside, at, e.Since, user})
			return
		}
		b.row(k, o, at, at)
		delete(b.open, k)
		return
	}
	if o != nil && o.inside == e.Inside {
		if user != "" && o.user == "" || at.Sub(o.written) > refreshBlock {
			if o.user == "" {
				o.user = user
			}
			b.row(k, o, time.Time{}, at)
		}
		return
	}
	v := &block{inside: e.Inside, user: user, start: at}
	if e.Kind == natsyslog.BlockLasts {
		v.start = since(e.Since, at) // given out before we listened
	}
	if o != nil { // its end was not received
		end := v.start
		if end.Before(o.start) {
			end = o.start
		}
		b.row(k, o, end, at)
	}
	for i, r := range b.early {
		if r.blockKey == k && r.inside == e.Inside && e.Kind == natsyslog.BlockStart && at.Sub(r.at) <= reorder {
			b.early = append(b.early[:i], b.early[i+1:]...)
			b.row(k, v, at, at)
			delete(b.open, k)
			return
		}
	}
	b.open[k] = v
	b.row(k, v, time.Time{}, at)
}

// settle ends the blocks whose start this process did not see: another replica did, or nobody.
func (b *blocks) settle(ctx context.Context, now time.Time) error {
	b.mu.Lock()
	var due, rest []release
	for _, r := range b.early {
		if now.Sub(r.at) > reorder && len(due) < 1000 {
			due = append(due, r)
		} else {
			rest = append(rest, r)
		}
	}
	b.early = rest
	b.mu.Unlock()
	if len(due) == 0 {
		return nil
	}
	devices, publics := map[string]bool{}, map[string]bool{}
	for _, r := range due {
		devices[r.device], publics[ipdr.IP6(r.public)] = true, true
	}
	rows, err := b.find(ctx, keys(devices), keys(publics))
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil {
		if len(b.early) < 100000 {
			b.early = append(due, b.early...)
		}
		return err
	}
	for _, r := range due {
		v := &block{inside: r.inside, user: r.user, start: since(r.since, r.at)}
		for _, x := range rows {
			if k, o := x.key(); k == r.blockKey && o.inside == r.inside && !o.start.After(r.at) {
				v = o
			}
		}
		b.row(r.blockKey, v, r.at, now)
	}
	return nil
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// ---- deterministic mappings

type mappings struct {
	push func(ipdr.MappingRow)
	mu   sync.Mutex
	// open are the mappings in force by device and pool.
	open map[[2]string][]ipdr.Mapping
}

func mappingRow(m ipdr.Mapping, now time.Time) ipdr.MappingRow {
	r := ipdr.MappingRow{DeviceID: m.DeviceID, Name: m.Name, HostFirst: ipdr.IP6(m.HostFirst), HostLast: ipdr.IP6(m.HostLast), PublicRanges: ipdr.FormatRanges(m.Public),
		PortFirst: m.PortFirst, PortLast: m.PortLast, BlockSize: m.BlockSize, StartTS: ipdr.Stamp(time.UnixMilli(m.Start)), StopTS: ipdr.Open, UpdatedAt: ipdr.Stamp(now)}
	if m.Stop != 0 {
		r.StopTS = ipdr.Stamp(time.UnixMilli(m.Stop))
	}
	return r
}

func (s *mappings) restore(ms []ipdr.Mapping) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range ms {
		if m.Stop == 0 {
			k := [2]string{m.DeviceID, m.Name}
			s.open[k] = append(s.open[k], m)
		}
	}
}

// event records the router's periodic description. A different one replaces those of the pool
// for the same subscribers.
func (s *mappings) event(device string, e natsyslog.MapEvent, at time.Time) {
	m := ipdr.Mapping{DeviceID: device, Name: e.Pool, HostFirst: e.HostFirst, HostLast: e.HostLast, Public: e.Public, PortFirst: e.PortFirst, PortLast: e.PortLast, BlockSize: e.BlockSize, Start: at.UnixMilli()}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := [2]string{device, e.Pool}
	var keep []ipdr.Mapping
	for _, o := range s.open[k] {
		same := o.HostFirst == m.HostFirst && o.HostLast == m.HostLast && o.PortFirst == m.PortFirst && o.PortLast == m.PortLast && o.BlockSize == m.BlockSize && ipdr.FormatRanges(o.Public) == ipdr.FormatRanges(m.Public)
		switch {
		case same:
			m.Start = o.Start // it goes on; the row is refreshed below
		case o.HostLast.Less(m.HostFirst) || m.HostLast.Less(o.HostFirst):
			keep = append(keep, o) // other subscribers of the pool
		default:
			o.Stop = at.UnixMilli()
			s.push(mappingRow(o, at))
		}
	}
	s.open[k] = append(keep, m)
	s.push(mappingRow(m, at))
}
