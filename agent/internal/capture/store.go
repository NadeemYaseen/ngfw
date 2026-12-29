package capture

import (
	"crypto/ecdh"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// DefaultDir holds the segments, capd's configuration and its status.
const DefaultDir = "/var/lib/gencore/captures"

// ErrNoSession means no segment holds the session.
var ErrNoSession = errors.New("session not captured")

// Store reads the segments capd wrote (the agent's side: listing and export).
type Store struct {
	Dir string
	// Key decrypts encrypted segments (SEC-05); nil reads plaintext ones only.
	Key *ecdh.PrivateKey

	mu   sync.Mutex
	sums map[string]*Summary // closed segments; they do not change
}

// NewStore returns a store over dir.
func NewStore(dir string) *Store { return &Store{Dir: dir, sums: map[string]*Summary{}} }

// summary returns a segment's summary: the cached or written one when closed, built from the
// index while open.
func (s *Store) summary(base string) (*Summary, bool, error) {
	s.mu.Lock()
	sum := s.sums[base]
	s.mu.Unlock()
	if sum != nil {
		return sum, true, nil
	}
	b, err := os.ReadFile(base + ".sum.json")
	if err == nil {
		sum = &Summary{}
		if err := json.Unmarshal(b, sum); err != nil {
			return nil, false, fmt.Errorf("%s.sum.json: %w", base, err)
		}
		s.mu.Lock()
		s.sums[base] = sum
		s.mu.Unlock()
		return sum, true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	sum, err = summarize(base)
	return sum, false, err
}

// forget drops cached summaries of segments that are gone.
func (s *Store) forget(bases []string) {
	keep := make(map[string]bool, len(bases))
	for _, b := range bases {
		keep[b] = true
	}
	s.mu.Lock()
	for b := range s.sums {
		if !keep[b] {
			delete(s.sums, b)
		}
	}
	s.mu.Unlock()
}

// Filter selects sessions.
type Filter struct {
	Since, Until time.Time // overlap with [Since, Until]; zero: open
	SessionID    uint64    // 0: any
	Addr         string    // an endpoint address (without port); empty: any
	Peer         string    // with Addr: the other endpoint's address; empty: any
	Port         uint16    // a port of either endpoint; 0: any
	Proto        uint8     // IP protocol; 0: any
	Limit        int       // most recent first; 0: 500
}

// CapturedSession is a session merged across segments.
type CapturedSession struct {
	Session
	Segments int `json:"segments"`
}

// Sessions lists captured sessions, most recent first.
func (s *Store) Sessions(f Filter) ([]CapturedSession, error) {
	if f.Limit <= 0 {
		f.Limit = 500
	}
	bases, err := segments(s.Dir)
	if err != nil {
		return nil, err
	}
	s.forget(bases)
	merged := map[uint64]*CapturedSession{}
	for _, b := range bases {
		sum, _, err := s.summary(b)
		if errors.Is(err, os.ErrNotExist) {
			continue // removed meanwhile
		}
		if err != nil {
			return nil, err
		}
		if !f.Since.IsZero() && sum.End.Before(f.Since) || !f.Until.IsZero() && sum.Start.After(f.Until) {
			continue
		}
		for _, x := range sum.Sessions {
			if f.SessionID != 0 && x.SessionID != f.SessionID {
				continue
			}
			m := merged[x.SessionID]
			if m == nil {
				m = &CapturedSession{Session: *x}
				merged[x.SessionID] = m
			} else {
				if x.First.Before(m.First) {
					m.First = x.First
				}
				if x.Last.After(m.Last) {
					m.Last = x.Last
				}
				m.Packets += x.Packets
				m.Bytes += x.Bytes
				m.Stored += x.Stored
				if x.Trigger == "alert" {
					m.Trigger = "alert"
				}
			}
			m.Segments++
		}
	}
	out := make([]CapturedSession, 0, len(merged))
	for _, m := range merged {
		if !f.Since.IsZero() && m.Last.Before(f.Since) || !f.Until.IsZero() && m.First.After(f.Until) {
			continue
		}
		if f.Addr != "" && !endpointIs(m.Src, f.Addr) && !endpointIs(m.Dst, f.Addr) {
			continue
		}
		// One connection (a Zeek record's, IDS-10): both addresses in either direction.
		if f.Peer != "" && !isPair(m.Src, m.Dst, f.Addr, f.Peer) {
			continue
		}
		if f.Port != 0 && endpointPort(m.Src) != f.Port && endpointPort(m.Dst) != f.Port {
			continue
		}
		if f.Proto != 0 && m.Proto != f.Proto {
			continue
		}
		m.Offset = 0 // per segment; meaningless merged
		out = append(out, *m)
	}
	slices.SortFunc(out, func(a, b CapturedSession) int { return b.Last.Compare(a.Last) })
	if len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// isPair: the endpoints src and dst are the addresses a and b, either way round.
func isPair(src, dst, a, b string) bool {
	return endpointIs(src, a) && endpointIs(dst, b) || endpointIs(src, b) && endpointIs(dst, a)
}

// endpointPort is an endpoint's port (0 when it has none).
func endpointPort(ep string) uint16 {
	if ap, err := netip.ParseAddrPort(ep); err == nil {
		return ap.Port()
	}
	return 0
}

func endpointIs(ep, addr string) bool {
	if ep == addr {
		return true
	}
	want, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	// "a.b.c.d:port", "[v6]:port", or an address alone (neither TCP nor UDP).
	if ap, err := netip.ParseAddrPort(ep); err == nil {
		return ap.Addr().Unmap() == want.Unmap()
	}
	if a, err := netip.ParseAddr(ep); err == nil {
		return a.Unmap() == want.Unmap()
	}
	return false
}

// WritePcap writes a session's packets, in time order across segments, as a pcap file
// (nanosecond timestamps, LINKTYPE_RAW). It returns the packets written.
func (s *Store) WritePcap(w io.Writer, session uint64) (int, error) {
	bases, err := segments(s.Dir)
	if err != nil {
		return 0, err
	}
	var hdr [24]byte
	le := binary.LittleEndian
	le.PutUint32(hdr[0:], 0xa1b23c4d) // nanosecond pcap
	le.PutUint16(hdr[4:], 2)
	le.PutUint16(hdr[6:], 4)
	le.PutUint32(hdr[16:], 65535)
	le.PutUint32(hdr[20:], linkTypeRaw)
	n, started := 0, false
	for _, b := range bases {
		sum, _, err := s.summary(b)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return n, err
		}
		if !slices.ContainsFunc(sum.Sessions, func(x *Session) bool { return x.SessionID == session }) {
			continue
		}
		if !started {
			if _, err := w.Write(hdr[:]); err != nil {
				return n, err
			}
			started = true
		}
		k, err := copyPackets(w, b, session, s.Key)
		n += k
		if err != nil {
			return n, err
		}
	}
	if !started {
		return 0, ErrNoSession
	}
	return n, nil
}

func copyPackets(w io.Writer, base string, session uint64, key *ecdh.PrivateKey) (int, error) {
	f, err := openPcap(base, key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil // removed by retention meanwhile
		}
		return 0, fmt.Errorf("%s.pcapng: %w", base, err)
	}
	defer f.Close()
	var entries []idxEntry
	if err := readIndex(base, f.size, func(e *idxEntry) {
		if e.session == session {
			entries = append(entries, *e)
		}
	}); err != nil {
		return 0, err
	}
	le := binary.LittleEndian
	buf := make([]byte, 16+65536)
	n := 0
	for _, e := range entries {
		data := buf[16 : 16+e.caplen]
		if _, err := f.ReadAt(data, int64(e.offset)+epbHdrSize); err != nil {
			if f.enc && errors.Is(err, io.ErrUnexpectedEOF) {
				return n, nil // the open segment's last slot is being re-sealed: the rest next time
			}
			return n, fmt.Errorf("%s.pcapng at %d: %w", base, e.offset, err)
		}
		le.PutUint32(buf[0:], uint32(e.ts/1e9))
		le.PutUint32(buf[4:], uint32(e.ts%1e9))
		le.PutUint32(buf[8:], e.caplen)
		le.PutUint32(buf[12:], e.origlen)
		if _, err := w.Write(buf[:16+e.caplen]); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
