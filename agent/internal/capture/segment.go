package capture

import (
	"bufio"
	"cmp"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A segment is three files in <dir>/<YYYY-MM-DD>/ named by the segment's start (unix ns):
//
//	<start>.pcapng    one pcapng section: an interface description block per data-plane
//	                  interface (as packets on it arrive), then enhanced packet blocks; when
//	                  capd.json has encrypt_to, encrypted as crypt.go describes (offsets in
//	                  the index are then offsets in the plaintext)
//	<start>.idx       idxMagic, then an idxEntry per packet, in file order (idxMagicV1:
//	                  segments written before IPv6 addresses were indexed, read as well)
//	<start>.sum.json  the sessions in the segment, written when it is closed
//
// The pcapng file is written before its idx entries, so a reader that sees an entry finds the
// packet (once the writer flushed; entries past the end of the file are skipped).

const (
	// idxMagic's entries hold 16-byte addresses (IPv4 as IPv4-mapped IPv6), so IPv6 sessions
	// carry their addresses and ports (CAP-01). idxMagicV1's held IPv4 only, in 48 bytes.
	idxMagic       = "GCIDX02\x00"
	idxEntrySize   = 72
	idxMagicV1     = "GCIDX01\x00"
	idxEntrySizeV1 = 48
	linkTypeRaw    = 101 // LINKTYPE_RAW: the packet starts at the IP header
	epbHdrSize     = 28
)

// Session is one captured session in a segment or, merged, across segments.
type Session struct {
	SessionID uint64 `json:"session_id,string"` // above 2^53: a string in JSON
	Profile   uint8  `json:"profile_index"`
	// ProfileName is the profile's name when the session was captured. Indexes change when
	// profiles are added or removed; segments written before this field have none.
	ProfileName string    `json:"profile,omitempty"`
	Trigger     string    `json:"trigger"` // policy or alert
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
	Packets     uint64    `json:"packets"`
	Bytes       uint64    `json:"bytes"`  // as on the wire (IP length)
	Stored      uint64    `json:"stored"` // captured bytes (snaplen)
	Proto       uint8     `json:"proto"`
	Src         string    `json:"src"` // initiator address:port
	Dst         string    `json:"dst"`
	Offset      uint64    `json:"offset"` // of the first packet in the segment
}

// Summary is a closed segment's .sum.json.
type Summary struct {
	Start    time.Time  `json:"start"`
	End      time.Time  `json:"end"`
	Bytes    int64      `json:"bytes"`
	Sessions []*Session `json:"sessions"`
}

type idxEntry struct {
	session, offset, ts uint64
	origlen, caplen     uint32
	src, dst            [16]byte // IPv4 as IPv4-mapped
	sport, dport        uint16
	proto, trigger      uint8
	profile, dir        uint8
}

func (e *idxEntry) put(b []byte) {
	le := binary.LittleEndian
	le.PutUint64(b[0:], e.session)
	le.PutUint64(b[8:], e.offset)
	le.PutUint64(b[16:], e.ts)
	le.PutUint32(b[24:], e.origlen)
	le.PutUint32(b[28:], e.caplen)
	copy(b[32:], e.src[:])
	copy(b[48:], e.dst[:])
	le.PutUint16(b[64:], e.sport)
	le.PutUint16(b[66:], e.dport)
	b[68], b[69], b[70], b[71] = e.proto, e.trigger, e.profile, e.dir
}

func (e *idxEntry) get(b []byte) {
	le := binary.LittleEndian
	e.session, e.offset, e.ts = le.Uint64(b[0:]), le.Uint64(b[8:]), le.Uint64(b[16:])
	e.origlen, e.caplen = le.Uint32(b[24:]), le.Uint32(b[28:])
	copy(e.src[:], b[32:48])
	copy(e.dst[:], b[48:64])
	e.sport, e.dport = le.Uint16(b[64:]), le.Uint16(b[66:])
	e.proto, e.trigger, e.profile, e.dir = b[68], b[69], b[70], b[71]
}

// getV1 reads an entry of an idxMagicV1 index (IPv4 addresses).
func (e *idxEntry) getV1(b []byte) {
	le := binary.LittleEndian
	e.session, e.offset, e.ts = le.Uint64(b[0:]), le.Uint64(b[8:]), le.Uint64(b[16:])
	e.origlen, e.caplen = le.Uint32(b[24:]), le.Uint32(b[28:])
	e.src = netip.AddrFrom4([4]byte(b[32:36])).As16()
	e.dst = netip.AddrFrom4([4]byte(b[36:40])).As16()
	e.sport, e.dport = le.Uint16(b[40:]), le.Uint16(b[42:])
	e.proto, e.trigger, e.profile, e.dir = b[44], b[45], b[46], b[47]
}

// IPv6 extension headers flowOf steps over to find the transport header (RFC 8200 §4).
const (
	ip6HopByHop = 0
	ip6Routing  = 43
	ip6Fragment = 44
	ip6DestOpts = 60
)

// flowOf reads the 5-tuple of an IPv4 or IPv6 packet as the initiator sent it (dir 1: the
// responder sent this one). Addresses are 16 bytes, IPv4 as IPv4-mapped; an unreadable packet
// gives the zero tuple. Ports are read only from a TCP or UDP header in the captured bytes, and
// not from a fragment after the first.
func flowOf(data []byte, dir uint8) (src, dst [16]byte, sport, dport uint16, proto uint8) {
	var l4 int
	switch {
	case len(data) >= 20 && data[0]>>4 == 4:
		src = netip.AddrFrom4([4]byte(data[12:16])).As16()
		dst = netip.AddrFrom4([4]byte(data[16:20])).As16()
		proto = data[9]
		l4 = int(data[0]&0xf) * 4
		if binary.BigEndian.Uint16(data[6:])&0x1fff != 0 {
			l4 = -1 // a later fragment: no transport header
		}
	case len(data) >= 40 && data[0]>>4 == 6:
		copy(src[:], data[8:24])
		copy(dst[:], data[24:40])
		proto, l4 = data[6], 40
		// At most a few extension headers; each step moves forward, so this ends.
		for i := 0; i < 8 && l4 >= 0; i++ {
			switch proto {
			case ip6HopByHop, ip6Routing, ip6DestOpts:
				if len(data) < l4+2 {
					l4 = -1
					break
				}
				proto, l4 = data[l4], l4+(int(data[l4+1])+1)*8
			case ip6Fragment:
				if len(data) < l4+8 {
					l4 = -1
					break
				}
				if binary.BigEndian.Uint16(data[l4+2:])&0xfff8 != 0 {
					proto, l4 = data[l4], -1 // a later fragment
					break
				}
				proto, l4 = data[l4], l4+8
			default:
				i = 8
			}
		}
	default:
		return
	}
	if (proto == 6 || proto == 17) && l4 >= 0 && len(data) >= l4+4 {
		sport = binary.BigEndian.Uint16(data[l4:])
		dport = binary.BigEndian.Uint16(data[l4+2:])
	}
	if dir == 1 {
		src, dst, sport, dport = dst, src, dport, sport
	}
	return
}

func (e *idxEntry) endpoints() (string, string) {
	a, b := netip.AddrFrom16(e.src).Unmap(), netip.AddrFrom16(e.dst).Unmap()
	if e.proto != 6 && e.proto != 17 {
		return a.String(), b.String()
	}
	return netip.AddrPortFrom(a, e.sport).String(), netip.AddrPortFrom(b, e.dport).String()
}

// add folds a packet into the segment's sessions.
func addToSessions(m map[uint64]*Session, order *[]*Session, e *idxEntry) {
	s := m[e.session]
	t := time.Unix(0, int64(e.ts)).UTC()
	if s == nil {
		src, dst := e.endpoints()
		s = &Session{SessionID: e.session, Profile: e.profile, Trigger: TriggerName(e.trigger), First: t, Last: t,
			Proto: e.proto, Src: src, Dst: dst, Offset: e.offset}
		m[e.session] = s
		*order = append(*order, s)
	}
	if t.Before(s.First) {
		s.First = t
	}
	if t.After(s.Last) {
		s.Last = t
	}
	s.Packets++
	s.Bytes += uint64(e.origlen)
	s.Stored += uint64(e.caplen)
}

// segWriter writes one segment.
type segWriter struct {
	base     string // path without extension
	start    time.Time
	f, idx   *os.File
	enc      *encWriter // nil: plaintext pcapng
	w, iw    *bufio.Writer
	off      int64
	ifaces   map[uint32]uint32 // sw_if_index → pcapng interface id
	sessions map[uint64]*Session
	order    []*Session
	ifName   func(uint32) string
	profName func(uint8) string // nil: names are not recorded
	buf      []byte
}

// openSegment starts a segment; with to, its pcapng is encrypted to that public key (crypt.go).
func openSegment(dir string, start time.Time, ifName func(uint32) string, profName func(uint8) string, to *ecdh.PublicKey) (*segWriter, error) {
	day := filepath.Join(dir, start.UTC().Format("2006-01-02"))
	if err := os.MkdirAll(day, 0o700); err != nil {
		return nil, err
	}
	base := filepath.Join(day, strconv.FormatInt(start.UnixNano(), 10))
	f, err := os.OpenFile(base+".pcapng", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	idx, err := os.OpenFile(base+".idx", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		f.Close()
		os.Remove(base + ".pcapng")
		return nil, err
	}
	var out io.Writer = f
	var enc *encWriter
	if to != nil {
		if enc, err = newEncWriter(f, to); err != nil {
			f.Close()
			idx.Close()
			os.Remove(base + ".pcapng")
			os.Remove(base + ".idx")
			return nil, err
		}
		out = enc
	}
	s := &segWriter{base: base, start: start, f: f, idx: idx, enc: enc, w: bufio.NewWriterSize(out, 256<<10), iw: bufio.NewWriterSize(idx, 64<<10),
		ifaces: map[uint32]uint32{}, sessions: map[uint64]*Session{}, ifName: ifName, profName: profName}
	s.block(0x0A0D0D0A, func(b []byte) []byte {
		b = binary.LittleEndian.AppendUint32(b, 0x1A2B3C4D)
		b = binary.LittleEndian.AppendUint16(b, 1)
		b = binary.LittleEndian.AppendUint16(b, 0)
		b = binary.LittleEndian.AppendUint64(b, ^uint64(0)) // section length unknown
		b = option(b, 4, []byte("Gencore NGFW capd"))       // shb_userappl
		return option(b, 0, nil)
	})
	_, err = s.iw.WriteString(idxMagic)
	return s, err
}

func option(b []byte, code uint16, v []byte) []byte {
	b = binary.LittleEndian.AppendUint16(b, code)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(v)))
	b = append(b, v...)
	for len(v)%4 != 0 {
		b = append(b, 0)
		v = append(v, 0)
	}
	return b
}

// block writes a pcapng block whose body fill appends.
func (s *segWriter) block(typ uint32, fill func([]byte) []byte) {
	b := s.buf[:0]
	b = binary.LittleEndian.AppendUint32(b, typ)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = fill(b)
	n := uint32(len(b) + 4)
	binary.LittleEndian.PutUint32(b[4:], n)
	b = binary.LittleEndian.AppendUint32(b, n)
	s.w.Write(b) //nolint:errcheck // bufio keeps the first error; flush returns it
	s.off += int64(len(b))
	s.buf = b
}

func (s *segWriter) iface(sw uint32) uint32 {
	if id, ok := s.ifaces[sw]; ok {
		return id
	}
	id := uint32(len(s.ifaces))
	s.ifaces[sw] = id
	name := s.ifName(sw)
	s.block(1, func(b []byte) []byte {
		b = binary.LittleEndian.AppendUint16(b, linkTypeRaw)
		b = binary.LittleEndian.AppendUint16(b, 0)
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = option(b, 2, []byte(name)) // if_name
		b = option(b, 9, []byte{9})    // if_tsresol: nanoseconds
		return option(b, 0, nil)
	})
	return id
}

// write appends a record; it returns the bytes the segment grew by.
func (s *segWriter) write(r *Record) int64 {
	before := s.off
	id := s.iface(r.SwIfIndex)
	e := idxEntry{session: r.SessionID, ts: r.TsNs, origlen: r.Origlen, caplen: r.Caplen, trigger: r.Trigger, profile: r.Profile, dir: r.Dir}
	e.src, e.dst, e.sport, e.dport, e.proto = flowOf(r.Data, r.Dir)
	e.offset = uint64(s.off)
	s.block(6, func(b []byte) []byte {
		le := binary.LittleEndian
		b = le.AppendUint32(b, id)
		b = le.AppendUint32(b, uint32(r.TsNs>>32))
		b = le.AppendUint32(b, uint32(r.TsNs))
		b = le.AppendUint32(b, r.Caplen)
		b = le.AppendUint32(b, r.Origlen)
		b = append(b, r.Data...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		flags := uint32(1) // inbound
		if r.Output {
			flags = 2
		}
		b = option(b, 2, le.AppendUint32(nil, flags)) // epb_flags: direction
		return option(b, 0, nil)
	})
	var ib [idxEntrySize]byte
	e.put(ib[:])
	s.iw.Write(ib[:]) //nolint:errcheck // see block
	n := len(s.order)
	addToSessions(s.sessions, &s.order, &e)
	if len(s.order) > n && s.profName != nil {
		x := s.order[n]
		x.ProfileName = s.profName(x.Profile)
	}
	return s.off - before
}

// flush makes what was written readable: packets first, then their index entries.
func (s *segWriter) flush() error { return s.flushing(false) }

func (s *segWriter) flushing(force bool) error {
	if err := s.w.Flush(); err != nil {
		return err
	}
	if s.enc != nil {
		if err := s.enc.flush(force); err != nil {
			return err
		}
	}
	return s.iw.Flush()
}

func (s *segWriter) close(end time.Time) error {
	err := s.flushing(true)
	err = errors.Join(err, s.f.Close(), s.idx.Close())
	sum := Summary{Start: s.start.UTC(), End: end.UTC(), Bytes: s.off, Sessions: s.order}
	return errors.Join(err, writeSummary(s.base, &sum))
}

func writeSummary(base string, sum *Summary) error {
	if sum.Sessions == nil {
		sum.Sessions = []*Session{}
	}
	b, err := json.Marshal(sum)
	if err != nil {
		return err
	}
	tmp := base + ".sum.json.tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, base+".sum.json")
}

// readIndex calls fn for each complete entry of a segment's index whose packet is in the
// pcapng file (size bytes long).
func readIndex(base string, size int64, fn func(*idxEntry)) error {
	f, err := os.Open(base + ".idx")
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64<<10)
	var magic [8]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil // just made
		}
		return err
	}
	size1, get := idxEntrySize, (*idxEntry).get
	switch string(magic[:]) {
	case idxMagic:
	case idxMagicV1:
		size1, get = idxEntrySizeV1, (*idxEntry).getV1
	default:
		return fmt.Errorf("%s.idx: not a capture index", base)
	}
	var buf [idxEntrySize]byte
	b := buf[:size1]
	var e idxEntry
	for {
		if _, err := io.ReadFull(r, b); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		get(&e, b)
		if int64(e.offset)+epbHdrSize+int64(e.caplen) > size {
			continue
		}
		fn(&e)
	}
}

// summarize builds the summary of a segment from its index (an open segment, or one a crash
// left without its .sum.json).
func summarize(base string) (*Summary, error) {
	fi, err := os.Stat(base + ".pcapng")
	if err != nil {
		return nil, err
	}
	size, _, err := pcapSize(base)
	if err != nil {
		return nil, err
	}
	m := map[uint64]*Session{}
	var order []*Session
	if err := readIndex(base, size, func(e *idxEntry) { addToSessions(m, &order, e) }); err != nil {
		return nil, err
	}
	start, _ := strconv.ParseInt(filepath.Base(base), 10, 64)
	sum := &Summary{Start: time.Unix(0, start).UTC(), End: fi.ModTime().UTC(), Bytes: size, Sessions: order}
	for _, s := range order {
		if s.Last.After(sum.End) {
			sum.End = s.Last
		}
	}
	return sum, nil
}

// segments lists the segment bases under dir, oldest first.
func segments(dir string) ([]string, error) {
	days, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range days {
		if !d.IsDir() {
			continue
		}
		if _, err := time.Parse("2006-01-02", d.Name()); err != nil {
			continue
		}
		fs, err := os.ReadDir(filepath.Join(dir, d.Name()))
		if err != nil {
			return nil, err
		}
		for _, f := range fs {
			if n, ok := strings.CutSuffix(f.Name(), ".pcapng"); ok {
				if _, err := strconv.ParseInt(n, 10, 64); err == nil {
					out = append(out, filepath.Join(dir, d.Name(), n))
				}
			}
		}
	}
	sortBases(out)
	return out, nil
}

func baseStart(base string) int64 {
	n, _ := strconv.ParseInt(filepath.Base(base), 10, 64)
	return n
}

func sortBases(b []string) {
	slices.SortFunc(b, func(x, y string) int { return cmp.Compare(baseStart(x), baseStart(y)) })
}

func removeSegment(base string) error {
	var errs []error
	for _, ext := range []string{".pcapng", ".idx", ".sum.json"} {
		if err := os.Remove(base + ext); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	os.Remove(filepath.Dir(base)) // the day, once empty
	return errors.Join(errs...)
}
