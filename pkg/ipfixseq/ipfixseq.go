// Package ipfixseq finds lost IPFIX and NetFlow v9 messages from their sequence numbers, so that
// the NAT log can say where it may have holes (ADR-0183 §7).
//
// RFC 7011 counts data records, NetFlow v9 and VPP count messages. Which one an exporter does
// is learnt from its messages; until then a step counts as loss only if neither explains it.
package ipfixseq

import (
	"sync"
	"time"
)

// Loss is messages (or records) lost from one exporter in a period.
type Loss struct {
	Exporter   string
	Domain     uint32
	Start, End time.Time
	Lost       uint64
	// Records: Lost counts data records, not messages.
	Records bool
}

type streamKey struct {
	exporter string
	domain   uint32
}

type stream struct {
	seq                   uint32
	records               uint32
	perMessage, perRecord int
	at                    time.Time
	nat                   bool

	lost  int64
	start time.Time
	end   time.Time
}

// Detector follows the exporters' sequence numbers.
type Detector struct {
	mu      sync.Mutex
	streams map[streamKey]*stream
}

const (
	// maxGap is the largest step taken for loss; a larger one is an exporter that restarted.
	maxGap     = 1 << 20
	maxStreams = 4096
	votes      = 3
)

// New creates a detector.
func New() *Detector { return &Detector{streams: map[streamKey]*stream{}} }

// Message records a message: its sequence number, how many data records it had, whether some
// were NAT events.
func (d *Detector) Message(exporter string, domain, seq uint32, records int, nat bool, at time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := streamKey{exporter, domain}
	s := d.streams[k]
	if s == nil {
		if len(d.streams) < maxStreams {
			d.streams[k] = &stream{seq: seq, records: uint32(records), at: at, nat: nat} // #nosec G115 -- a message has few records
		}
		return
	}
	s.nat = s.nat || nat
	step := int64(int32(seq - s.seq)) // #nosec G115 -- serial number arithmetic
	prev := int64(s.records)
	switch {
	case step < 0 && step > -1000:
		// Late: it was counted as lost when a later one came first.
		if s.lost > 0 {
			s.lost--
		}
		return
	case step < 0 || step > maxGap:
		s.seq, s.records, s.at = seq, uint32(records), at // restarted
		return
	}
	if prev > 1 {
		switch step {
		case 1:
			s.perMessage++
		case prev:
			s.perRecord++
		}
	}
	expect := max(1, prev)
	switch {
	case s.perMessage >= votes && s.perMessage > s.perRecord:
		expect = 1
	case s.perRecord >= votes && s.perRecord > s.perMessage:
		expect = prev
	}
	if lost := step - expect; lost > 0 {
		if s.lost == 0 {
			s.start = s.at
		}
		s.lost += lost
		s.end = at
	}
	s.seq, s.records, s.at = seq, uint32(records), at // #nosec G115 -- a message has few records
}

// Take returns what was lost since the last call from exporters that send NAT events. Losses in
// the last seconds stay for the next call: their messages may still arrive.
func (d *Detector) Take(now time.Time) []Loss {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []Loss
	for k, s := range d.streams {
		if s.lost > 0 && now.Sub(s.end) > 5*time.Second {
			if s.nat {
				out = append(out, Loss{Exporter: k.exporter, Domain: k.domain, Start: s.start, End: s.end, Lost: uint64(s.lost), Records: s.perRecord >= votes && s.perRecord > s.perMessage})
			}
			s.lost = 0
		}
		if now.Sub(s.at) > 24*time.Hour {
			delete(d.streams, k)
		}
	}
	return out
}
