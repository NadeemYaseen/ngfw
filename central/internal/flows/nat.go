package flows

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/netsampler/goflow2/v2/decoders/netflow"
)

// NATEvent is a NAT event in a flow record (RFC 8158; Cisco's and MikroTik's NetFlow v9 use the
// same elements).
type NATEvent struct {
	// Event is the natEvent value: 1 and 2 create and delete, and their variants.
	Event                    uint8
	At                       time.Time
	Proto                    uint8
	VRF, Pool, Limit         uint32
	Src, NATSrc, Dst, NATDst netip.Addr
	SrcPort, NATSrcPort      uint16
	DstPort, NATDstPort      uint16
	// PortFirst and PortLast are a block's ports (events 16 and 17).
	PortFirst, PortLast uint16
	// counted: the record is a flow with its traffic too.
	counted bool
}

// NATMessage is one message with its NAT events, for the IPDR records (ADR-0183 §10).
type NATMessage struct {
	Source   string // the flow source's id
	Domain   uint32
	Sequence uint32
	Records  int
	Events   []NATEvent
	At       time.Time
}

// natMessage reads the NAT events of a decoded message; ok is false for other protocols.
func natMessage(msg any, now time.Time) (m NATMessage, ok bool) {
	var sets []any
	var export time.Time
	var boot time.Time // when the exporter started, for times counted from there
	switch p := msg.(type) {
	case *netflow.NFv9Packet:
		sets, m.Domain, m.Sequence = p.FlowSets, p.SourceId, p.SequenceNumber
		export = time.Unix(int64(p.UnixSeconds), 0)
		boot = export.Add(-time.Duration(p.SystemUptime) * time.Millisecond)
	case *netflow.IPFIXPacket:
		sets, m.Domain, m.Sequence = p.FlowSets, p.ObservationDomainId, p.SequenceNumber
		export = time.Unix(int64(p.ExportTime), 0)
	default:
		return m, false
	}
	m.At = now
	for _, s := range sets {
		switch fs := s.(type) {
		case netflow.DataFlowSet:
			m.Records += len(fs.Records)
			for _, r := range fs.Records {
				if e, ok := natEvent(r.Values, boot); ok {
					// Routers' clocks are not trusted: the record's age when it was sent is.
					age := time.Duration(0)
					if !e.At.IsZero() {
						age = min(max(export.Sub(e.At), 0), 10*time.Minute)
					}
					e.At = now.Add(-age)
					m.Events = append(m.Events, e)
				}
			}
		case netflow.OptionsDataFlowSet:
			m.Records += len(fs.Records)
		}
	}
	return m, true
}

func natEvent(fields []netflow.DataField, boot time.Time) (e NATEvent, ok bool) {
	var firewall uint8
	var first, last time.Time
	for _, f := range fields {
		b, isBytes := f.Value.([]byte)
		if !isBytes || f.PenProvided {
			continue
		}
		var n uint64
		if len(b) <= 8 {
			for _, x := range b {
				n = n<<8 | uint64(x)
			}
		}
		addr := func() netip.Addr { a, _ := netip.AddrFromSlice(b); return a.Unmap() }
		switch f.Type { // IANA IPFIX information elements
		case 230: // natEvent
			e.Event, ok = uint8(n), true // #nosec G115 -- one octet
		case 233: // firewallEvent (Cisco NSEL)
			firewall = uint8(n) // #nosec G115 -- one octet
		case 4:
			e.Proto = uint8(n) // #nosec G115 -- one octet
		case 7:
			e.SrcPort = uint16(n) // #nosec G115 -- two octets
		case 11:
			e.DstPort = uint16(n) // #nosec G115 -- two octets
		case 8, 27:
			e.Src = addr()
		case 12, 28:
			e.Dst = addr()
		case 225, 281:
			e.NATSrc = addr()
		case 226, 282:
			e.NATDst = addr()
		case 227:
			e.NATSrcPort = uint16(n) // #nosec G115 -- two octets
		case 228:
			e.NATDstPort = uint16(n) // #nosec G115 -- two octets
		case 234:
			e.VRF = uint32(n) // #nosec G115 -- four octets
		case 283:
			e.Pool = uint32(n) // #nosec G115 -- four octets
		case 471, 472, 473, 474, 475:
			e.Limit = uint32(n) // #nosec G115 -- four octets
		case 361:
			e.PortFirst = uint16(n) // #nosec G115 -- two octets
		case 362:
			e.PortLast = uint16(n) // #nosec G115 -- two octets
		case 322, 150: // observationTimeSeconds, flowStartSeconds
			e.At = time.Unix(int64(n), 0) // #nosec G115 -- a time
		case 323: // observationTimeMilliseconds
			e.At = time.UnixMilli(int64(n)) // #nosec G115 -- a time
		case 324, 325: // observationTimeMicroseconds, -Nanoseconds (NTP format)
			if len(b) == 8 {
				e.At = time.Unix(int64(binary.BigEndian.Uint32(b))-2208988800, int64(binary.BigEndian.Uint32(b[4:]))*1e9>>32)
			}
		case 152: // flowStartMilliseconds
			first = time.UnixMilli(int64(n)) // #nosec G115 -- a time
		case 153: // flowEndMilliseconds
			last = time.UnixMilli(int64(n)) // #nosec G115 -- a time
		case 22: // FIRST_SWITCHED
			if !boot.IsZero() {
				first = boot.Add(time.Duration(n) * time.Millisecond) // #nosec G115 -- milliseconds since start
			}
		case 21: // LAST_SWITCHED
			if !boot.IsZero() {
				last = boot.Add(time.Duration(n) * time.Millisecond) // #nosec G115 -- milliseconds since start
			}
		case 1, 2, 23, 24, 85, 86, 231, 232:
			e.counted = e.counted || n > 0
		}
	}
	if e.At.IsZero() {
		if e.At = first; e.Ends() && !last.IsZero() {
			e.At = last
		}
	}
	if !ok && (firewall == 1 || firewall == 2) && e.NATSrc.IsValid() {
		e.Event, ok = firewall, true
	}
	return e, ok && e.Event != 0
}

// Begins and Ends say whether the event is the start or the end of a session or binding.
func (e *NATEvent) Begins() bool { return slices.Contains([]uint8{1, 4, 6, 8, 10, 14}, e.Event) }

// Ends is Begins' counterpart.
func (e *NATEvent) Ends() bool { return slices.Contains([]uint8{2, 5, 7, 9, 11, 15}, e.Event) }

// only reports whether the message has NAT events without traffic counters and nothing else.
func (m *NATMessage) only() bool {
	return len(m.Events) > 0 && len(m.Events) == m.Records && !slices.ContainsFunc(m.Events, func(e NATEvent) bool { return e.counted })
}
