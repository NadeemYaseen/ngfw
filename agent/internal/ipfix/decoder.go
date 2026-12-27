package ipfix

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/netsampler/goflow2/v2/decoders/netflow"
)

// Kind classifies a decoded record by the fields it carries.
type Kind int

const (
	// KindUnknown carries neither counters nor Gencore context.
	KindUnknown Kind = iota
	// KindFlow is a flowprobe record (has packetDeltaCount).
	KindFlow
	// KindContext is a Gencore session-context record (5-tuple + session id, no counters).
	KindContext
	// KindApp is a Gencore application-metadata record (session id + app fields, no 5-tuple).
	KindApp
	// KindNAT is a NAT event (RFC 8158: session create/delete, pool exhausted, quota).
	KindNAT
	// KindDeny is a gfw record of a denied connection attempt (ADR-0056): a one-packet flow with
	// the ACL entry that denied it.
	KindDeny
	// KindEnd is gdpi's end-of-flow record (ADR-0101): the session context and application, why
	// and when the flow ended, and each direction's totals.
	KindEnd
	// KindDHCP is gdpi's record of one DHCP message (ADR-0129): a client's discover, request
	// or inform with its fingerprint, or a server's ack.
	KindDHCP
	// KindDNS is gdpi's record of one DNS response to an A or AAAA question (ADR-0129). Src is
	// the client, Dst the server.
	KindDNS
)

func (k Kind) String() string {
	switch k {
	case KindFlow:
		return "flow"
	case KindContext:
		return "context"
	case KindApp:
		return "app"
	case KindNAT:
		return "nat"
	case KindDeny:
		return "deny"
	case KindEnd:
		return "end"
	case KindDHCP:
		return "dhcp"
	case KindDNS:
		return "dns"
	}
	return "unknown"
}

// Record is one decoded data record with typed fields; absent fields keep their zero value and
// the Has* flags say which groups were present.
type Record struct {
	Kind       Kind
	TemplateID uint16
	ExportTime time.Time

	// 5-tuple and L3/L4
	IPVersion uint8
	Proto     uint8
	Src, Dst  netip.Addr
	SrcPort   uint16
	DstPort   uint16
	TCPFlags  uint8
	TOS       uint8
	HasTuple  bool

	// flowprobe
	InIf, OutIf    uint32
	Direction      uint8
	Packets, Bytes uint64
	FlowStart      time.Time
	FlowEnd        time.Time

	// NAT (IANA)
	NATSrc, NATDst         netip.Addr
	NATSrcPort, NATDstPort uint16

	// NAT event logging (RFC 8158)
	NATEvent    uint8
	HasNATEvent bool
	ObsTime     time.Time
	NATPoolID   uint32
	NATQuota    uint32

	// Gencore context
	SessionID  uint64
	HasSession bool
	RuleID     string
	Verdict    uint8
	InZone     string
	OutZone    string
	ClientUser string
	CaptureRef string
	VRF        uint32
	HasVRF     bool
	TenantID   uint32
	// gfw deny records (ADR-0056)
	ACLIndex, ACLEntry uint32
	HasACL             bool

	// End of flow (gdpi, ADR-0101): IPFIX flowEndReason and the initiator's and responder's
	// totals (RFC 5103 style IEs 231, 232, 298, 299).
	EndReason                uint8
	HasEnd                   bool
	InitOctets, RespOctets   uint64
	InitPackets, RespPackets uint64

	// Gencore application metadata
	AppID         uint32
	AppName       string
	AppCategory   string
	AppConfidence uint8
	SNI           string
	JA4           string
	RiskBitmap    uint64
	DPIState      uint8
	HasApp        bool

	// DHCP message (ADR-0129).
	DHCP *DHCPMessage
	DNS  *DNSAnswer
}

// DHCPMessage is what gdpi's DHCP record carries.
type DHCPMessage struct {
	MsgType   uint8            // option 53: 1 discover, 3 request, 5 ack, 8 inform
	MAC       net.HardwareAddr // chaddr
	Hostname  string           // option 12, else option 81's name
	Vendor    string           // option 60
	Params    []byte           // option 55, in order
	Requested netip.Addr       // option 50 (invalid when absent)
	Ciaddr    netip.Addr       // the client's address (invalid when 0.0.0.0)
	Yiaddr    netip.Addr       // the address an ack gives (invalid when 0.0.0.0)
}

// DNSAnswer is what gdpi's DNS record carries.
type DNSAnswer struct {
	Query   string
	QType   uint16
	Rcode   uint8
	TTL     uint32 // lowest TTL of the answers
	Answers []netip.Addr
	CNAME   string
}

// Message is a decoded IPFIX packet.
type Message struct {
	ExportTime        time.Time
	Sequence          uint32
	ObservationDomain uint32
	Records           []Record
	// Templates counts template records seen in this message; TemplateIDs are the data
	// templates' IDs.
	Templates   int
	TemplateIDs []uint16
	// Undecodable counts data sets whose template is not known yet.
	Undecodable int
}

// Decoder keeps per-observation-domain templates and maps data records.
type Decoder struct {
	templates netflow.NetFlowTemplateSystem
	pen       uint32
}

// NewDecoder creates a decoder that recognises Gencore IEs under the given enterprise number.
func NewDecoder(pen uint32) *Decoder {
	return &Decoder{templates: netflow.CreateTemplateSystem(), pen: pen}
}

// ErrNotIPFIX is returned for packets that are not IPFIX (version 10) or NetFlow v9.
var ErrNotIPFIX = errors.New("ipfix: not an IPFIX/NetFlow v9 packet")

// Decode parses one UDP payload. Templates are remembered for later data sets.
func (d *Decoder) Decode(payload []byte) (*Message, error) {
	if len(payload) < 16 {
		return nil, ErrNotIPFIX
	}
	buf := bytes.NewBuffer(payload)
	var nfv9 netflow.NFv9Packet
	var pkt netflow.IPFIXPacket
	if err := netflow.DecodeMessageVersion(buf, d.templates, &nfv9, &pkt); err != nil && !errors.Is(err, netflow.ErrorTemplateNotFound) {
		return nil, fmt.Errorf("ipfix: %w", err)
	}
	// A data set whose template has not arrived yet is returned as a RawFlowSet and counted as
	// undecodable below; the rest of the message is still used.
	msg := &Message{Sequence: pkt.SequenceNumber, ObservationDomain: pkt.ObservationDomainId}
	if pkt.Version != 10 {
		// NetFlow v9 (third-party exporters) decodes too; map its data sets the same way.
		msg.ExportTime = time.Unix(int64(nfv9.UnixSeconds), 0).UTC()
		msg.Sequence, msg.ObservationDomain = nfv9.SequenceNumber, nfv9.SourceId
		d.collect(msg, nfv9.FlowSets)
		return msg, nil
	}
	msg.ExportTime = time.Unix(int64(pkt.ExportTime), 0).UTC()
	d.collect(msg, pkt.FlowSets)
	return msg, nil
}

func (d *Decoder) collect(msg *Message, sets []interface{}) {
	for _, set := range sets {
		switch fs := set.(type) {
		case netflow.TemplateFlowSet:
			msg.Templates += len(fs.Records)
			for _, r := range fs.Records {
				msg.TemplateIDs = append(msg.TemplateIDs, r.TemplateId)
			}
		case netflow.IPFIXOptionsTemplateFlowSet, netflow.NFv9OptionsTemplateFlowSet:
			msg.Templates++
		case netflow.RawFlowSet:
			msg.Undecodable++
		case netflow.DataFlowSet:
			for _, rec := range fs.Records {
				r := d.mapRecord(rec, fs.Id)
				r.ExportTime = msg.ExportTime
				msg.Records = append(msg.Records, r)
			}
		}
	}
}

// mapRecord converts raw data fields into a typed Record and classifies it.
func (d *Decoder) mapRecord(rec netflow.DataRecord, templateID uint16) Record {
	r := Record{TemplateID: templateID}
	hasPackets := false
	for _, f := range rec.Values {
		v, _ := f.Value.([]byte)
		if f.PenProvided {
			if f.Pen == d.pen {
				d.mapGencore(&r, f.Type, v)
			}
			continue
		}
		switch f.Type {
		case ieOctetDeltaCount:
			r.Bytes = u64(v)
		case iePacketDeltaCount:
			r.Packets = u64(v)
			hasPackets = true
		case ieProtocolIdentifier:
			r.Proto = uint8(u64(v))
		case ieIPClassOfService:
			r.TOS = uint8(u64(v))
		case ieTCPControlBits:
			r.TCPFlags = uint8(u64(v))
		case ieSourcePort:
			r.SrcPort = uint16(u64(v))
		case ieDestinationPort:
			r.DstPort = uint16(u64(v))
		case ieSourceIPv4, ieSourceIPv6:
			r.Src = addr(v)
			r.HasTuple = true
		case ieDestinationIPv4, ieDestinationIPv6:
			r.Dst = addr(v)
			r.HasTuple = true
		case ieIngressInterface:
			r.InIf = uint32(u64(v))
		case ieEgressInterface:
			r.OutIf = uint32(u64(v))
		case ieFlowDirection:
			r.Direction = uint8(u64(v))
		case ieFlowStartNanos:
			r.FlowStart = ntpTime(v)
		case ieFlowEndNanos:
			r.FlowEnd = ntpTime(v)
		case ieFlowEndReason:
			r.EndReason = uint8(u64(v))
			r.HasEnd = true
		case ieInitiatorOctets:
			r.InitOctets = u64(v)
		case ieResponderOctets:
			r.RespOctets = u64(v)
		case ieInitiatorPackets:
			r.InitPackets = u64(v)
		case ieResponderPackets:
			r.RespPackets = u64(v)
		case ieFlowStartMillis:
			r.FlowStart = time.UnixMilli(int64(u64(v))).UTC()
		case ieFlowEndMillis:
			r.FlowEnd = time.UnixMilli(int64(u64(v))).UTC()
		case iePostNATSourceIPv4, iePostNATSourceIPv6:
			r.NATSrc = addr(v)
		case iePostNATDestIPv4, iePostNATDestIPv6:
			r.NATDst = addr(v)
		case iePostNAPTSourcePort:
			r.NATSrcPort = uint16(u64(v))
		case iePostNAPTDestPort:
			r.NATDstPort = uint16(u64(v))
		case ieNATEvent:
			r.NATEvent = uint8(u64(v))
			r.HasNATEvent = true
		case ieObservationTimeMs:
			r.ObsTime = time.UnixMilli(int64(u64(v))).UTC()
		case ieIngressVRFID:
			r.VRF = uint32(u64(v))
			r.HasVRF = true
		case ieNATPoolID:
			r.NATPoolID = uint32(u64(v))
		case ieNATQuotaExceeded:
			r.NATQuota = uint32(u64(v))
		}
	}
	if r.Src.IsValid() {
		if r.Src.Is4() {
			r.IPVersion = 4
		} else {
			r.IPVersion = 6
		}
	}
	switch {
	case r.DHCP != nil:
		r.Kind = KindDHCP
	case r.DNS != nil:
		r.Kind = KindDNS
	case r.HasNATEvent:
		r.Kind = KindNAT
	case r.HasACL && hasPackets && r.HasTuple:
		r.Kind = KindDeny
	case r.HasEnd && r.HasSession && r.HasTuple:
		r.Kind = KindEnd
	case hasPackets:
		r.Kind = KindFlow
	case r.HasSession && r.HasTuple:
		r.Kind = KindContext
	case r.HasSession && r.HasApp:
		r.Kind = KindApp
	default:
		r.Kind = KindUnknown
	}
	return r
}

func (d *Decoder) mapGencore(r *Record, ie uint16, v []byte) {
	switch ie {
	case geSessionID:
		r.SessionID = u64(v)
		r.HasSession = true
	case geAppID:
		r.AppID = uint32(u64(v))
		r.HasApp = true
	case geAppName:
		r.AppName = str(v, 64)
		r.HasApp = true
	case geAppCategory:
		r.AppCategory = str(v, 32)
		r.HasApp = true
	case geAppConfidence:
		r.AppConfidence = uint8(u64(v))
		r.HasApp = true
	case geSNI:
		r.SNI = str(v, 255)
		r.HasApp = true
	case geJA4:
		r.JA4 = str(v, 36)
		r.HasApp = true
	case geDPIRiskBitmap:
		r.RiskBitmap = u64(v)
		r.HasApp = true
	case geRuleID:
		r.RuleID = str(v, 36)
	case geVerdict:
		r.Verdict = uint8(u64(v))
	case geInZone:
		r.InZone = str(v, 32)
	case geOutZone:
		r.OutZone = str(v, 32)
	case geClientUser:
		r.ClientUser = str(v, 64)
	case geCaptureRef:
		r.CaptureRef = str(v, 64)
	case geVRF:
		r.VRF = uint32(u64(v))
		r.HasVRF = true
	case geDPIState:
		r.DPIState = uint8(u64(v))
		r.HasApp = true
	case geTenantID:
		r.TenantID = uint32(u64(v))
	case geACLIndex:
		r.ACLIndex = uint32(u64(v))
		r.HasACL = true
	case geACLEntry:
		r.ACLEntry = uint32(u64(v))
	case geDHCPMsgType, geDHCPHwAddr, geDHCPHostname, geDHCPVendor, geDHCPParams, geDHCPRequested, geDHCPCiaddr, geDHCPYiaddr:
		if r.DHCP == nil {
			r.DHCP = &DHCPMessage{}
		}
		mapDHCP(r.DHCP, ie, v)
	case geDNSQName, geDNSQType, geDNSRcode, geDNSTTL, geDNSAnswers, geDNSCname:
		if r.DNS == nil {
			r.DNS = &DNSAnswer{}
		}
		mapDNS(r.DNS, ie, v)
	}
}

func mapDHCP(m *DHCPMessage, ie uint16, v []byte) {
	switch ie {
	case geDHCPMsgType:
		m.MsgType = uint8(u64(v))
	case geDHCPHwAddr:
		if len(v) == 6 {
			m.MAC = net.HardwareAddr(append([]byte(nil), v...))
		}
	case geDHCPHostname:
		m.Hostname = str(v, 255)
	case geDHCPVendor:
		m.Vendor = str(v, 255)
	case geDHCPParams:
		m.Params = append([]byte(nil), v...)
	case geDHCPRequested:
		m.Requested = addr4(v)
	case geDHCPCiaddr:
		m.Ciaddr = addr4(v)
	case geDHCPYiaddr:
		m.Yiaddr = addr4(v)
	}
}

func mapDNS(d *DNSAnswer, ie uint16, v []byte) {
	switch ie {
	case geDNSQName:
		d.Query = str(v, 255)
	case geDNSQType:
		d.QType = uint16(u64(v))
	case geDNSRcode:
		d.Rcode = uint8(u64(v))
	case geDNSTTL:
		d.TTL = uint32(u64(v))
	case geDNSAnswers:
		for i := 0; i+16 <= len(v) && i < 16*16; i += 16 {
			d.Answers = append(d.Answers, netip.AddrFrom16([16]byte(v[i:i+16])).Unmap())
		}
	case geDNSCname:
		d.CNAME = str(v, 255)
	}
}

// addr4 is an IPv4 address field; 0.0.0.0 (absent) is the invalid address.
func addr4(b []byte) netip.Addr {
	if len(b) != 4 || (b[0]|b[1]|b[2]|b[3]) == 0 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(b))
}

// u64 reads a big-endian unsigned integer of 1..8 bytes (reduced-size encoding, RFC 7011 §6.2).
func u64(b []byte) uint64 {
	if len(b) > 8 {
		b = b[len(b)-8:]
	}
	var out uint64
	for _, c := range b {
		out = out<<8 | uint64(c)
	}
	return out
}

func addr(b []byte) netip.Addr {
	switch len(b) {
	case 4:
		return netip.AddrFrom4([4]byte(b))
	case 16:
		return netip.AddrFrom16([16]byte(b))
	}
	return netip.Addr{}
}

// str returns a trimmed, length-bounded string; NUL padding (fixed-length strings) is removed.
func str(b []byte, max int) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	if len(b) > max {
		b = b[:max]
	}
	return string(b)
}

// ntpTime converts dateTimeNanoseconds (NTP 64-bit: seconds since 1900 + fraction) to time.
func ntpTime(b []byte) time.Time {
	if len(b) != 8 {
		return time.Time{}
	}
	sec := binary.BigEndian.Uint32(b[:4])
	frac := binary.BigEndian.Uint32(b[4:])
	const ntpEpochOffset = 2208988800 // 1900-01-01 → 1970-01-01
	ns := (uint64(frac) * 1_000_000_000) >> 32
	return time.Unix(int64(sec)-ntpEpochOffset, int64(ns)).UTC()
}
