// Package ipfix is the agent's embedded IPFIX collector (TEL-03): it receives the VPP flowprobe
// export and the Gencore session-context / application-metadata templates emitted by gdpi/gfw
// (docs/plan/06-ipfix-design.md), joins them on the 5-tuple and writes gencore.flows rows through
// the telemetry pipeline (AGT-05). Decoding uses GoFlow2's low-level decoder, so enterprise IEs
// are available as raw bytes regardless of GoFlow2's own producer.
package ipfix

// IANA IPFIX information element ids used by the mapper (RFC 7012 registry).
const (
	ieOctetDeltaCount    uint16 = 1
	iePacketDeltaCount   uint16 = 2
	ieProtocolIdentifier uint16 = 4
	ieTCPControlBits     uint16 = 6
	ieSourcePort         uint16 = 7
	ieSourceIPv4         uint16 = 8
	ieIngressInterface   uint16 = 10
	ieDestinationPort    uint16 = 11
	ieDestinationIPv4    uint16 = 12
	ieEgressInterface    uint16 = 14
	ieSourceIPv6         uint16 = 27
	ieDestinationIPv6    uint16 = 28
	ieFlowDirection      uint16 = 61
	ieFlowEndReason      uint16 = 136
	ieInitiatorOctets    uint16 = 231
	ieResponderOctets    uint16 = 232
	ieInitiatorPackets   uint16 = 298
	ieResponderPackets   uint16 = 299
	ieFlowStartMillis    uint16 = 152
	ieFlowEndMillis      uint16 = 153
	ieFlowStartNanos     uint16 = 156
	ieFlowEndNanos       uint16 = 157
	ieIPClassOfService   uint16 = 5
	iePostNATSourceIPv4  uint16 = 225
	iePostNATDestIPv4    uint16 = 226
	iePostNAPTSourcePort uint16 = 227
	iePostNAPTDestPort   uint16 = 228
	iePostNATSourceIPv6  uint16 = 281
	iePostNATDestIPv6    uint16 = 282

	// NAT event logging (RFC 8158; VPP nat44-ed "nat ipfix logging").
	ieNATEvent          uint16 = 230
	ieIngressVRFID      uint16 = 234
	ieNATPoolID         uint16 = 283
	ieObservationTimeMs uint16 = 323
	ieNATQuotaExceeded  uint16 = 466
)

// Gencore enterprise IEs (06-ipfix-design.md §4). Ids are stable; the PEN is configurable until
// IANA assigns one (OPEN-QUESTIONS Q7).
const (
	geSessionID     uint16 = 1
	geAppID         uint16 = 2
	geAppName       uint16 = 3
	geAppCategory   uint16 = 4
	geAppConfidence uint16 = 5
	geSNI           uint16 = 6
	geJA4           uint16 = 7
	geDPIRiskBitmap uint16 = 8
	geRuleID        uint16 = 9
	geVerdict       uint16 = 10
	geInZone        uint16 = 11
	geOutZone       uint16 = 12
	geClientUser    uint16 = 13
	geCaptureRef    uint16 = 14
	geVRF           uint16 = 15
	geDPIState      uint16 = 16
	geTenantID      uint16 = 17
	// gfw deny records (ADR-0056): the ACL and entry that denied the packet.
	geACLIndex uint16 = 18
	geACLEntry uint16 = 19
	// gdpi DHCP and DNS records (ADR-0129).
	geDHCPMsgType   uint16 = 20
	geDHCPHwAddr    uint16 = 21
	geDHCPHostname  uint16 = 22
	geDHCPVendor    uint16 = 23
	geDHCPParams    uint16 = 24
	geDHCPRequested uint16 = 25
	geDHCPCiaddr    uint16 = 26
	geDHCPYiaddr    uint16 = 27
	geDNSQName      uint16 = 28
	geDNSQType      uint16 = 29
	geDNSRcode      uint16 = 30
	geDNSTTL        uint16 = 31
	geDNSAnswers    uint16 = 32
	geDNSCname      uint16 = 33
)

// LabPEN is the placeholder enterprise number used until IANA assigns Gencore's PEN. It must
// never ship in a release build (06-ipfix-design.md §4).
const LabPEN uint32 = 0xFFFF

// RiskNames maps nDPI risk bit positions to names (ndpi_risk enum, nDPI 4.10). DPI-01 pins the
// nDPI version; regenerate this table from ndpi_typedefs.h when it changes. Unknown bits render
// as RISK_<bit>.
var RiskNames = []string{
	"NO_RISK",
	"URL_POSSIBLE_XSS",
	"URL_POSSIBLE_SQL_INJECTION",
	"URL_POSSIBLE_RCE_INJECTION",
	"BINARY_APPLICATION_TRANSFER",
	"KNOWN_PROTOCOL_ON_NON_STANDARD_PORT",
	"TLS_SELFSIGNED_CERTIFICATE",
	"TLS_OBSOLETE_VERSION",
	"TLS_WEAK_CIPHER",
	"TLS_CERTIFICATE_EXPIRED",
	"TLS_CERTIFICATE_MISMATCH",
	"HTTP_SUSPICIOUS_USER_AGENT",
	"NUMERIC_IP_HOST",
	"HTTP_SUSPICIOUS_URL",
	"HTTP_SUSPICIOUS_HEADER",
	"TLS_NOT_CARRYING_HTTPS",
	"SUSPICIOUS_DGA_DOMAIN",
	"MALFORMED_PACKET",
	"SSH_OBSOLETE_CLIENT_VERSION_OR_CIPHER",
	"SSH_OBSOLETE_SERVER_VERSION_OR_CIPHER",
	"SMB_INSECURE_VERSION",
	"TLS_SUSPICIOUS_ESNI_USAGE",
	"UNSAFE_PROTOCOL",
	"DNS_SUSPICIOUS_TRAFFIC",
	"TLS_MISSING_SNI",
	"HTTP_SUSPICIOUS_CONTENT",
	"RISKY_ASN",
	"RISKY_DOMAIN",
	"MALICIOUS_FINGERPRINT",
	"MALICIOUS_SHA1_CERTIFICATE",
	"DESKTOP_OR_FILE_SHARING_SESSION",
	"TLS_UNCOMMON_ALPN",
	"TLS_CERT_VALIDITY_TOO_LONG",
	"TLS_SUSPICIOUS_EXTENSION",
	"TLS_FATAL_ALERT",
	"SUSPICIOUS_ENTROPY",
	"CLEAR_TEXT_CREDENTIALS",
	"DNS_LARGE_PACKET",
	"DNS_FRAGMENTED",
	"INVALID_CHARACTERS",
	"POSSIBLE_EXPLOIT",
	"TLS_CERTIFICATE_ABOUT_TO_EXPIRE",
	"PUNYCODE_IDN",
	"ERROR_CODE_DETECTED",
	"HTTP_CRAWLER_BOT",
	"ANONYMOUS_SUBSCRIBER",
	"UNIDIRECTIONAL_TRAFFIC",
	"HTTP_OBSOLETE_SERVER",
	"PERIODIC_FLOW",
	"MINOR_ISSUES",
	"TCP_ISSUES",
	"FULLY_ENCRYPTED",
	"TLS_ALPN_SNI_MISMATCH",
	"MALWARE_HOST_CONTACTED",
	"BINARY_DATA_TRANSFER",
	"PROBING_ATTEMPT",
	"OBFUSCATED_TRAFFIC",
}

// RiskNamesFromBitmap expands an nDPI risk bitmap into names (bit 0 = NO_RISK is skipped).
func RiskNamesFromBitmap(bits uint64) []string {
	if bits == 0 {
		return nil
	}
	var out []string
	for i := 1; i < 64; i++ {
		if bits&(1<<uint(i)) == 0 {
			continue
		}
		if i < len(RiskNames) {
			out = append(out, RiskNames[i])
		} else {
			out = append(out, "RISK_"+itoa(i))
		}
	}
	return out
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

// Verdict names per gencoreVerdict.
// DPIStateBlocked is gdpi's DPI state for a flow application control blocked (ADR-0034); 1 is
// classified, 2 gave up.
const DPIStateBlocked = 3

var verdictNames = map[uint8]string{1: "allow", 2: "deny", 3: "reject", 4: "bypass"}
