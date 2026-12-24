package zeek

import (
	"bytes"
	"encoding/json"
	"math"
	"net/netip"
	"strconv"
	"time"
)

// Table names, one per Zeek log (central/migrations/clickhouse/012_zeek.sql).
const (
	TableConn   = "zeek_conn"
	TableDNS    = "zeek_dns"
	TableHTTP   = "zeek_http"
	TableSSL    = "zeek_ssl"
	TableFiles  = "zeek_files"
	TableNotice = "zeek_notice"
	TableWeird  = "zeek_weird"
)

// Logs maps a Zeek log name (the file name's prefix) to its table, in the order the UI lists them.
var Logs = []struct{ Name, Table string }{
	{"conn", TableConn}, {"dns", TableDNS}, {"http", TableHTTP}, {"ssl", TableSSL},
	{"files", TableFiles}, {"notice", TableNotice}, {"weird", TableWeird},
}

// Tables are the tables the collector writes.
func Tables() []string {
	out := make([]string, len(Logs))
	for i, l := range Logs {
		out[i] = l.Table
	}
	return out
}

// Limits applied while mapping, so hostile traffic cannot inflate rows.
const (
	maxString = 1024
	maxURI    = 8 << 10
	maxList   = 32
)

// zeekTime is Zeek's ts: epoch seconds with a fraction (the JSON default), or an ISO 8601 string
// (LogAscii::json_timestamps = JSON::TS_ISO8601).
type zeekTime struct{ t time.Time }

func (z *zeekTime) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return err
		}
		z.t = t
		return nil
	}
	f, err := strconv.ParseFloat(string(b), 64)
	if err != nil {
		return err
	}
	sec, frac := math.Modf(f)
	z.t = time.Unix(int64(sec), int64(math.Round(frac*1e6))*1e3)
	return nil
}

// common are the fields every stored log carries.
type common struct {
	TS      zeekTime `json:"ts"`
	UID     string   `json:"uid"`
	OrigH   string   `json:"id.orig_h"`
	OrigP   uint16   `json:"id.orig_p"`
	RespH   string   `json:"id.resp_h"`
	RespP   uint16   `json:"id.resp_p"`
	Src     string   `json:"src"` // notice without a connection
	Dst     string   `json:"dst"`
	NoticeP uint16   `json:"p"`
}

// Base are the columns every Zeek table has.
type Base struct {
	TS       string `json:"ts"`
	DeviceID string `json:"device_id"`
	UID      string `json:"uid"`
	SrcAddr  string `json:"src_addr"`
	SrcPort  uint16 `json:"src_port"`
	DstAddr  string `json:"dst_addr"`
	DstPort  uint16 `json:"dst_port"`
}

func (c *common) base(device string, now time.Time) Base {
	t := c.TS.t
	if t.IsZero() {
		t = now
	}
	src, dst, dport := c.OrigH, c.RespH, c.RespP
	if src == "" {
		src, dst, dport = c.Src, c.Dst, c.NoticeP
	}
	return Base{TS: t.UTC().Format("2006-01-02T15:04:05.000Z07:00"), DeviceID: device, UID: clip(c.UID, 64),
		SrcAddr: ip6(src), SrcPort: c.OrigP, DstAddr: ip6(dst), DstPort: dport}
}

// ConnRow mirrors gencore.zeek_conn.
type ConnRow struct {
	Base
	Proto       string  `json:"proto"`
	Service     string  `json:"service"`
	Duration    float64 `json:"duration"`
	OrigBytes   uint64  `json:"orig_bytes"`
	RespBytes   uint64  `json:"resp_bytes"`
	ConnState   string  `json:"conn_state"`
	LocalOrig   uint8   `json:"local_orig"`
	LocalResp   uint8   `json:"local_resp"`
	MissedBytes uint64  `json:"missed_bytes"`
	History     string  `json:"history"`
	OrigPkts    uint64  `json:"orig_pkts"`
	OrigIPBytes uint64  `json:"orig_ip_bytes"`
	RespPkts    uint64  `json:"resp_pkts"`
	RespIPBytes uint64  `json:"resp_ip_bytes"`
}

type conn struct {
	common
	Proto       string  `json:"proto"`
	Service     string  `json:"service"`
	Duration    float64 `json:"duration"`
	OrigBytes   uint64  `json:"orig_bytes"`
	RespBytes   uint64  `json:"resp_bytes"`
	ConnState   string  `json:"conn_state"`
	LocalOrig   bool    `json:"local_orig"`
	LocalResp   bool    `json:"local_resp"`
	MissedBytes uint64  `json:"missed_bytes"`
	History     string  `json:"history"`
	OrigPkts    uint64  `json:"orig_pkts"`
	OrigIPBytes uint64  `json:"orig_ip_bytes"`
	RespPkts    uint64  `json:"resp_pkts"`
	RespIPBytes uint64  `json:"resp_ip_bytes"`
}

// DNSRow mirrors gencore.zeek_dns.
type DNSRow struct {
	Base
	Proto    string    `json:"proto"`
	TransID  uint16    `json:"trans_id"`
	RTT      float64   `json:"rtt"`
	Query    string    `json:"query"`
	QType    string    `json:"qtype"`
	RCode    string    `json:"rcode"`
	AA       uint8     `json:"aa"`
	TC       uint8     `json:"tc"`
	RD       uint8     `json:"rd"`
	RA       uint8     `json:"ra"`
	Answers  []string  `json:"answers"`
	TTLs     []float64 `json:"ttls"`
	Rejected uint8     `json:"rejected"`
}

type dns struct {
	common
	Proto     string    `json:"proto"`
	TransID   uint16    `json:"trans_id"`
	RTT       float64   `json:"rtt"`
	Query     string    `json:"query"`
	QTypeName string    `json:"qtype_name"`
	RCodeName string    `json:"rcode_name"`
	AA        bool      `json:"AA"`
	TC        bool      `json:"TC"`
	RD        bool      `json:"RD"`
	RA        bool      `json:"RA"`
	Answers   []string  `json:"answers"`
	TTLs      []float64 `json:"TTLs"`
	Rejected  bool      `json:"rejected"`
}

// HTTPRow mirrors gencore.zeek_http.
type HTTPRow struct {
	Base
	TransDepth      uint16   `json:"trans_depth"`
	Method          string   `json:"method"`
	Host            string   `json:"host"`
	URI             string   `json:"uri"`
	Referrer        string   `json:"referrer"`
	Version         string   `json:"version"`
	UserAgent       string   `json:"user_agent"`
	RequestBodyLen  uint64   `json:"request_body_len"`
	ResponseBodyLen uint64   `json:"response_body_len"`
	StatusCode      uint16   `json:"status_code"`
	StatusMsg       string   `json:"status_msg"`
	RespMimeTypes   []string `json:"resp_mime_types"`
	RespFUIDs       []string `json:"resp_fuids"`
}

type httpLog struct {
	common
	TransDepth      uint16   `json:"trans_depth"`
	Method          string   `json:"method"`
	Host            string   `json:"host"`
	URI             string   `json:"uri"`
	Referrer        string   `json:"referrer"`
	Version         string   `json:"version"`
	UserAgent       string   `json:"user_agent"`
	RequestBodyLen  uint64   `json:"request_body_len"`
	ResponseBodyLen uint64   `json:"response_body_len"`
	StatusCode      uint16   `json:"status_code"`
	StatusMsg       string   `json:"status_msg"`
	RespMimeTypes   []string `json:"resp_mime_types"`
	RespFUIDs       []string `json:"resp_fuids"`
}

// SSLRow mirrors gencore.zeek_ssl.
type SSLRow struct {
	Base
	Version          string   `json:"version"`
	Cipher           string   `json:"cipher"`
	Curve            string   `json:"curve"`
	ServerName       string   `json:"server_name"`
	Resumed          uint8    `json:"resumed"`
	Established      uint8    `json:"established"`
	NextProtocol     string   `json:"next_protocol"`
	ValidationStatus string   `json:"validation_status"`
	SSLHistory       string   `json:"ssl_history"`
	CertChainFPs     []string `json:"cert_chain_fps"`
}

type ssl struct {
	common
	Version          string   `json:"version"`
	Cipher           string   `json:"cipher"`
	Curve            string   `json:"curve"`
	ServerName       string   `json:"server_name"`
	Resumed          bool     `json:"resumed"`
	Established      bool     `json:"established"`
	NextProtocol     string   `json:"next_protocol"`
	ValidationStatus string   `json:"validation_status"`
	SSLHistory       string   `json:"ssl_history"`
	CertChainFPs     []string `json:"cert_chain_fps"`
}

// FilesRow mirrors gencore.zeek_files.
type FilesRow struct {
	Base
	FUID         string   `json:"fuid"`
	Source       string   `json:"source"`
	Analyzers    []string `json:"analyzers"`
	MimeType     string   `json:"mime_type"`
	Filename     string   `json:"filename"`
	Duration     float64  `json:"duration"`
	IsOrig       uint8    `json:"is_orig"`
	SeenBytes    uint64   `json:"seen_bytes"`
	TotalBytes   uint64   `json:"total_bytes"`
	MissingBytes uint64   `json:"missing_bytes"`
	Timedout     uint8    `json:"timedout"`
	MD5          string   `json:"md5"`
	SHA1         string   `json:"sha1"`
	SHA256       string   `json:"sha256"`
}

type files struct {
	common
	FUID         string   `json:"fuid"`
	Source       string   `json:"source"`
	Analyzers    []string `json:"analyzers"`
	MimeType     string   `json:"mime_type"`
	Filename     string   `json:"filename"`
	Duration     float64  `json:"duration"`
	IsOrig       bool     `json:"is_orig"`
	SeenBytes    uint64   `json:"seen_bytes"`
	TotalBytes   uint64   `json:"total_bytes"`
	MissingBytes uint64   `json:"missing_bytes"`
	Timedout     bool     `json:"timedout"`
	MD5          string   `json:"md5"`
	SHA1         string   `json:"sha1"`
	SHA256       string   `json:"sha256"`
}

// NoticeRow mirrors gencore.zeek_notice.
type NoticeRow struct {
	Base
	Proto       string   `json:"proto"`
	FUID        string   `json:"fuid"`
	Note        string   `json:"note"`
	Msg         string   `json:"msg"`
	Sub         string   `json:"sub"`
	Actions     []string `json:"actions"`
	SuppressFor float64  `json:"suppress_for"`
}

type notice struct {
	common
	Proto       string   `json:"proto"`
	FUID        string   `json:"fuid"`
	Note        string   `json:"note"`
	Msg         string   `json:"msg"`
	Sub         string   `json:"sub"`
	Actions     []string `json:"actions"`
	SuppressFor float64  `json:"suppress_for"`
}

// WeirdRow mirrors gencore.zeek_weird.
type WeirdRow struct {
	Base
	Name   string `json:"name"`
	Addl   string `json:"addl"`
	Notice uint8  `json:"notice"`
	Peer   string `json:"peer"`
	Source string `json:"source"`
}

type weird struct {
	common
	Name   string `json:"name"`
	Addl   string `json:"addl"`
	Notice bool   `json:"notice"`
	Peer   string `json:"peer"`
	Source string `json:"source"`
}

// Row maps one JSON line of the named Zeek log to its table row; errUnknownLog for a log the
// collector does not store.
func Row(log string, line []byte, device string, now time.Time) (row any, err error) {
	switch log {
	case "conn":
		var v conn
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, err
		}
		return ConnRow{Base: v.base(device, now), Proto: clip(v.Proto, 16), Service: clip(v.Service, 64), Duration: v.Duration,
			OrigBytes: v.OrigBytes, RespBytes: v.RespBytes, ConnState: clip(v.ConnState, 16), LocalOrig: b8(v.LocalOrig), LocalResp: b8(v.LocalResp),
			MissedBytes: v.MissedBytes, History: clip(v.History, 64), OrigPkts: v.OrigPkts, OrigIPBytes: v.OrigIPBytes,
			RespPkts: v.RespPkts, RespIPBytes: v.RespIPBytes}, nil
	case "dns":
		var v dns
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, err
		}
		ttls := v.TTLs
		if len(ttls) > maxList {
			ttls = ttls[:maxList]
		}
		if ttls == nil {
			ttls = []float64{}
		}
		return DNSRow{Base: v.base(device, now), Proto: clip(v.Proto, 16), TransID: v.TransID, RTT: v.RTT, Query: clip(v.Query, maxString),
			QType: clip(v.QTypeName, 32), RCode: clip(v.RCodeName, 32), AA: b8(v.AA), TC: b8(v.TC), RD: b8(v.RD), RA: b8(v.RA),
			Answers: list(v.Answers, maxString), TTLs: ttls, Rejected: b8(v.Rejected)}, nil
	case "http":
		var v httpLog
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, err
		}
		return HTTPRow{Base: v.base(device, now), TransDepth: v.TransDepth, Method: clip(v.Method, 32), Host: clip(v.Host, maxString),
			URI: clip(v.URI, maxURI), Referrer: clip(v.Referrer, maxURI), Version: clip(v.Version, 16), UserAgent: clip(v.UserAgent, maxString),
			RequestBodyLen: v.RequestBodyLen, ResponseBodyLen: v.ResponseBodyLen, StatusCode: v.StatusCode, StatusMsg: clip(v.StatusMsg, 128),
			RespMimeTypes: list(v.RespMimeTypes, 128), RespFUIDs: list(v.RespFUIDs, 64)}, nil
	case "ssl":
		var v ssl
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, err
		}
		return SSLRow{Base: v.base(device, now), Version: clip(v.Version, 32), Cipher: clip(v.Cipher, 128), Curve: clip(v.Curve, 64),
			ServerName: clip(v.ServerName, maxString), Resumed: b8(v.Resumed), Established: b8(v.Established), NextProtocol: clip(v.NextProtocol, 64),
			ValidationStatus: clip(v.ValidationStatus, 256), SSLHistory: clip(v.SSLHistory, 64), CertChainFPs: list(v.CertChainFPs, 128)}, nil
	case "files":
		var v files
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, err
		}
		return FilesRow{Base: v.base(device, now), FUID: clip(v.FUID, 64), Source: clip(v.Source, 64), Analyzers: list(v.Analyzers, 64),
			MimeType: clip(v.MimeType, 128), Filename: clip(v.Filename, maxString), Duration: v.Duration, IsOrig: b8(v.IsOrig),
			SeenBytes: v.SeenBytes, TotalBytes: v.TotalBytes, MissingBytes: v.MissingBytes, Timedout: b8(v.Timedout),
			MD5: clip(v.MD5, 32), SHA1: clip(v.SHA1, 40), SHA256: clip(v.SHA256, 64)}, nil
	case "notice":
		var v notice
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, err
		}
		return NoticeRow{Base: v.base(device, now), Proto: clip(v.Proto, 16), FUID: clip(v.FUID, 64), Note: clip(v.Note, 128),
			Msg: clip(v.Msg, maxString), Sub: clip(v.Sub, maxString), Actions: list(v.Actions, 64), SuppressFor: v.SuppressFor}, nil
	case "weird":
		var v weird
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, err
		}
		return WeirdRow{Base: v.base(device, now), Name: clip(v.Name, 128), Addl: clip(v.Addl, maxString), Notice: b8(v.Notice),
			Peer: clip(v.Peer, 64), Source: clip(v.Source, 64)}, nil
	}
	return nil, errUnknownLog
}

func b8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// ip6 renders an address for an IPv6 column (IPv4 mapped); invalid or empty → "::".
func ip6(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "::"
	}
	if a.Is4() {
		return netip.AddrFrom16(a.As16()).String()
	}
	return a.Unmap().String()
}

// clip cuts s to at most n bytes at a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// list bounds a string list (entries and their length); never nil, as ClickHouse wants an array.
func list(v []string, n int) []string {
	if len(v) > maxList {
		v = v[:maxList]
	}
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = clip(s, n)
	}
	return out
}
