package analytics

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// ZeekRecord is one record of a Zeek sensor log (IDS-10, ADR-0126): the columns every log has,
// and the log's own fields as text (Fields, by Zeek's field name).
type ZeekRecord struct {
	TS      int64             `json:"ts"` // unix ms
	UID     string            `json:"uid" jsonschema:"description=Zeek's connection id: the records of one connection in every log share it"`
	Src     string            `json:"src"`
	SrcPort uint16            `json:"src_port"`
	Dst     string            `json:"dst"`
	DstPort uint16            `json:"dst_port"`
	Fields  map[string]string `json:"fields"`
}

// zeekLog is one Zeek table's query parts: its fields as text, and the columns the text filter
// searches.
type zeekLog struct {
	table  string
	fields string
	search []string
}

// ZeekLogNames are the logs the sensor keeps, in display order.
var ZeekLogNames = []string{"conn", "dns", "http", "ssl", "files", "notice", "weird"}

var zeekLogs = map[string]zeekLog{
	"conn": {"zeek_conn", `map('proto', toString(proto), 'service', toString(service), 'duration', toString(round(duration, 3)),
  'orig_bytes', toString(orig_bytes), 'resp_bytes', toString(resp_bytes), 'conn_state', toString(conn_state),
  'history', history, 'orig_pkts', toString(orig_pkts), 'resp_pkts', toString(resp_pkts), 'missed_bytes', toString(missed_bytes),
  'local_orig', toString(local_orig), 'local_resp', toString(local_resp))`, []string{"toString(service)", "toString(conn_state)", "history"}},
	"dns": {"zeek_dns", `map('proto', toString(proto), 'query', query, 'qtype', toString(qtype), 'rcode', toString(rcode),
  'answers', arrayStringConcat(answers, ', '), 'rtt', toString(round(rtt, 4)), 'rejected', toString(rejected))`, []string{"query", "arrayStringConcat(answers, ' ')"}},
	"http": {"zeek_http", `map('method', toString(method), 'host', host, 'uri', uri, 'status_code', toString(status_code),
  'status_msg', toString(status_msg), 'user_agent', user_agent, 'referrer', referrer, 'version', toString(version),
  'request_body_len', toString(request_body_len), 'response_body_len', toString(response_body_len),
  'resp_mime_types', arrayStringConcat(arrayMap(x -> toString(x), resp_mime_types), ', '), 'resp_fuids', arrayStringConcat(resp_fuids, ', '))`,
		[]string{"host", "uri", "user_agent"}},
	"ssl": {"zeek_ssl", `map('version', toString(version), 'cipher', toString(cipher), 'curve', toString(curve), 'server_name', server_name,
  'established', toString(established), 'resumed', toString(resumed), 'next_protocol', toString(next_protocol),
  'validation_status', toString(validation_status), 'ssl_history', ssl_history, 'cert_chain_fps', arrayStringConcat(cert_chain_fps, ', '))`,
		[]string{"server_name", "toString(validation_status)", "toString(version)"}},
	"files": {"zeek_files", `map('fuid', fuid, 'source', toString(source), 'mime_type', toString(mime_type), 'filename', filename,
  'seen_bytes', toString(seen_bytes), 'total_bytes', toString(total_bytes), 'missing_bytes', toString(missing_bytes),
  'is_orig', toString(is_orig), 'timedout', toString(timedout), 'md5', md5, 'sha1', sha1, 'sha256', sha256)`,
		[]string{"toString(mime_type)", "filename", "md5", "sha1", "sha256", "fuid"}},
	"notice": {"zeek_notice", `map('note', toString(note), 'msg', msg, 'sub', sub, 'proto', toString(proto), 'fuid', fuid,
  'actions', arrayStringConcat(arrayMap(x -> toString(x), actions), ', '))`, []string{"toString(note)", "msg", "sub"}},
	"weird": {"zeek_weird", `map('name', toString(name), 'addl', addl, 'notice', toString(notice), 'peer', toString(peer), 'source', toString(source))`,
		[]string{"toString(name)", "addl"}},
}

var reZeekUID = regexp.MustCompile(`^[A-Za-z0-9]{0,32}$`)

func zeekQuery(l zeekLog) string {
	search := make([]string, len(l.search))
	for i, c := range l.search {
		search[i] = "positionCaseInsensitive(" + c + ", {text:String}) > 0"
	}
	return `SELECT toUnixTimestamp64Milli(ts) AS ts, uid, IPv6NumToString(src_addr) AS src, src_port,
  IPv6NumToString(dst_addr) AS dst, dst_port, ` + l.fields + ` AS fields
FROM ` + l.table + `
WHERE device_id = {device:String}
  AND ` + l.table + `.ts >= now() - toIntervalMinute({minutes:UInt32})
  AND toUnixTimestamp64Milli(` + l.table + `.ts) < {before:Int64}
  AND ({has_ip:UInt8} = 0 OR src_addr = toIPv6({ip:String}) OR dst_addr = toIPv6({ip:String}))
  AND ({port:UInt16} = 0 OR src_port = {port:UInt16} OR dst_port = {port:UInt16})
  AND ({uid:String} = '' OR uid = {uid:String})
  AND ({text:String} = '' OR ` + strings.Join(search, " OR ") + `)
ORDER BY ` + l.table + `.ts DESC
LIMIT {limit:UInt16}`
}

// ZeekLogs lists one Zeek log's records of the window, newest first: f.IP and f.Port match
// either end, f.Text the log's main text fields (conn: service, state, history; dns: query,
// answers; http: host, URI, user agent; ssl: server name, validation, version; files: type,
// name, hashes; notice: note, message; weird: name), uid one connection.
func (c *Client) ZeekLogs(ctx context.Context, f Filter, log, uid string) ([]ZeekRecord, error) {
	l, ok := zeekLogs[log]
	if !ok {
		return nil, fmt.Errorf("%w: log %q (one of %s)", ErrBadFilter, log, strings.Join(ZeekLogNames, ", "))
	}
	if !reZeekUID.MatchString(uid) {
		return nil, fmt.Errorf("%w: uid %q", ErrBadFilter, uid)
	}
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	p["uid"] = uid
	out := []ZeekRecord{}
	if err := c.query(ctx, zeekQuery(l), p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Src, out[i].Dst = unmap(out[i].Src), unmap(out[i].Dst)
		if out[i].Fields == nil {
			out[i].Fields = map[string]string{}
		}
	}
	return out, nil
}
