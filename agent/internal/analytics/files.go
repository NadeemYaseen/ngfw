package analytics

import (
	"context"
	"fmt"
	"strconv"
)

// File is one file a client sent or received in clear text (IDS-05, ADR-0150), as Suricata
// tracked it. No content is kept.
type File struct {
	TS        int64  `json:"ts"` // unix ms
	Direction string `json:"direction" jsonschema:"enum=received,enum=sent,description=From the client's side: received (a download) or sent (an upload or attachment)"`
	Peer      string `json:"peer" jsonschema:"description=The other side's address"`
	PeerPort  uint16 `json:"peer_port"`
	AppProto  string `json:"app_proto" jsonschema:"description=Application protocol Suricata parsed (http, smtp, ftp-data, smb, ...)"`
	Filename  string `json:"filename"`
	Type      string `json:"type" jsonschema:"description=File type (libmagic)"`
	Size      uint64 `json:"size" jsonschema:"description=Bytes Suricata saw"`
	State     string `json:"state" jsonschema:"description=CLOSED (complete), TRUNCATED (past the tracking limit), ERROR, ..."`
	Complete  bool   `json:"complete" jsonschema:"description=Seen whole: state CLOSED and no missing packets"`
	SHA256    string `json:"sha256,omitempty" jsonschema:"description=SHA-256 of the file; only for a complete file"`
	Host      string `json:"host,omitempty" jsonschema:"description=HTTP host"`
	URL       string `json:"url,omitempty" jsonschema:"description=HTTP URL"`
	MailFrom  string `json:"mail_from,omitempty" jsonschema:"description=SMTP envelope sender"`
}

// FileActivity is a client's file transfers over a window, newest first.
type FileActivity struct {
	IP     string `json:"ip"`
	Window string `json:"window"`
	Files  []File `json:"files"`
	// DetailWindow is the period covered when shorter than Window (file events are kept 30 days).
	DetailWindow string `json:"detail_window,omitempty"`
}

// qClientFiles: the client on either side; text matches the name, the host or the hash.
const qClientFiles = `SELECT toUnixTimestamp64Milli(ts) AS ts,
  if(dst_addr = toIPv6({ip:String}), 'received', 'sent') AS direction,
  IPv6NumToString(if(dst_addr = toIPv6({ip:String}), src_addr, dst_addr)) AS peer,
  if(dst_addr = toIPv6({ip:String}), src_port, dst_port) AS peer_port,
  app_proto, filename, magic AS type, size, state, toBool(state = 'CLOSED' AND gaps = 0) AS complete,
  if(state = 'CLOSED' AND gaps = 0, trimRight(toString(sha256), '\0'), '') AS sha256, host, url, mail_from
FROM file_events
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
  AND (src_addr = toIPv6({ip:String}) OR dst_addr = toIPv6({ip:String}))
  AND ({text:String} = '' OR positionCaseInsensitive(filename, {text:String}) > 0 OR positionCaseInsensitive(host, {text:String}) > 0
    OR startsWith(toString(sha256), lower({text:String})))
ORDER BY ts DESC LIMIT {limit:UInt32}`

// ClientFiles returns the files a client sent or received in clear text, newest first; text
// filters the file name and HTTP host (substring) or the hash (prefix).
func (c *Client) ClientFiles(ctx context.Context, ip, window, text string, limit int) (*FileActivity, error) {
	if ip == "" {
		return nil, fmt.Errorf("%w: ip is required", ErrBadFilter)
	}
	if limit <= 0 {
		limit = 200
	}
	p, err := Filter{IP: ip, Window: window, Text: text, Limit: limit, Long: true}.params()
	if err != nil {
		return nil, err
	}
	a := &FileActivity{IP: unmap(p["ip"]), Window: window, Files: []File{}}
	if a.Window == "" {
		a.Window = "24h"
	}
	if minutes, _ := strconv.Atoi(p["minutes"]); minutes > flowDays*1440 {
		p["minutes"] = strconv.Itoa(flowDays * 1440)
		a.DetailWindow = "30d"
	}
	if err := c.query(ctx, qClientFiles, p, &a.Files); err != nil {
		return nil, err
	}
	for i := range a.Files {
		a.Files[i].Peer = unmap(a.Files[i].Peer)
	}
	return a, nil
}
