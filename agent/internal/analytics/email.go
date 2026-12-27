package analytics

import (
	"context"
	"fmt"
	"strconv"
)

// Email is one message a client sent over clear-text SMTP (TEL-14, ADR-0149): the envelope and
// the headers Suricata read. Encrypted mail leaves no row.
type Email struct {
	TS          int64    `json:"ts"` // unix ms
	Server      string   `json:"server" jsonschema:"description=The mail server's address"`
	Port        uint16   `json:"port"`
	MailFrom    string   `json:"mail_from" jsonschema:"description=Envelope sender (MAIL FROM)"`
	RcptTo      []string `json:"rcpt_to" jsonschema:"description=Envelope recipients (RCPT TO)"`
	From        string   `json:"from" jsonschema:"description=The From header as written"`
	To          []string `json:"to"`
	Cc          []string `json:"cc"`
	Subject     string   `json:"subject"`
	Attachments []string `json:"attachments" jsonschema:"description=Attachment file names"`
}

// EmailActivity is a client's e-mail over a window, newest first.
type EmailActivity struct {
	IP       string  `json:"ip"`
	Window   string  `json:"window"`
	Messages []Email `json:"messages"`
	// DetailWindow is the period covered when shorter than Window (e-mail events are kept 30 days).
	DetailWindow string `json:"detail_window,omitempty"`
}

// qClientEmail: the client is the sender; text matches the sender, a recipient or the subject.
const qClientEmail = `SELECT toUnixTimestamp64Milli(ts) AS ts, IPv6NumToString(dst_addr) AS server, dst_port AS port,
  mail_from, rcpt_to, hdr_from AS "from", hdr_to AS "to", hdr_cc AS cc, subject, attachments
FROM email_events
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32}) AND src_addr = toIPv6({ip:String})
  AND ({text:String} = '' OR positionCaseInsensitive(subject, {text:String}) > 0 OR positionCaseInsensitive(mail_from, {text:String}) > 0
    OR arrayExists(r -> positionCaseInsensitive(r, {text:String}) > 0, rcpt_to))
ORDER BY ts DESC LIMIT {limit:UInt32}`

// ClientEmail returns the messages a client sent in clear text, newest first; text filters the
// sender, recipients and subject (substring).
func (c *Client) ClientEmail(ctx context.Context, ip, window, text string, limit int) (*EmailActivity, error) {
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
	e := &EmailActivity{IP: unmap(p["ip"]), Window: window, Messages: []Email{}}
	if e.Window == "" {
		e.Window = "24h"
	}
	if minutes, _ := strconv.Atoi(p["minutes"]); minutes > flowDays*1440 {
		p["minutes"] = strconv.Itoa(flowDays * 1440)
		e.DetailWindow = "30d"
	}
	if err := c.query(ctx, qClientEmail, p, &e.Messages); err != nil {
		return nil, err
	}
	for i := range e.Messages {
		m := &e.Messages[i]
		m.Server = unmap(m.Server)
		for _, l := range []*[]string{&m.RcptTo, &m.To, &m.Cc, &m.Attachments} {
			if *l == nil {
				*l = []string{}
			}
		}
	}
	return e, nil
}
