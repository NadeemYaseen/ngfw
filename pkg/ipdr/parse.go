package ipdr

import (
	"fmt"
	"net/mail"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Item is one question read from a request's text.
type Item struct {
	Request Request `json:"request"`
	// Format names how the line was read: table, tcpdump, acns, netflow, keyvalue, webabuse, plain.
	Format string `json:"format"`
	// Raw is the text it was read from, Case and Title what the request says about itself.
	Raw   string `json:"raw"`
	Case  string `json:"case,omitempty"`
	Title string `json:"title,omitempty"`
	// Notes tell how an ambiguous value was read.
	Notes []string `json:"notes,omitempty"`
}

// Unparsed is text that looks like a question but could not be read.
type Unparsed struct {
	Raw   string `json:"raw"`
	Error string `json:"error"`
}

// Parsed is what a request's text holds.
type Parsed struct {
	Items    []Item     `json:"items"`
	Unparsed []Unparsed `json:"unparsed"`
}

const (
	maxParseText  = 512 << 10
	maxParseItems = 1000
)

const ipRe = `(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7})`
const ip4Re = `\d{1,3}(?:\.\d{1,3}){3}`

var (
	reTable = regexp.MustCompile(`^\s*(?:\d{1,4}[.)]?\s+)?(\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4}|\d{4}-\d{2}-\d{2})[,\s]+(\d{1,2}:\d{2}(?::\d{2})?)\s+(?:(?:to|-|–)\s+)?` +
		`(?:(\d{1,2}:\d{2}(?::\d{2})?)\s+)?(` + ip4Re + `)(?:\s*[:,]\s*|\s+)(\d{1,5}(?:\s*[,;/]\s*\d{1,5})*)\s*$`)
	reTcpdump  = regexp.MustCompile(`(\d{9,}(?:\.\d+)?)\s+IP6?\s+(` + ipRe + `)\.(\d+)\s+>\s+(` + ipRe + `)\.(\d+):(.*)`)
	reACNSItem = regexp.MustCompile(`(?is)<IP_Address>\s*(` + ipRe + `)\s*</IP_Address>|<Port>\s*(\d+)\s*</Port>|<TimeStamp>\s*([^<]+?)\s*</TimeStamp>`)
	reACNSName = regexp.MustCompile(`(?i)<Title>\s*([^<]+?)\s*</Title>`)
	reACNSCase = regexp.MustCompile(`(?i)<ID>\s*([^<]+?)\s*</ID>`)
	reNetflow  = regexp.MustCompile(`(?i)src[=:\s]+(` + ip4Re + `)[:.](\d+).*?dst[=:\s]+(` + ip4Re + `)[:.](\d+)`)
	reISO      = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s?(?:Z|UTC|GMT|[+-]\d{2}:?\d{2})\b)?`)
	reProto    = regexp.MustCompile(`(?i)\b(?:proto(?:col)?\s*[=:]\s*)?(tcp|udp|icmp)\b`)

	reKVIP    = regexp.MustCompile(`(?i)(?:source[-_ ]?ip|src[-_ ]?ip|ip[-_ ]?address|(?:^|\n)\s*(?:source|ip))\s*[:=]\s*(` + ipRe + `)`)
	reKVSport = regexp.MustCompile(`(?i)(?:source[-_ ]?port|src[-_ ]?port)\s*[:=]\s*(\d+)`)
	reKVPort  = regexp.MustCompile(`(?i)(^|[^A-Za-z_\-])port\s*[:=]\s*(\d+)`)
	reKVDst   = regexp.MustCompile(`(?i)(?:dest(?:ination)?[-_ ]?ip|dst[-_ ]?ip)\s*[:=]\s*(` + ipRe + `)`)
	reKVDport = regexp.MustCompile(`(?i)(?:dest(?:ination)?[-_ ]?port|dst[-_ ]?port)\s*[:=]\s*(\d+)`)
	reKVEvent = regexp.MustCompile(`(?i)(?:event[-_ ]?(?:time|date)|incident[-_ ]?(?:time|date)|timestamp|(?:^|[^A-Za-z_\-])time)\s*[:=]\s*([0-9A-Za-z:\-.+/, ]+)`)
	reKVDate  = regexp.MustCompile(`(?i)date\s*[:=]\s*([0-9A-Za-z:\-.+/, ]+)`)

	reWebConn = regexp.MustCompile(`(?i)Remote\s+connection\s*:\s*(` + ip4Re + `):(\d+)`)
	reWebTime = regexp.MustCompile(`(?i)Time\s+of\s+catch\s*:\s*([0-9\-:/ TZ.+]+)`)

	rePlain   = regexp.MustCompile(`^\[?(` + ip4Re + `)\]?[:,;\s]\s*(\d{1,5})[,;\s]+(\S.*)$`)
	rePlainT1 = regexp.MustCompile(`^(.*\d{1,2}:\d{2}.*?)[,;\s]+\[?(` + ip4Re + `)\]?[:,;\s]\s*(\d{1,5})$`)
	rePlain6  = regexp.MustCompile(`^\[?([0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7})\]?[,;\s]+(\S.*)$`)
	reHasIP   = regexp.MustCompile(ip4Re)
	reDigits  = regexp.MustCompile(`^\d{9,11}(?:\.\d+)?$`)
	reDMY     = regexp.MustCompile(`^\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4}$`)
	reClock   = regexp.MustCompile(`^\d{1,2}:\d{2}(:\d{2})?$`)
	reDateSep = regexp.MustCompile(`[/\-.]`)
	reBlank   = regexp.MustCompile(`\n\s*\n`)
	reSplit   = regexp.MustCompile(`\s*[,;/]\s*`)
)

var layouts = []string{
	"02/Jan/2006:15:04:05 -0700", "02-Jan-2006 15:04:05 -0700", "02-Jan-2006 15:04:05", "2 Jan 2006 15:04:05 -0700", "2 Jan 2006 15:04:05",
	"Jan 2 15:04:05 2006", "Jan 2 2006 15:04:05", "2006/01/02 15:04:05",
}

// parseTime reads a time in the forms reports use. A time without an offset is in loc; zoned
// tells whether the text had one.
func parseTime(s string, loc *time.Location) (t time.Time, zoned bool, ok bool) {
	s = strings.Join(strings.Fields(strings.Trim(s, " ,;")), " ")
	for _, z := range []string{" UTC", " GMT", "UTC", "GMT"} {
		if v, cut := strings.CutSuffix(s, z); cut {
			s, loc, zoned = v, time.UTC, true
			break
		}
	}
	iso := strings.Replace(s, ",", ".", 1)
	for _, l := range []string{"2006-01-02T15:04:05Z07:00", "2006-01-02 15:04:05Z07:00", "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05-0700", "2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05 -07:00"} {
		if v, err := time.Parse(l, iso); err == nil {
			return v, true, true
		}
	}
	for _, l := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04"} {
		if v, err := time.ParseInLocation(l, iso, loc); err == nil {
			return v, zoned, true
		}
	}
	if reDigits.MatchString(s) {
		f, _ := strconv.ParseFloat(s, 64)
		return time.UnixMilli(int64(f * 1000)), true, true
	}
	for _, l := range layouts {
		if v, err := time.ParseInLocation(l, s, loc); err == nil {
			return v, zoned || strings.HasSuffix(l, "0700"), true
		}
	}
	if v, err := mail.ParseDate(s); err == nil {
		return v, true, true
	}
	return time.Time{}, false, false
}

// tableDate reads an agency's date. Day/month/year unless that is impossible; a date that can
// be read both ways carries a note.
func tableDate(s string) (y, m, d int, note string, err error) {
	if t, e := time.Parse("2006-01-02", s); e == nil {
		return t.Year(), int(t.Month()), t.Day(), "", nil
	}
	p := reDateSep.Split(s, 3)
	a, _ := strconv.Atoi(p[0])
	b, _ := strconv.Atoi(p[1])
	y, _ = strconv.Atoi(p[2])
	if y < 100 {
		y += 2000
	}
	d, m = a, b
	switch {
	case b > 12 && a <= 12:
		d, m = b, a
		note = fmt.Sprintf("%s was read as month/day/year.", s)
	case a <= 12 && a != b:
		note = fmt.Sprintf("%s was read as day/month/year: %d %s %d. If the request means %d %s, correct the time.", s, d, time.Month(m), y, b, time.Month(a))
	}
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if m < 1 || m > 12 || t.Day() != d || y < 2000 || y > 2100 {
		return 0, 0, 0, "", fmt.Errorf("%q is not a date", s)
	}
	return y, m, d, note, nil
}

func clock(s string) (h, m, sec int, err error) {
	p := strings.Split(s, ":")
	h, _ = strconv.Atoi(p[0])
	m, _ = strconv.Atoi(p[1])
	if len(p) > 2 {
		sec, _ = strconv.Atoi(p[2])
	}
	if h > 23 || m > 59 || sec > 59 {
		err = fmt.Errorf("%q is not a time of day", s)
	}
	return
}

type parser struct {
	out  Parsed
	loc  *time.Location
	seen map[string]bool
	// skipped are lines with an address that no format matched.
	skipped []string
}

// add keeps one question; a part that cannot be read makes the line unparsed, never lost.
func (p *parser) add(format, raw, ip, port string, when time.Time, item Item) {
	a, err := netip.ParseAddr(ip)
	n := uint64(0)
	if err == nil && port != "" {
		if n, err = strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			err = fmt.Errorf("port %q is not between 1 and 65535", port)
		}
	}
	if err == nil && when.IsZero() {
		err = fmt.Errorf("the time could not be read")
	}
	if err != nil {
		p.fail(raw, err.Error())
		return
	}
	item.Format, item.Raw = format, strings.TrimSpace(raw)
	item.Request.Kind, item.Request.Address, item.Request.Port, item.Request.At = KindPublic, a.Unmap().String(), uint16(n), when.UnixMilli()
	if a.Unmap().Is6() {
		item.Request.Kind = KindPrivate // the address itself is the subscriber's
	}
	k := fmt.Sprint(item.Request)
	if p.seen[k] {
		return
	}
	p.seen[k] = true
	if len(p.out.Items) >= maxParseItems {
		p.fail(raw, fmt.Sprintf("more than %d lines; split the request", maxParseItems))
		return
	}
	p.out.Items = append(p.out.Items, item)
}

func (p *parser) fail(raw, why string) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 300 {
		raw = raw[:300]
	}
	if k := "!" + raw; !p.seen[k] && len(p.out.Unparsed) < 200 {
		p.seen[k] = true
		p.out.Unparsed = append(p.out.Unparsed, Unparsed{raw, why})
	}
}

func proto(s string) string {
	if m := reProto.FindStringSubmatch(s); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

func num16(s string) uint16 { n, _ := strconv.ParseUint(s, 10, 16); return uint16(n) }

func utcNote(zoned bool) []string {
	if zoned {
		return nil
	}
	return []string{"The report gives no time zone; its time was read as UTC."}
}

// Parse reads the questions in a request: agencies' tables, tcpdump and NetFlow lines, ACNS
// copyright notices, key: value abuse reports (X-ARF) and plain "address port time" lines. Times
// without an offset are in loc in tables and plain lines, which local authorities write, and
// in UTC in the international report formats.
func Parse(text string, loc *time.Location) (Parsed, error) {
	if len(text) > maxParseText {
		return Parsed{}, bad("the text is longer than %d KB", maxParseText>>10)
	}
	if loc == nil {
		loc = time.UTC
	}
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u00a0", " ", "\t", " ").Replace(text)
	p := &parser{loc: loc, seen: map[string]bool{}, out: Parsed{Items: []Item{}, Unparsed: []Unparsed{}}}
	var rest []string
	for _, line := range strings.Split(text, "\n") {
		if !p.line(line) {
			rest = append(rest, line)
		}
	}
	p.acns(text)
	p.keyValue(strings.Join(rest, "\n"))
	if m := reWebConn.FindStringSubmatch(text); m != nil {
		if w := reWebTime.FindStringSubmatch(text); w != nil {
			t, zoned, _ := parseTime(w[1], time.UTC)
			p.add("webabuse", m[0], m[1], m[2], t, Item{Notes: utcNote(zoned)})
		}
	}
	for _, line := range rest {
		p.plain(line, len(p.out.Items) == 0 && len(p.out.Unparsed) == 0)
	}
	// Say so when a line's address is in none of the questions: it may have been meant as one.
	known := map[string]bool{}
	for _, it := range p.out.Items {
		for _, ip := range reHasIP.FindAllString(it.Raw+" "+it.Request.Address+" "+it.Request.Dst, -1) {
			known[ip] = true
		}
	}
	for _, line := range p.skipped {
		if slices.ContainsFunc(reHasIP.FindAllString(line, -1), func(ip string) bool { return !known[ip] }) {
			p.fail(line, "an address, a port and a time were not found on this line")
		}
	}
	return p.out, nil
}

// line reads the formats that hold one question per line.
func (p *parser) line(line string) bool {
	if m := reTable.FindStringSubmatch(line); m != nil {
		y, mo, d, note, err := tableDate(m[1])
		var h, mi, s int
		if err == nil {
			h, mi, s, err = clock(m[2])
		}
		if err != nil {
			p.fail(line, err.Error())
			return true
		}
		at := time.Date(y, time.Month(mo), d, h, mi, s, 0, p.loc)
		it := Item{}
		if m[3] != "" {
			if h, mi, s, err = clock(m[3]); err != nil {
				p.fail(line, err.Error())
				return true
			}
			end := time.Date(y, time.Month(mo), d, h, mi, s, 0, p.loc)
			if end.Before(at) {
				end = end.AddDate(0, 0, 1) // past midnight
			}
			it.Request.Until = end.UnixMilli()
		}
		if note != "" {
			it.Notes = append(it.Notes, note)
		}
		for _, port := range reSplit.Split(strings.TrimSpace(m[5]), -1) {
			p.add("table", line, m[4], port, at, it)
		}
		return true
	}
	if m := reTcpdump.FindStringSubmatch(line); m != nil {
		t, _, _ := parseTime(m[1], time.UTC)
		pr := "tcp"
		if strings.Contains(m[6], "UDP") || strings.Contains(m[6], "udp") {
			pr = "udp"
		}
		p.add("tcpdump", line, m[2], m[3], t, Item{Request: Request{Dst: m[4], DstPort: num16(m[5]), Proto: pr}})
		return true
	}
	if m := reNetflow.FindStringSubmatch(line); m != nil {
		t, zoned, _ := parseTime(reISO.FindString(line), time.UTC)
		p.add("netflow", line, m[1], m[2], t, Item{Request: Request{Dst: m[3], DstPort: num16(m[4]), Proto: proto(line)}, Notes: utcNote(zoned)})
		return true
	}
	return false
}

// acns reads copyright notices: each address pairs with the port and time nearest after it.
func (p *parser) acns(text string) {
	if !strings.Contains(strings.ToLower(text), "<ip_address>") {
		return
	}
	first := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(text); m != nil {
			return m[1]
		}
		return ""
	}
	it := Item{Title: first(reACNSName), Case: first(reACNSCase)}
	var ips, ports, times []string
	for _, m := range reACNSItem.FindAllStringSubmatch(text, -1) {
		switch {
		case m[1] != "":
			ips = append(ips, m[1])
		case m[2] != "":
			ports = append(ports, m[2])
		default:
			times = append(times, m[3])
		}
	}
	pick := func(v []string, i int) string {
		if i < len(v) {
			return v[i]
		}
		if len(v) == 1 {
			return v[0]
		}
		return ""
	}
	for i := range max(len(ips), len(ports), len(times)) {
		ip, port, ts := pick(ips, i), pick(ports, i), pick(times, i)
		raw := strings.TrimSpace(ip + " " + port + " " + ts)
		if ip == "" {
			p.fail(raw, "the notice has more ports or times than addresses")
			continue
		}
		t, zoned, _ := parseTime(ts, time.UTC)
		x := it
		x.Notes = utcNote(zoned)
		p.add("acns", raw, ip, port, t, x)
	}
}

// keyValue reads a "Source-IP: …, Source-Port: …, Date: …" report; several of them are blocks
// separated by empty lines.
func (p *parser) keyValue(text string) {
	blocks := reBlank.Split(text, -1)
	n := 0
	for _, b := range blocks {
		if reKVIP.MatchString(b) && (reKVSport.MatchString(b) || reKVPort.MatchString(b)) && (reKVEvent.MatchString(b) || reKVDate.MatchString(b)) {
			n++
		}
	}
	if n == 0 {
		blocks = []string{text} // the parts of one report may be in different blocks
	}
	for _, b := range blocks {
		ip := reKVIP.FindStringSubmatch(b)
		port := ""
		if m := reKVSport.FindStringSubmatch(b); m != nil {
			port = m[1]
		} else {
			for _, m := range reKVPort.FindAllStringSubmatchIndex(b, -1) {
				before := strings.ToLower(strings.TrimRight(b[:m[3]], " "))
				if strings.HasSuffix(before, "dst") || strings.HasSuffix(before, "dest") || strings.HasSuffix(before, "destination") {
					continue
				}
				port = b[m[4]:m[5]]
				break
			}
		}
		// The time of the event; "Date:" is often when the report was sent.
		date := reKVEvent.FindStringSubmatch(b)
		if date == nil {
			date = reKVDate.FindStringSubmatch(b)
		}
		if ip == nil || date == nil || (port == "" && !strings.Contains(ip[1], ":")) {
			continue
		}
		raw := strings.Trim(date[1][:min(len(date[1]), 120)], " ,")
		t, zoned, ok := parseTime(raw, time.UTC)
		for cut := raw; !ok && strings.Contains(cut, ","); { // "…, other text" after the time
			cut = cut[:strings.LastIndex(cut, ",")]
			t, zoned, ok = parseTime(cut, time.UTC)
		}
		it := Item{Request: Request{Proto: proto(b)}, Notes: utcNote(zoned || !ok)}
		if m := reKVDst.FindStringSubmatch(b); m != nil {
			it.Request.Dst = m[1]
		}
		if m := reKVDport.FindStringSubmatch(b); m != nil {
			it.Request.DstPort = num16(m[1])
		}
		p.add("keyvalue", strings.TrimSpace(ip[1]+" "+port+" "+raw), ip[1], port, t, it)
	}
}

// plain reads "address port time", "address:port time" and "time address port" lines. report
// makes lines that hold an address but cannot be read an error.
func (p *parser) plain(line string, report bool) {
	line = strings.TrimSpace(line)
	var ip, port, ts string
	if m := rePlain.FindStringSubmatch(line); m != nil {
		ip, port, ts = m[1], m[2], m[3]
	} else if m := rePlainT1.FindStringSubmatch(line); m != nil {
		ts, ip, port = m[1], m[2], m[3]
	} else if m := rePlain6.FindStringSubmatch(line); m != nil && !strings.Contains(line, "=") {
		ip, ts = m[1], m[2]
	}
	if ip == "" {
		if report && reHasIP.MatchString(line) {
			p.fail(line, "an address, a port and a time were not found on this line")
		} else if reHasIP.MatchString(line) {
			p.skipped = append(p.skipped, line)
		}
		return
	}
	t, _, ok := parseTime(ts, p.loc)
	if !ok {
		// "10/05/2026 16:30:00", the order agencies use.
		if f := strings.Fields(strings.ReplaceAll(ts, ",", " ")); len(f) == 2 && reDMY.MatchString(f[0]) && reClock.MatchString(f[1]) {
			p.line(f[0] + " " + f[1] + " " + ip + " " + port)
			return
		}
		if report || p.seen["plain"] {
			p.fail(line, "the time could not be read")
		}
		return
	}
	p.seen["plain"] = true
	p.add("plain", line, ip, port, t, Item{Request: Request{Proto: proto(ts)}})
}
