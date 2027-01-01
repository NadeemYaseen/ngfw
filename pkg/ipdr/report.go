package ipdr

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/pdfdoc"
)

// File is a download.
type File struct {
	Name, Type string
	Data       []byte
}

var statusText = map[string]string{
	StatusMatch:    "One subscriber found",
	StatusSeveral:  "Several subscribers fit",
	StatusAddress:  "Inside address found, subscriber not named",
	StatusNone:     "No record found",
	StatusRejected: "Not searched",
}

var methodText = map[string]string{"nat_log": "NAT log", "port_block": "Port block", "deterministic": "Fixed port mapping", "login": "Login history"}

var certaintyText = map[string]string{CertainExact: "covers the time", CertainNear: "near the time", CertainLikely: "likely"}

func when(v int64, loc *time.Location) string {
	if v == 0 {
		return ""
	}
	return time.UnixMilli(v).In(loc).Format("2006-01-02 15:04:05 MST")
}

// Describe says in a line what a request asks.
func (r Request) Describe(loc *time.Location) string {
	ep := r.Address
	if r.Port != 0 {
		if strings.Contains(ep, ":") {
			ep = "[" + ep + "]"
		}
		ep += ":" + strconv.Itoa(int(r.Port))
	}
	if r.Proto != "" {
		ep += " " + strings.ToUpper(r.Proto)
	}
	span := when(r.From, loc) + " to " + when(r.To, loc)
	t := " at " + when(r.At, loc)
	if r.Until != 0 {
		t = " from " + when(r.At, loc) + " to " + when(r.Until, loc)
	}
	switch r.Kind {
	case KindPublic:
		s := "Who used " + ep + t
		if r.Dst != "" {
			s += " towards " + r.Dst
			if r.DstPort != 0 {
				s += ":" + strconv.Itoa(int(r.DstPort))
			}
		}
		return s
	case KindPrivate:
		return "Who held " + ep + t
	case KindUser:
		return "Logins of " + r.User + ", " + span
	case KindMAC:
		return "Logins of device " + r.MAC + ", " + span
	case KindDestination:
		return "Who contacted " + ep + ", " + span
	}
	return r.Kind
}

func (c *Contact) line() string {
	if c == nil {
		return ""
	}
	var p []string
	for _, v := range []string{c.Name, c.ID, c.Phone, c.Email, c.Address} {
		if v != "" {
			p = append(p, v)
		}
	}
	return strings.Join(p, ", ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// latin reports whether the PDF's fonts can print s.
func latin(s string) bool {
	for _, r := range s {
		if r > 0xff && !strings.ContainsRune("€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ", r) {
			return false
		}
	}
	return true
}

// reportHead starts a document with the operator's branding.
func reportHead(title string, st Settings, now time.Time) *pdfdoc.Doc {
	foot := title
	if st.Organisation != "" {
		foot = st.Organisation + " - " + title
	}
	d := pdfdoc.New(foot, now)
	if b, err := base64.StdEncoding.DecodeString(st.Logo); err == nil && len(b) > 0 {
		_ = d.Logo(b) // checked when it was saved
	}
	d.Heading(title)
	for _, s := range []string{st.Organisation, st.Address, st.Contact} {
		if s != "" {
			d.Paragraph(s, 9, pdfdoc.Muted)
		}
	}
	d.Space(6)
	return d
}

// answerPDF writes one question and its answer.
func answerPDF(d *pdfdoc.Doc, n int, a Answer, loc *time.Location) {
	title := fmt.Sprintf("%d. %s", n, statusText[a.Status])
	if a.Request.Ref != "" {
		title += " (" + a.Request.Ref + ")"
	}
	d.Subheading(title, 60)
	d.Paragraph(a.Request.Describe(loc), 9.5, pdfdoc.Ink)
	d.Space(4)
	for i, c := range a.Candidates {
		if i >= 25 {
			d.Paragraph(fmt.Sprintf("%d more records are in the CSV and evidence files.", len(a.Candidates)-i), 8.5, pdfdoc.Muted)
			break
		}
		who := c.User
		if who == "" {
			who = "Not named; inside address " + c.Inside
		}
		kv := [][2]string{{"Subscriber", who}}
		if s := c.Contact.line(); s != "" {
			kv = append(kv, [2]string{"Customer", s})
		}
		inside := c.Inside
		if c.InsidePort != 0 {
			inside += " port " + itoa(c.InsidePort)
		}
		kv = append(kv, [2]string{"Inside address", inside})
		if c.MAC != "" || c.Hostname != "" {
			kv = append(kv, [2]string{"Device", strings.TrimSpace(c.MAC + " " + c.Hostname)})
		}
		if c.Public != "" {
			pub := c.Public
			if c.PublicPort != 0 {
				pub += " port " + itoa(c.PublicPort)
			}
			if c.FirstPort != 0 {
				pub += fmt.Sprintf(" (block %d-%d)", c.FirstPort, c.LastPort)
			}
			kv = append(kv, [2]string{"Public address", pub})
		}
		if c.Dst != "" {
			dst := c.Dst
			if c.DstPort != 0 {
				dst += " port " + itoa(c.DstPort)
			}
			if c.SNI != "" {
				dst += " (" + c.SNI + ")"
			}
			kv = append(kv, [2]string{"Server", dst + " " + ProtoName(c.Proto)})
		}
		end := when(c.End, loc)
		if end == "" {
			end = "open or not recorded"
		}
		kv = append(kv, [2]string{"Record", fmt.Sprintf("%s, %s", methodText[c.Method], certaintyText[c.Certainty])},
			[2]string{"Record period", when(c.Start, loc) + " to " + end}, [2]string{"Recorded by", c.Device})
		if c.Login != nil {
			l := c.Login
			stop := when(l.Stop, loc)
			if stop == "" {
				stop = "still logged in when last seen " + when(l.LastSeen, loc)
			}
			kv = append(kv, [2]string{"Login", fmt.Sprintf("%s to %s", when(l.Start, loc), stop)}, [2]string{"Login reported by", strings.TrimSpace(l.Source + " " + l.NAS + " " + l.NASPort)})
		}
		d.KeyValues(kv)
		for _, f := range c.Flags {
			d.Paragraph("Remark: "+f, 8.5, pdfdoc.Muted)
		}
		d.Space(7)
	}
	if len(a.Logins) > 0 {
		rows := [][]string{}
		for i, l := range a.Logins {
			if i >= 200 {
				break
			}
			rows = append(rows, []string{when(l.Start, loc), orDash(when(l.Stop, loc)), l.User, l.Address, l.MAC, l.Device})
		}
		d.Table([]pdfdoc.Column{{Title: "Start", Width: 2.1}, {Title: "End", Width: 2.1}, {Title: "User", Width: 1.6}, {Title: "Address", Width: 1.5}, {Title: "MAC", Width: 1.6}, {Title: "Recorded by", Width: 1.3}}, rows)
		if len(a.Logins) > len(rows) {
			d.Paragraph(fmt.Sprintf("%d more logins are in the CSV and evidence files.", len(a.Logins)-len(rows)), 8.5, pdfdoc.Muted)
		}
	}
	if len(a.Destinations) > 0 {
		rows := [][]string{}
		for i, x := range a.Destinations {
			if i >= 200 {
				break
			}
			rows = append(rows, []string{orDash(x.User), x.Inside, when(x.First, loc), when(x.Last, loc), strconv.FormatUint(x.Connections, 10)})
		}
		d.Table([]pdfdoc.Column{{Title: "User", Width: 1.6}, {Title: "Address", Width: 1.5}, {Title: "First", Width: 2.1}, {Title: "Last", Width: 2.1}, {Title: "Connections", Width: 1, Right: true}}, rows)
		if len(a.Destinations) > len(rows) {
			d.Paragraph(fmt.Sprintf("%d more subscribers are in the CSV and evidence files.", len(a.Destinations)-len(rows)), 8.5, pdfdoc.Muted)
		}
	}
	for _, n := range a.Notes {
		d.Paragraph("Note: "+n, 8.5, pdfdoc.Muted)
	}
	d.Space(4)
}

func closing(d *pdfdoc.Doc, st Settings, text string) {
	if !latin(text) {
		d.Paragraph("Letters this document's font does not have are printed as \"?\". The evidence and CSV files hold them.", 8.5, pdfdoc.Muted)
	}
	if st.Statement != "" {
		d.Subheading("Statement", 30)
		for _, p := range strings.Split(st.Statement, "\n") {
			d.Paragraph(p, 9, pdfdoc.Ink)
		}
	}
}

func searchPDF(s *Search, e Evidence, st Settings, loc *time.Location, now time.Time) []byte {
	d := reportHead("Subscriber identification report", st, now)
	kv := [][2]string{{"Search", s.ID}}
	add := func(k, v string) {
		if v != "" {
			kv = append(kv, [2]string{k, v})
		}
	}
	add("Case", e.Case)
	add("Agency", e.Agency)
	add("Their reference", e.Ref)
	add("Searched by", e.By)
	add("Searched at", when(e.Finished, loc))
	add("Answered by", e.Host+", Gencore NGFW "+e.Version)
	add("Times are in", loc.String())
	d.KeyValues(kv)
	if e.Reason != "" {
		d.Paragraph("Reason: "+e.Reason, 9, pdfdoc.Ink)
	}
	for i, a := range e.Answers {
		answerPDF(d, i+1, a, loc)
	}
	d.Subheading("Evidence", 60)
	d.Paragraph("The answers above are kept, signed, in the system that made them. The evidence file (JSON) that belongs to this report has the digest and signature below; "+
		"the operator can check any copy of it under IPDR, Verify.", 9, pdfdoc.Ink)
	d.Space(3)
	d.Paragraph("SHA-256: "+s.SHA256, 8.5, pdfdoc.Ink)
	d.Paragraph("Signing key: "+s.KeyID, 8.5, pdfdoc.Ink)
	d.Paragraph("Signature (Ed25519):", 8.5, pdfdoc.Ink)
	for i := 0; i < len(s.Signature); i += 64 {
		d.Paragraph(s.Signature[i:min(i+64, len(s.Signature))], 8.5, pdfdoc.Ink)
	}
	closing(d, st, string(s.Evidence))
	return d.Bytes()
}

func casePDF(c *Case, searches []Search, st Settings, loc *time.Location, now time.Time) []byte {
	d := reportHead("Case "+c.Number, st, now)
	kv := [][2]string{{"Title", c.Title}, {"Status", c.Status}}
	add := func(k, v string) {
		if v != "" {
			kv = append(kv, [2]string{k, v})
		}
	}
	add("Agency", c.Agency)
	add("Their reference", c.Reference)
	add("Officer", c.Officer)
	add("Contact", c.Contact)
	add("Received", when(c.Received, loc))
	add("Due", when(c.Due, loc))
	add("Opened by", c.Owner)
	add("Assigned to", strings.Join(c.Assignees, ", "))
	add("Closed", when(c.Closed, loc))
	d.KeyValues(kv)
	if c.LegalBasis != "" {
		d.Paragraph("Legal basis: "+c.LegalBasis, 9, pdfdoc.Ink)
	}
	d.Subheading("Searches", 40)
	rows := [][]string{}
	for _, s := range searches {
		rows = append(rows, []string{when(s.Created, loc), s.By, s.Title, fmt.Sprintf("%d of %d", s.Found, s.Items), s.SHA256[:min(16, len(s.SHA256))]})
	}
	if len(rows) == 0 {
		d.Paragraph("None.", 9, pdfdoc.Muted)
	} else {
		d.Table([]pdfdoc.Column{{Title: "Time", Width: 2}, {Title: "By", Width: 1.1}, {Title: "Question", Width: 4}, {Title: "Found", Width: 0.8}, {Title: "SHA-256", Width: 1.5}}, rows)
	}
	d.Subheading("History", 40)
	rows = rows[:0]
	text := c.Title
	for _, e := range c.Events {
		rows = append(rows, []string{when(e.At, loc), e.By, e.Kind, e.Text})
		text += e.Text
	}
	d.Table([]pdfdoc.Column{{Title: "Time", Width: 2}, {Title: "By", Width: 1.1}, {Title: "What", Width: 0.9}, {Title: "Detail", Width: 5}}, rows)
	closing(d, st, text)
	return d.Bytes()
}

// CSVSafe keeps a spreadsheet from running a cell as a formula: names come from the network.
func CSVSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func csvFile(name string, head []string, rows [][]string) File {
	var b bytes.Buffer
	b.WriteString("\ufeff") // so that spreadsheets read it as UTF-8
	w := csv.NewWriter(&b)
	_ = w.Write(head)
	for _, r := range rows {
		for i := range r {
			r[i] = CSVSafe(r[i])
		}
		_ = w.Write(r)
	}
	w.Flush()
	return File{Name: name, Type: "text/csv; charset=utf-8", Data: b.Bytes()}
}

func port(p uint16) string {
	if p == 0 {
		return ""
	}
	return itoa(p)
}

func searchCSV(s *Search, e Evidence, loc *time.Location) File {
	head := []string{"line", "ref", "question", "result", "subscriber", "customer", "inside_address", "inside_port", "mac", "public_address", "public_port", "first_port", "last_port", "protocol",
		"server", "server_port", "server_name", "record", "certainty", "start", "end", "login_start", "login_end", "recorded_by", "connections", "remarks"}
	rows := [][]string{}
	for i, a := range e.Answers {
		base := []string{itoa(i + 1), a.Request.Ref, a.Request.Describe(loc), a.Status}
		row := func(v ...string) { rows = append(rows, append(append([]string{}, base...), v...)) }
		for _, c := range a.Candidates {
			ls, le := "", ""
			if c.Login != nil {
				ls, le = when(c.Login.Start, loc), when(c.Login.Stop, loc)
			}
			row(c.User, c.Contact.line(), c.Inside, port(c.InsidePort), c.MAC, c.Public, port(c.PublicPort), port(c.FirstPort), port(c.LastPort), ProtoName(c.Proto), c.Dst, port(c.DstPort), c.SNI,
				c.Method, c.Certainty, when(c.Start, loc), when(c.End, loc), ls, le, c.Device, "", strings.Join(c.Flags, " "))
		}
		for _, l := range a.Logins {
			row(l.User, "", l.Address, "", l.MAC, "", "", "", "", "", "", "", "", "login", "", "", "", when(l.Start, loc), when(l.Stop, loc), l.Device, "", "")
		}
		for _, x := range a.Destinations {
			row(x.User, x.Contact.line(), x.Inside, "", x.MAC, "", "", "", "", "", a.Request.Address, port(a.Request.Port), "", "session", "", when(x.First, loc), when(x.Last, loc), "", "", x.Device, strconv.FormatUint(x.Connections, 10), "")
		}
		if len(a.Candidates)+len(a.Logins)+len(a.Destinations) == 0 {
			row("", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", strings.Join(a.Notes, " "))
		}
	}
	return csvFile("ipdr-"+s.ID+".csv", head, rows)
}

func (s *Search) evidence() (Evidence, error) {
	var e Evidence
	err := json.Unmarshal(s.Evidence, &e)
	return e, err
}

func signedFile(s *Search, key string) (File, error) {
	b, err := json.MarshalIndent(Signed{Evidence: s.Evidence, SHA256: s.SHA256, KeyID: s.KeyID, PublicKey: key, Signature: s.Signature}, "", "  ")
	return File{Name: "ipdr-" + s.ID + "-evidence.json", Type: "application/json", Data: append(b, '\n')}, err
}

func zipFiles(name string, files []File) (File, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		w, err := z.Create(f.Name)
		if err != nil {
			return File{}, err
		}
		if _, err := w.Write(f.Data); err != nil {
			return File{}, err
		}
	}
	err := z.Close()
	return File{Name: name, Type: "application/zip", Data: b.Bytes()}, err
}
