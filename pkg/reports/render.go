package reports

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"strconv"
	"strings"

	"github.com/gencore/ngfw/pkg/pdfdoc"
)

// FileBase is the report's file name without extension: gencore-<name>-<period>.
func (r *Report) FileBase() string {
	return "gencore-" + r.Name + "-" + r.Period.Slug()
}

func (r *Report) heading() string {
	return r.Title + " — " + r.Hostname
}

// PDF renders the report.
func (r *Report) PDF() []byte {
	d := pdfdoc.New(r.heading()+" — "+r.Period.Label(), r.Generated)
	d.Heading(r.Title)
	kv := [][2]string{
		{"Appliance", r.Hostname},
		{"Period", r.Period.Label() + " (" + r.Period.Loc.String() + ")"},
		{"Generated", r.Generated.In(r.Period.Loc).Format("2006-01-02 15:04 MST")},
	}
	kv = append(kv, r.Filters...)
	d.KeyValues(kv)
	if len(r.Summary) > 0 {
		d.Subheading("Summary", 60)
		d.KeyValues(r.Summary)
	}
	for _, s := range r.Sections {
		// A title stays with its chart, or with its table's header and first rows.
		keep := 24 + 14*float64(min(len(s.Rows), 4))
		if s.Note != "" {
			keep += 18
		}
		if s.Chart != nil {
			keep = 200
		}
		d.Subheading(s.Title, keep)
		if s.Note != "" {
			d.Paragraph(s.Note, 8.5, pdfdoc.Muted)
			d.Space(3)
		}
		if s.Chart != nil {
			d.BarChart(byteChart(s.Chart))
			if s.ID == "bandwidth" {
				continue // the chart is the section; the numbers are in the CSV
			}
		}
		if len(s.Columns) == 0 {
			continue
		}
		if len(s.Rows) == 0 {
			d.Paragraph("Nothing in this period.", 9, pdfdoc.Muted)
			continue
		}
		cols := make([]pdfdoc.Column, len(s.Columns))
		for i, c := range s.Columns {
			w := 1.3
			if c.Kind == Text {
				w = 2
			}
			if i == 0 && c.Kind == Text {
				w = 2.6
			}
			cols[i] = pdfdoc.Column{Title: c.Title, Width: w, Right: c.Kind != Text}
		}
		rows := make([][]string, len(s.Rows))
		for i, row := range s.Rows {
			rows[i] = make([]string, len(row))
			for k, v := range row {
				rows[i][k] = format(s.Columns[k].Kind, v)
			}
		}
		d.Table(cols, rows)
	}
	return d.Bytes()
}

func format(k Kind, v string) string {
	switch k {
	case Bytes:
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return v
		}
		return HumanBytes(n)
	case Count:
		return groupDigits(v)
	}
	return v
}

// groupDigits writes 1234567 as 1,234,567.
func groupDigits(s string) string {
	if len(s) <= 3 || strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

// CSV renders one section: a header row, then the rows with raw values (bytes as numbers).
func (s Section) CSV() []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	head := make([]string, len(s.Columns))
	for i, c := range s.Columns {
		head[i] = c.Title
		if c.Kind == Bytes {
			head[i] += " (bytes)"
		}
	}
	_ = w.Write(head)
	for _, r := range s.Rows {
		_ = w.Write(csvSafe(r))
	}
	w.Flush()
	return b.Bytes()
}

// csvSafe keeps a spreadsheet from running a cell as a formula (CSV injection): site names,
// signatures and user names come from the network.
func csvSafe(row []string) []string {
	out := make([]string, len(row))
	for i, v := range row {
		if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
			v = "'" + v
		}
		out[i] = v
	}
	return out
}

// CSVFiles are the sections with tables, one CSV each: name → content.
func (r *Report) CSVFiles() []File {
	var out []File
	for _, s := range r.Sections {
		if len(s.Columns) == 0 {
			continue
		}
		out = append(out, File{Name: r.FileBase() + "-" + s.ID + ".csv", Type: "text/csv", Data: s.CSV()})
	}
	return out
}

// File is a rendered file.
type File struct {
	Name, Type string
	Data       []byte
}

// Zip packs files (CSV downloads).
func Zip(files []File) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		w, _ := z.Create(f.Name)
		_, _ = w.Write(f.Data)
	}
	_ = z.Close()
	return b.Bytes()
}

// byteChart scales a chart of bytes to one binary unit, so the axis steps are round numbers
// of KB, MB or GB rather than decimal steps of bytes.
func byteChart(c *Chart) pdfdoc.Chart {
	var peak float64
	for i := range c.Labels {
		var sum float64
		for _, v := range c.Values {
			sum += v[i]
		}
		peak = max(peak, sum)
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	k, unit := 0, 1.0
	for peak/unit >= 1024 && k < len(units)-1 {
		unit *= 1024
		k++
	}
	vals := make([][]float64, len(c.Values))
	for s, v := range c.Values {
		vals[s] = make([]float64, len(v))
		for i := range v {
			vals[s][i] = v[i] / unit
		}
	}
	name := units[k]
	return pdfdoc.Chart{Labels: c.Labels, Series: c.Series, Values: vals,
		Format: func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) + " " + name }}
}
