// Package pdfdoc writes simple PDF documents for reports (TEL-15, ADR-0111): A4 pages with
// headings, wrapped text, tables that break across pages, and bar charts, in the standard
// Helvetica fonts (PDF's base-14 fonts, so nothing is embedded). Text is encoded in
// WinAnsiEncoding; characters outside it print as "?".
//
// It is deliberately small: reports need no embedded fonts or forms, and a logo is the only
// image, which keeps a third-party PDF library out of the appliance.
package pdfdoc

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"image"
	_ "image/jpeg" // logo formats
	_ "image/png"
	"math"
	"strings"
	"time"
	"unicode/utf16"
)

// Page geometry, in points (A4 portrait).
const (
	PageW  = 595.28
	PageH  = 841.89
	Margin = 42.0
	// ContentW is the usable width.
	ContentW = PageW - 2*Margin
	footerH  = 24.0
)

// Color is an RGB colour, components 0..1.
type Color struct{ R, G, B float64 }

// Palette colours for charts and table rules.
var (
	Ink      = Color{0.12, 0.14, 0.18}
	Muted    = Color{0.42, 0.45, 0.50}
	Rule     = Color{0.82, 0.84, 0.87}
	Band     = Color{0.95, 0.96, 0.97}
	Series1  = Color{0.16, 0.45, 0.80} // blue
	Series2  = Color{0.10, 0.62, 0.55} // teal
	Accent   = Color{0.78, 0.30, 0.20}
	seriesCs = []Color{Series1, Series2, Accent}
)

// Doc is a document being written.
type Doc struct {
	title   string
	created time.Time
	pages   []*bytes.Buffer
	cur     *bytes.Buffer
	y       float64 // the next line's top, from the page top
	logo    *bytes.Buffer
	logoW   int
	logoH   int
}

// maxLogoPixels bounds the memory an image takes, whatever its file's size.
const maxLogoPixels = 4 << 20

// Logo places a PNG or JPEG image in the top right corner of the first page, at most 120 by
// 44 points, over white. Call it once, before the heading.
func (d *Doc) Logo(data []byte) error {
	c, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if c.Width < 1 || c.Height < 1 || c.Width > maxLogoPixels || c.Height > maxLogoPixels || c.Width*c.Height > maxLogoPixels {
		return fmt.Errorf("the image has %dx%d pixels; %d at most", c.Width, c.Height, maxLogoPixels)
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return err
	}
	b := img.Bounds()
	rgb := make([]byte, 0, b.Dx()*b.Dy()*3)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, a := img.At(x, y).RGBA() // premultiplied
			w := 0xffff - a
			rgb = append(rgb, byte((r+w)>>8), byte((g+w)>>8), byte((bl+w)>>8))
		}
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	if _, err := zw.Write(rgb); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	d.logo, d.logoW, d.logoH = &z, b.Dx(), b.Dy()
	k := math.Min(120/float64(d.logoW), 44/float64(d.logoH))
	w, h := k*float64(d.logoW), k*float64(d.logoH)
	fmt.Fprintf(d.pages[0], "q %.2f 0 0 %.2f %.2f %.2f cm /Im1 Do Q\n", w, h, PageW-Margin-w, PageH-Margin+10-h)
	return nil
}

// New starts a document; title goes in the metadata and every page's footer.
func New(title string, created time.Time) *Doc {
	d := &Doc{title: title, created: created}
	d.newPage()
	return d
}

func (d *Doc) newPage() {
	d.cur = &bytes.Buffer{}
	d.pages = append(d.pages, d.cur)
	d.y = Margin
}

// ensure starts a new page unless h points fit above the footer.
func (d *Doc) ensure(h float64) {
	if d.y+h > PageH-Margin-footerH {
		d.newPage()
	}
}

// Space adds vertical space.
func (d *Doc) Space(h float64) { d.y += h }

// font numbers: 1 Helvetica, 2 Helvetica-Bold.
func (d *Doc) text(x, top float64, size float64, bold bool, c Color, s string) {
	f := 1
	if bold {
		f = 2
	}
	// Baseline: the top plus the ascent (~0.75 em for Helvetica's caps and digits).
	fmt.Fprintf(d.cur, "BT %.3f %.3f %.3f rg /F%d %.2f Tf %.2f %.2f Td (%s) Tj ET\n",
		c.R, c.G, c.B, f, size, x, PageH-top-size*0.78, escape(encode(s)))
}

func (d *Doc) rect(x, top, w, h float64, c Color) {
	fmt.Fprintf(d.cur, "%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f\n", c.R, c.G, c.B, x, PageH-top-h, w, h)
}

func (d *Doc) hline(x, top, w float64, c Color) {
	fmt.Fprintf(d.cur, "%.3f %.3f %.3f RG 0.6 w %.2f %.2f m %.2f %.2f l S\n", c.R, c.G, c.B, x, PageH-top, x+w, PageH-top)
}

// Heading writes a title line (bold, 18 pt).
func (d *Doc) Heading(s string) {
	d.ensure(30)
	d.text(Margin, d.y, 18, true, Ink, s)
	d.y += 26
}

// Subheading writes a section title (bold, 12.5 pt) with a rule under it, kept with at least
// keep points of what follows.
func (d *Doc) Subheading(s string, keep float64) {
	d.ensure(26 + keep)
	d.y += 6
	d.text(Margin, d.y, 12.5, true, Ink, s)
	d.y += 17
	d.hline(Margin, d.y, ContentW, Rule)
	d.y += 6
}

// Paragraph writes wrapped text.
func (d *Doc) Paragraph(s string, size float64, c Color) {
	for _, line := range wrap(s, size, false, ContentW) {
		d.ensure(size * 1.35)
		d.text(Margin, d.y, size, false, c, line)
		d.y += size * 1.35
	}
}

// KeyValues writes label: value pairs in two columns.
func (d *Doc) KeyValues(pairs [][2]string) {
	const size = 9.5
	for _, p := range pairs {
		d.ensure(size * 1.5)
		d.text(Margin, d.y, size, true, Muted, p[0])
		d.text(Margin+130, d.y, size, false, Ink, fit(p[1], size, false, ContentW-130))
		d.y += size * 1.5
	}
}

// Column describes a table column.
type Column struct {
	Title string
	Width float64 // share of the content width; the shares are normalised
	Right bool    // right-aligned (numbers)
}

// Table writes a table; its header repeats on each page it continues on.
func (d *Doc) Table(cols []Column, rows [][]string) {
	const size, rowH = 8.5, 14.0
	var total float64
	for _, c := range cols {
		total += c.Width
	}
	xs := make([]float64, len(cols))
	ws := make([]float64, len(cols))
	x := Margin
	for i, c := range cols {
		xs[i], ws[i] = x, c.Width/total*ContentW
		x += ws[i]
	}
	cell := func(i int, top float64, s string, bold bool, c Color) {
		const pad = 4
		s = fit(s, size, bold, ws[i]-2*pad)
		if cols[i].Right {
			d.text(xs[i]+ws[i]-pad-Width(s, size, bold), top, size, bold, c, s)
		} else {
			d.text(xs[i]+pad, top, size, bold, c, s)
		}
	}
	header := func() {
		d.rect(Margin, d.y, ContentW, rowH+2, Band)
		for i, c := range cols {
			cell(i, d.y+3.5, c.Title, true, Muted)
		}
		d.y += rowH + 2
	}
	d.ensure(2 * rowH)
	header()
	for _, r := range rows {
		if d.y+rowH > PageH-Margin-footerH {
			d.newPage()
			header()
		}
		for i := range cols {
			if i < len(r) {
				cell(i, d.y+3, r[i], false, Ink)
			}
		}
		d.y += rowH
		d.hline(Margin, d.y, ContentW, Rule)
	}
	d.y += 6
}

// Chart is a stacked bar chart: one bar per label, one segment per series.
type Chart struct {
	Labels []string
	Series []string    // names, for the legend
	Values [][]float64 // [series][label]
	Format func(float64) string
	Height float64 // default 150
}

// BarChart draws c.
func (d *Doc) BarChart(c Chart) {
	h := c.Height
	if h == 0 {
		h = 150
	}
	const axisW, size = 58.0, 7.5
	d.ensure(h + 40)
	top := d.y
	var maxV float64
	for i := range c.Labels {
		var s float64
		for _, v := range c.Values {
			if i < len(v) {
				s += v[i]
			}
		}
		maxV = math.Max(maxV, s)
	}
	scale := niceCeil(maxV)
	plotX, plotW := Margin+axisW, ContentW-axisW
	for k := 0; k <= 4; k++ {
		v := scale * float64(k) / 4
		y := top + h - h*float64(k)/4
		d.hline(plotX, y, plotW, Rule)
		label := fmt.Sprint(v)
		if c.Format != nil {
			label = c.Format(v)
		}
		d.text(plotX-4-Width(label, size, false), y-size/2, size, false, Muted, label)
	}
	n := len(c.Labels)
	if n > 0 && scale > 0 {
		slot := plotW / float64(n)
		barW := math.Min(slot*0.7, 36)
		every := int(math.Ceil(float64(n) / 16)) // at most 16 axis labels
		for i, l := range c.Labels {
			x := plotX + slot*float64(i) + (slot-barW)/2
			base := top + h
			for s, vals := range c.Values {
				if i >= len(vals) || vals[i] <= 0 {
					continue
				}
				bh := h * vals[i] / scale
				d.rect(x, base-bh, barW, bh, seriesCs[s%len(seriesCs)])
				base -= bh
			}
			if i%every == 0 {
				l = fit(l, size, false, slot*float64(every)-2)
				d.text(x+barW/2-Width(l, size, false)/2, top+h+3, size, false, Muted, l)
			}
		}
	}
	// Legend.
	lx := plotX
	for s, name := range c.Series {
		d.rect(lx, top+h+16, 8, 8, seriesCs[s%len(seriesCs)])
		d.text(lx+11, top+h+16, size+0.5, false, Ink, name)
		lx += 11 + Width(name, size+0.5, false) + 16
	}
	d.y = top + h + 34
}

// niceCeil rounds v up to 1, 2, 2.5 or 5 times a power of ten (axes divide it by 4).
func niceCeil(v float64) float64 {
	if v <= 0 {
		return 0
	}
	p := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 2, 4, 5, 8, 10} {
		if m*p >= v {
			return m * p
		}
	}
	return 10 * p
}

// Bytes finishes the document (page footers, cross-reference table) and returns it.
func (d *Doc) Bytes() []byte {
	n := len(d.pages)
	for i, p := range d.pages {
		d.cur = p
		foot := PageH - Margin + 4
		d.hline(Margin, foot-6, ContentW, Rule)
		d.text(Margin, foot, 7.5, false, Muted, fit(d.title, 7.5, false, ContentW-80))
		pn := fmt.Sprintf("Page %d of %d", i+1, n)
		d.text(PageW-Margin-Width(pn, 7.5, false), foot, 7.5, false, Muted, pn)
	}
	var out bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	// 1 catalog, 2 pages, 3-4 fonts, 5 info, then a page and its contents per page.
	kids := make([]string, n)
	for i := range n {
		kids[i] = fmt.Sprintf("%d 0 R", 6+2*i)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	// Document metadata is not in WinAnsi: the title goes as UTF-16BE with a byte-order mark.
	title := "FEFF"
	for _, u := range utf16.Encode([]rune(d.title)) {
		title += fmt.Sprintf("%04X", u)
	}
	obj(fmt.Sprintf("<< /Title <%s> /Producer (Gencore NGFW) /CreationDate (D:%s) >>",
		title, d.created.UTC().Format("20060102150405Z")))
	xobj := ""
	if d.logo != nil {
		xobj = fmt.Sprintf(" /XObject << /Im1 %d 0 R >>", 6+2*n)
	}
	for i, p := range d.pages {
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		_, _ = zw.Write(p.Bytes())
		_ = zw.Close()
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >>%s >> /Contents %d 0 R >>",
			PageW, PageH, xobj, 7+2*i))
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", len(offsets), z.Len())
		out.Write(z.Bytes())
		out.WriteString("\nendstream\nendobj\n")
	}
	if d.logo != nil {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length %d /Filter /FlateDecode >>\nstream\n",
			len(offsets), d.logoW, d.logoH, d.logo.Len())
		out.Write(d.logo.Bytes())
		out.WriteString("\nendstream\nendobj\n")
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return out.Bytes()
}

// --- text ---------------------------------------------------------------------------------

// winAnsi maps the code points WinAnsiEncoding has outside Latin-1.
var winAnsi = map[rune]byte{
	'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87, 'ˆ': 0x88,
	'‰': 0x89, 'Š': 0x8a, '‹': 0x8b, 'Œ': 0x8c, 'Ž': 0x8e, '‘': 0x91, '’': 0x92, '“': 0x93,
	'”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97, '˜': 0x98, '™': 0x99, 'š': 0x9a, '›': 0x9b,
	'œ': 0x9c, 'ž': 0x9e, 'Ÿ': 0x9f,
}

// encode converts s to WinAnsiEncoding bytes.
func encode(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 0x20 && r < 0x7f, r >= 0xa0 && r <= 0xff:
			out = append(out, byte(r))
		case r == '\t':
			out = append(out, ' ')
		default:
			if b, ok := winAnsi[r]; ok {
				out = append(out, b)
			} else {
				out = append(out, '?')
			}
		}
	}
	return out
}

func escape(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		if c == '(' || c == ')' || c == '\\' {
			s.WriteByte('\\')
		}
		s.WriteByte(c)
	}
	return s.String()
}

// Widths of the printable ASCII characters (32..126) in 1/1000 em, from the Adobe Font
// Metrics of the base-14 fonts.
var helvetica = [95]uint16{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
	556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
}

var helveticaBold = [95]uint16{
	278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
	975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
	333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
	611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
}

// Width is the width of s in points.
func Width(s string, size float64, bold bool) float64 {
	t := &helvetica
	if bold {
		t = &helveticaBold
	}
	var w float64
	for _, c := range encode(s) {
		switch {
		case c >= 32 && c <= 126:
			w += float64(t[c-32])
		case c == 0x85: // ellipsis
			w += 1000
		default:
			w += 556 // accented letters are about a lowercase letter's width
		}
	}
	return w * size / 1000
}

// fit shortens s with an ellipsis to fit w points.
func fit(s string, size float64, bold bool, w float64) string {
	if Width(s, size, bold) <= w {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && Width(string(r)+"…", size, bold) > w {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}

// wrap breaks s into lines of at most w points, at spaces (a word longer than a line is cut).
func wrap(s string, size float64, bold bool, w float64) []string {
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			try := word
			if line != "" {
				try = line + " " + word
			}
			if Width(try, size, bold) <= w {
				line = try
				continue
			}
			if line != "" {
				lines = append(lines, line)
			}
			line = fit(word, size, bold, w)
		}
		lines = append(lines, line)
	}
	return lines
}
