package pdfdoc

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sample builds a document of several pages with every element.
func sample() []byte {
	d := New("Weekly report — fw1 (Büro)", time.Date(2026, 12, 24, 6, 0, 0, 0, time.UTC))
	d.Heading("Weekly report")
	d.KeyValues([][2]string{{"Period", "2026-12-14 to 2026-12-20 (UTC)"}, {"Appliance", "fw1"}})
	d.Subheading("Bandwidth", 150)
	d.BarChart(Chart{Labels: []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}, Series: []string{"Download", "Upload"},
		Values: [][]float64{{5, 7, 3, 9, 4, 1, 0}, {1, 2, 1, 3, 1, 0.5, 0}}, Format: func(v float64) string { return fmt.Sprintf("%g GB", v) }})
	d.Paragraph("A paragraph long enough to wrap across more than one line of the page, with (parentheses) and a backslash \\ that need escaping, and a word that is far too long: "+strings.Repeat("x", 200), 9.5, Ink)
	d.Subheading("Top clients", 40)
	rows := make([][]string, 120) // more than a page
	for i := range rows {
		rows[i] = []string{fmt.Sprintf("10.0.0.%d", i), "laptop-" + strconv.Itoa(i), fmt.Sprintf("%d MB", 1000-i)}
	}
	d.Table([]Column{{Title: "Client", Width: 2}, {Title: "Name", Width: 3}, {Title: "Traffic", Width: 1.5, Right: true}}, rows)
	return d.Bytes()
}

func TestStructure(t *testing.T) {
	b := sample()
	if p := os.Getenv("PDFDOC_OUT"); p != "" {
		_ = os.WriteFile(p, b, 0o644)
	}
	if !bytes.HasPrefix(b, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(b, []byte("%%EOF\n")) {
		t.Fatal("header or trailer missing")
	}
	// The cross-reference table points at each object.
	m := regexp.MustCompile(`startxref\n(\d+)\n`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no startxref")
	}
	xref, _ := strconv.Atoi(string(m[1]))
	if !bytes.HasPrefix(b[xref:], []byte("xref\n0 ")) {
		t.Fatalf("startxref %d does not point at the xref table", xref)
	}
	lines := strings.Split(string(b[xref:]), "\n")
	count, _ := strconv.Atoi(strings.Fields(lines[1])[1])
	for i := 1; i < count; i++ {
		off, _ := strconv.Atoi(lines[2+i][:10])
		if want := fmt.Sprintf("%d 0 obj\n", i); !bytes.HasPrefix(b[off:], []byte(want)) {
			t.Fatalf("object %d not at offset %d", i, off)
		}
	}
	// Pages and their decompressed contents.
	pages := regexp.MustCompile(`/Count (\d+)`).FindSubmatch(b)
	if n, _ := strconv.Atoi(string(pages[1])); n < 3 {
		t.Fatalf("%d pages; 120 rows should take three", n)
	}
	var text strings.Builder
	for _, sm := range regexp.MustCompile(`(?s)<< /Length (\d+) /Filter /FlateDecode >>\nstream\n`).FindAllSubmatchIndex(b, -1) {
		n, _ := strconv.Atoi(string(b[sm[2]:sm[3]]))
		z, err := zlib.NewReader(bytes.NewReader(b[sm[1] : sm[1]+n]))
		if err != nil {
			t.Fatal(err)
		}
		c, err := io.ReadAll(z)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(b[sm[1]+n:], []byte("\nendstream")) {
			t.Fatal("stream length wrong")
		}
		text.Write(c)
	}
	s := text.String()
	for _, want := range []string{"(Weekly report) Tj", "(10.0.0.119) Tj", "\\(parentheses\\)", "\\\\", "(Page 3 of ", "(Client) Tj", "\x85) Tj"} {
		if !strings.Contains(s, want) {
			t.Errorf("content lacks %q", want)
		}
	}
	// The header row repeats on the continuation pages.
	if n := strings.Count(s, "(Client) Tj"); n < 3 {
		t.Errorf("table header drawn %d times", n)
	}
}

func TestEncodeAndWidth(t *testing.T) {
	if got := string(encode("a—b€ü✓")); got != "a\x97b\x80\xfc?" {
		t.Fatalf("encode %q", got)
	}
	if w := Width("Hello", 10, false); w < 22.7 || w > 22.9 { // 722+556+222+222+556 = 2278
		t.Fatalf("width %v", w)
	}
	if f := fit("abcdefghij", 10, false, 30); !strings.HasSuffix(f, "…") || Width(f, 10, false) > 30 {
		t.Fatalf("fit %q", f)
	}
	if n := niceCeil(7.3e9); n != 8e9 {
		t.Fatalf("niceCeil %v", n)
	}
}
