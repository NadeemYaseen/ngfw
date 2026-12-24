// Package rulefeed reads Suricata rule feeds as distributed: a .tar.gz of .rules files (one per
// category) or a plain rules file (IDS-06, ADR-0037). The appliance's ruleset manager and
// gencore-release use it, so what is signed is what appliances accept.
package rulefeed

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Category is one rule file of a feed.
type Category struct {
	Name  string
	Lines []string
}

// License is a licence text shipped in a feed's archive (IDS-07).
type License struct {
	Name string
	Text []byte
}

// reLicenseName matches the licence files of rule archives (ET Open: LICENSE, BSD-License.txt,
// gpl-2.0.txt).
var reLicenseName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|.*bsd.*|gpl.*)(\.txt)?$`)

// Licenses reads the licence files of a .tar.gz feed; nil for a plain rules file.
func Licenses(body []byte) []License {
	if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		return nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	tr := tar.NewReader(zr)
	var out []License
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		base := filepath.Base(h.Name)
		if h.Typeflag != tar.TypeReg || !reLicenseName.MatchString(base) || h.Size > 1<<20 {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			break
		}
		out = append(out, License{Name: base, Text: b})
	}
	slices.SortFunc(out, func(a, b License) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Parse reads a tar.gz of *.rules files or a plain rules file.
func Parse(name string, body []byte) ([]Category, error) {
	if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		if !utf8Rules(body) {
			return nil, errors.New("neither a .tar.gz of .rules files nor a rules file")
		}
		return []Category{{Name: name, Lines: Lines(body)}}, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(zr)
	var out []Category
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar: %w", err)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".rules") {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		out = append(out, Category{Name: strings.TrimSuffix(filepath.Base(h.Name), ".rules"), Lines: Lines(b)})
	}
	if len(out) == 0 {
		return nil, errors.New("no .rules file in the archive")
	}
	slices.SortFunc(out, func(a, b Category) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func utf8Rules(b []byte) bool {
	return !bytes.ContainsRune(b, 0) && (bytes.Contains(b, []byte("sid:")) || len(bytes.TrimSpace(b)) == 0)
}

// Lines splits a rules file into lines (up to 1 MiB each).
func Lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// MaxBytes is the largest feed accepted (ET Open is about 5 MiB compressed).
const MaxBytes = 64 << 20

// Check reads a feed and counts its rules, enabled or shipped commented out: a feed without
// any is refused, as a download error page would be.
func Check(name string, body []byte) (int, error) {
	if len(body) > MaxBytes {
		return 0, fmt.Errorf("larger than %d MiB", MaxBytes>>20)
	}
	cats, err := Parse(name, body)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range cats {
		for _, l := range c.Lines {
			if reRule.MatchString(strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l), "#"))) {
				n++
			}
		}
	}
	if n == 0 {
		return 0, errors.New("no rules in the feed")
	}
	return n, nil
}

var reRule = regexp.MustCompile(`^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s.*[;(]\s*sid\s*:\s*\d+\s*;`)
