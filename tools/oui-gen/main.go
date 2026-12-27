// Command oui-gen turns the IEEE MA-L public listing (oui.csv, from
// https://standards-oui.ieee.org/oui/oui.csv) into pkg/oui's embedded table (ADR-0154):
// "AABBCC\tOrganisation" lines, the organisation's name shortened (legal suffixes dropped),
// sorted and gzip-compressed. Blocks assigned to the IEEE Registration Authority itself (parents
// of MA-M and MA-S blocks) are left out: they name no maker.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// suffix matches one trailing legal or generic suffix ("Co., Ltd.", "Inc.", "GmbH", ...).
var suffix = regexp.MustCompile(`(?i)[\s,.]+(co\.?,?\s*ltd|co|ltd|limited|inc|incorporated|corp|corporation|corporate|llc|l\.l\.c|gmbh|ag|s\.?a\.?s?|s\.?a\.?r\.?l|s\.?p\.?a|b\.?v|n\.?v|oy|ab|a/s|as|plc|pty|pvt|kg|kk|k\.k|srl|sl|sdn\.?\s*bhd|bhd|technologies|technology|tech|electronics|communications|international|holdings|group|company)\.?$`)

// Short drops legal suffixes, repeatedly: "Samsung Electronics Co.,Ltd" is "Samsung".
func Short(name string) string {
	s := strings.Join(strings.Fields(name), " ")
	for {
		t := strings.TrimRight(suffix.ReplaceAllString(s, ""), " ,.")
		if t == s || t == "" {
			return s
		}
		s = t
	}
}

func main() {
	in := flag.String("in", "oui.csv", "the IEEE MA-L listing (CSV)")
	out := flag.String("out", "ma-l.tsv.gz", "the table to write")
	date := flag.String("date", time.Now().UTC().Format("2006-01-02"), "the day the listing was downloaded")
	flag.Parse()
	if err := run(*in, *out, *date); err != nil {
		fmt.Fprintln(os.Stderr, "oui-gen:", err)
		os.Exit(1)
	}
}

func run(in, out, date string) error {
	f, err := os.Open(in)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	names := map[string]string{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 3 || rec[0] != "MA-L" || len(rec[1]) != 6 {
			continue
		}
		org := Short(rec[2])
		if org == "" || strings.EqualFold(org, "IEEE Registration Authority") || strings.EqualFold(org, "Private") {
			continue
		}
		names[strings.ToUpper(rec[1])] = org
	}
	if len(names) < 10000 {
		return fmt.Errorf("only %d blocks in %s: not the MA-L listing?", len(names), in)
	}
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	fmt.Fprintf(zw, "#date\t%s\n", date)
	for _, k := range keys {
		fmt.Fprintf(zw, "%s\t%s\n", k, strings.ReplaceAll(names[k], "\t", " "))
	}
	if err := zw.Close(); err != nil {
		return err
	}
	fmt.Printf("%d blocks, %d bytes\n", len(keys), buf.Len())
	return os.WriteFile(out, buf.Bytes(), 0o644)
}
