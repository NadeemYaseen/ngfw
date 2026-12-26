package urlcat

import (
	"bufio"
	"io"
	"net/netip"
	"regexp"
	"strings"
)

// Domain threat feeds as web categories (ADR-0148): a feed of type domain named x is the
// category "feed-x", built into the same database and RPZ zones as the UT1 lists.

// FeedPrefix starts the category name of a domain feed.
const FeedPrefix = "feed-"

// FeedNameRe is a domain feed's name: FeedPrefix and the name make a category name (NameRe).
var FeedNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,25}$`)

// FeedCategory is the web category of a domain feed.
func FeedCategory(feed string) string { return FeedPrefix + feed }

// FeedOf returns the feed a category stands for, and whether it is a feed's category.
func FeedOf(category string) (string, bool) {
	return strings.CutPrefix(category, FeedPrefix)
}

// ScanFeed calls fn with each domain of a domain feed, at most MaxDomains bytes of it. The
// common list formats are read: one domain per line, hosts files ("0.0.0.0 example.com"), and
// Adblock domain rules ("||example.com^"); "#" and "!" start comments; other lines are skipped.
func ScanFeed(r io.Reader, fn func(domain string)) error {
	sc := bufio.NewScanner(io.LimitReader(r, MaxDomains))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		if d := feedLine(sc.Text()); d != "" {
			fn(d)
		}
	}
	return sc.Err()
}

func feedLine(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '!' {
		return ""
	}
	if s, ok := strings.CutPrefix(line, "||"); ok {
		s, ok = strings.CutSuffix(s, "^")
		if !ok || strings.ContainsAny(s, "/*$") {
			return "" // not a whole-domain rule
		}
		return Normalise(s)
	}
	f := strings.Fields(line)
	if len(f) >= 2 {
		if _, err := netip.ParseAddr(f[0]); err == nil {
			if len(f) > 2 {
				return "" // a hosts line with aliases: skipped rather than guessed
			}
			return Normalise(f[1])
		}
		return ""
	}
	return Normalise(f[0])
}
