package appconfig

import (
	"fmt"
	"strings"
)

// Severity classifies a validation problem.
type Severity string

const (
	// SeverityError blocks a commit.
	SeverityError Severity = "error"
	// SeverityWarning is reported but does not block a commit.
	SeverityWarning Severity = "warning"
)

// Problem is one validation finding, addressable by UIs through its JSON Pointer path.
type Problem struct {
	Path     string   `json:"path"`     // RFC 6901 JSON Pointer, e.g. /network/interfaces/2/mtu
	Code     string   `json:"code"`     // stable machine code, e.g. net.address_overlap
	Message  string   `json:"message"`  // human readable
	Severity Severity `json:"severity"` // error | warning
}

func (p Problem) String() string {
	return fmt.Sprintf("%s %s: %s (%s)", p.Severity, p.Path, p.Message, p.Code)
}

// Problems is a list of findings. It implements error so callers can return it directly; the
// error is "nil-like" only when it contains no entries with SeverityError.
type Problems []Problem

// HasErrors reports whether any problem blocks a commit.
func (ps Problems) HasErrors() bool {
	for _, p := range ps {
		if p.Severity == SeverityError {
			return true
		}
	}
	return false
}

// Errors returns only the blocking problems.
func (ps Problems) Errors() Problems {
	var out Problems
	for _, p := range ps {
		if p.Severity == SeverityError {
			out = append(out, p)
		}
	}
	return out
}

// Error renders all problems, one per line.
func (ps Problems) Error() string {
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(p.String())
	}
	return b.String()
}

// AsError returns ps as an error when it has blocking problems, else nil.
func (ps Problems) AsError() error {
	if ps.HasErrors() {
		return ps
	}
	return nil
}

// ptr joins JSON pointer segments, escaping per RFC 6901.
func ptr(segs ...any) string {
	var b strings.Builder
	for _, s := range segs {
		b.WriteByte('/')
		str := fmt.Sprint(s)
		str = strings.ReplaceAll(str, "~", "~0")
		str = strings.ReplaceAll(str, "/", "~1")
		b.WriteString(str)
	}
	return b.String()
}
