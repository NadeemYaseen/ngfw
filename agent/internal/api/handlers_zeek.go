package api

import (
	"net/http"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
)

// ZeekStatus is the state of the optional Zeek sensor (IDS-10, ADR-0126).
type ZeekStatus struct {
	Enabled bool     `json:"enabled" jsonschema:"description=security.zeek.enabled in the running configuration"`
	Zones   []string `json:"zones" jsonschema:"description=Monitored zones; empty = every zone"`
	// Unit is gencore-zeek.service's state: active, activating, inactive, failed, not-installed,
	// or "" when the agent does not manage engines (renderers off).
	Unit string `json:"unit"`
	// Interfaces are the data-plane interfaces mirrored to Zeek.
	Interfaces []string `json:"interfaces"`
	// Collecting reports whether the agent stores Zeek's logs (telemetry on).
	Collecting bool              `json:"collecting"`
	Records    map[string]uint64 `json:"records" jsonschema:"description=Records stored since the agent started, per log"`
	Errors     map[string]uint64 `json:"errors" jsonschema:"description=Collector problems since the agent started, by reason"`
	LastRecord time.Time         `json:"last_record,omitzero" jsonschema:"description=Time of the newest record read"`
	// BacklogBytes are Zeek log files not read yet.
	BacklogBytes int64 `json:"backlog_bytes"`
}

// ZeekPage is a page of one Zeek log, newest first.
type ZeekPage struct {
	Log        string                 `json:"log"`
	Records    []analytics.ZeekRecord `json:"records"`
	NextBefore int64                  `json:"next_before,omitempty"`
}

func (s *Server) handleZeekStatus(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.Zeek == nil {
		return ZeekStatus{Zones: []string{}, Interfaces: []string{}, Records: map[string]uint64{}, Errors: map[string]uint64{}}, nil
	}
	return s.opts.Zeek(), nil
}

func (s *Server) handleZeekLogs(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		log := r.URL.Query().Get("log")
		if log == "" {
			log = "conn"
		}
		rows, err := s.opts.Analytics.ZeekLogs(r.Context(), f, log, r.URL.Query().Get("uid"))
		if err != nil {
			return nil, err
		}
		page := ZeekPage{Log: log, Records: rows}
		if n := len(rows); n > 0 && n == limitOr(f.Limit) {
			page.NextBefore = rows[n-1].TS
		}
		return page, nil
	})
}
