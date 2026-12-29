package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/capture"
)

// CaptureSource is the policy and alert-triggered capture (CAP-01..04, ADR-0060).
type CaptureSource interface {
	Sessions(f capture.Filter) ([]capture.CapturedSession, error)
	WritePcap(w io.Writer, session uint64) (int, error)
	Status(ctx context.Context) CaptureStatus
}

// CapturedSession is one captured session.
type CapturedSession struct {
	capture.CapturedSession
	ProfileName string `json:"profile" jsonschema:"description=Capture profile (security.capture_profiles) the session was captured under, by its name then; for older captures the current name at its index, empty when no longer configured"`
}

// CapturesList answers GET /api/v1/captures.
type CapturesList struct {
	Sessions []CapturedSession `json:"sessions"`
}

// CaptureStatus answers GET /api/v1/captures/status.
type CaptureStatus struct {
	// Dataplane is gdpi's side: the rings and the pre-alert window.
	Dataplane any `json:"dataplane"`
	// Writer is gencore-capd's status.json; nil when capd has not run.
	Writer *capture.Status `json:"writer"`
	// WriterStale: capd has not written its status for a minute (stopped or hung).
	WriterStale bool `json:"writer_stale"`
	// Alerts are the alert trigger's counters since the agent started.
	Alerts *capture.TriggerStats `json:"alerts,omitempty"`
}

func (s *Server) captures() (CaptureSource, error) {
	if s.opts.Captures == nil {
		return nil, errf(http.StatusServiceUnavailable, "capture.unavailable", "capture is not available: the data plane is not managed by this agent")
	}
	return s.opts.Captures, nil
}

func (s *Server) handleCaptures(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	c, err := s.captures()
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	var f capture.Filter
	for _, p := range []struct {
		name string
		t    *time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if v := q.Get(p.name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return nil, errf(http.StatusBadRequest, "request.bad_time", "%s: RFC 3339 time expected", p.name)
			}
			*p.t = t
		}
	}
	if v := q.Get("session_id"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 {
			return nil, errf(http.StatusBadRequest, "request.bad_session", "session_id: a decimal session id expected")
		}
		f.SessionID = n
	}
	if v := q.Get("addr"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, errf(http.StatusBadRequest, "request.bad_addr", "addr: an IP address expected")
		}
		f.Addr = a.String()
	}
	if v := q.Get("peer"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil || f.Addr == "" {
			return nil, errf(http.StatusBadRequest, "request.bad_addr", "peer: an IP address expected, with addr")
		}
		f.Peer = a.String()
	}
	if v := q.Get("port"); v != "" {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil || n == 0 {
			return nil, errf(http.StatusBadRequest, "request.bad_port", "port: 1-65535 expected")
		}
		f.Port = uint16(n)
	}
	if v := q.Get("proto"); v != "" {
		n, ok := map[string]uint8{"tcp": 6, "udp": 17, "icmp": 1, "icmp6": 58}[v]
		if !ok {
			return nil, errf(http.StatusBadRequest, "request.bad_proto", "proto: tcp, udp, icmp or icmp6 expected")
		}
		f.Proto = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 5000 {
			return nil, errf(http.StatusBadRequest, "request.bad_limit", "limit must be 1-5000")
		}
		f.Limit = n
	}
	list, err := c.Sessions(f)
	if err != nil {
		return nil, errf(http.StatusInternalServerError, "capture.read", "%s", err.Error())
	}
	names := s.captureProfileNames()
	out := CapturesList{Sessions: make([]CapturedSession, 0, len(list))}
	for _, x := range list {
		name := x.ProfileName // as when captured
		if name == "" {
			name = names[x.Profile] // segments from before names were recorded
		}
		out.Sessions = append(out.Sessions, CapturedSession{CapturedSession: x, ProfileName: name})
	}
	return out, nil
}

func (s *Server) handleCaptureStatus(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	c, err := s.captures()
	if err != nil {
		return nil, err
	}
	return c.Status(r.Context()), nil
}

func (s *Server) handleCaptureDownload(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	c, err := s.captures()
	if err != nil {
		return nil, err
	}
	v, _ := strings.CutSuffix(r.PathValue("session"), ".pcap")
	id, err := strconv.ParseUint(v, 10, 64)
	if err != nil || id == 0 {
		return nil, errf(http.StatusBadRequest, "request.bad_session", "a decimal session id expected")
	}
	auditDetail(r, "session_id", v)
	// Check first, so a missing session is a 404 and not an empty download.
	if l, err := c.Sessions(capture.Filter{SessionID: id, Limit: 1}); err != nil {
		return nil, errf(http.StatusInternalServerError, "capture.read", "%s", err.Error())
	} else if len(l) == 0 {
		return nil, errf(http.StatusNotFound, "capture.not_found", "session %d was not captured, or retention removed it", id)
	}
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="session-%d.pcap"`, id))
	w.WriteHeader(http.StatusOK)
	n, err := c.WritePcap(w, id)
	auditDetail(r, "packets", n)
	if err != nil && !errors.Is(err, capture.ErrNoSession) {
		s.log.Warn("capture download cut short", "session", id, "packets", n, "err", err)
	}
	return responded, nil
}

// captureProfileNames maps the running configuration's profile indexes to names.
func (s *Server) captureProfileNames() map[uint8]string {
	out := map[uint8]string{}
	if s.opts.CaptureProfileNames != nil {
		for n, i := range s.opts.CaptureProfileNames() {
			out[i] = n
		}
	}
	return out
}
