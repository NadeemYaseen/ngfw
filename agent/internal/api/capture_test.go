package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/capture"
)

type fakeCaptures struct {
	filter capture.Filter
}

func (f *fakeCaptures) Sessions(fl capture.Filter) ([]capture.CapturedSession, error) {
	f.filter = fl
	all := []capture.CapturedSession{{Session: capture.Session{SessionID: 1<<56 | 5, Profile: 2, Trigger: "alert", First: time.Unix(100, 0), Last: time.Unix(101, 0),
		Packets: 3, Src: "10.0.0.2:4000", Dst: "198.51.100.7:80", Proto: 6}, Segments: 1}}
	if fl.SessionID != 0 && fl.SessionID != all[0].SessionID {
		return nil, nil
	}
	return all, nil
}

func (f *fakeCaptures) WritePcap(w io.Writer, session uint64) (int, error) {
	_, err := w.Write([]byte{0x4d, 0x3c, 0xb2, 0xa1})
	return 3, err
}

func (f *fakeCaptures) Status(context.Context) CaptureStatus {
	return CaptureStatus{Writer: &capture.Status{Attached: true}}
}

func TestCaptureEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	op := env.login("op", opPW)
	op.expect(http.MethodGet, "/api/v1/captures", nil, 503)
	fc := &fakeCaptures{}
	env.srv.opts.Captures = fc
	env.srv.opts.CaptureProfileNames = func() map[string]uint8 { return map[string]uint8{"forensics": 2} }

	// Traffic contents: not for auditors.
	aud.expect(http.MethodGet, "/api/v1/captures", nil, 403)
	aud.expect(http.MethodGet, "/api/v1/captures/72057594037927941.pcap", nil, 403)

	l := decode[CapturesList](t, op.expect(http.MethodGet, "/api/v1/captures?addr=198.51.100.7&since=2026-12-05T00:00:00Z&limit=10", nil, 200))
	if len(l.Sessions) != 1 || l.Sessions[0].ProfileName != "forensics" || fc.filter.Addr != "198.51.100.7" || fc.filter.Limit != 10 || fc.filter.Since.IsZero() {
		t.Fatalf("list %+v filter %+v", l, fc.filter)
	}
	// Session ids above 2^53 travel as strings.
	if _, body := op.do(http.MethodGet, "/api/v1/captures", nil, nil); !strings.Contains(string(body), `"session_id":"72057594037927941"`) {
		t.Fatalf("session id not a string: %s", body)
	}
	for _, bad := range []string{"?addr=x", "?since=yesterday", "?limit=0", "?session_id=-1"} {
		op.expect(http.MethodGet, "/api/v1/captures"+bad, nil, 400)
	}
	st := decode[CaptureStatus](t, op.expect(http.MethodGet, "/api/v1/captures/status", nil, 200))
	if st.Writer == nil || !st.Writer.Attached {
		t.Fatalf("status %+v", st)
	}

	resp, body := op.do(http.MethodGet, "/api/v1/captures/72057594037927941.pcap", nil, nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/vnd.tcpdump.pcap" || len(body) != 4 ||
		resp.Header.Get("Content-Disposition") != `attachment; filename="session-72057594037927941.pcap"` {
		t.Fatalf("download: %d %v %q", resp.StatusCode, resp.Header, body)
	}
	if b := op.expect(http.MethodGet, "/api/v1/captures/9.pcap", nil, 404); errCode(t, b) != "capture.not_found" {
		t.Fatalf("missing session: %s", b)
	}
	op.expect(http.MethodGet, "/api/v1/captures/abc.pcap", nil, 400)

	// Downloads are audited, with the session.
	entries, err := env.srv.opts.Audit.Tail(20, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "captures.download" && strings.Contains(string(e.Detail), `"session_id":"72057594037927941"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("download not audited: %+v", entries)
	}
}
