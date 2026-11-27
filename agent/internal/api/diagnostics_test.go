package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

type fakeDiag struct {
	host  string
	count int
	cap   CaptureRequest
	busy  bool
}

func (f *fakeDiag) Ping(_ context.Context, host string, count int) (string, error) {
	f.host, f.count = host, count
	return "PING " + host + "\n3 packets transmitted, 3 received", nil
}

func (f *fakeDiag) Traceroute(_ context.Context, host string) (string, error) {
	f.host = host
	return " 1  10.2.0.10  0.4 ms", nil
}

func (f *fakeDiag) Capture(_ context.Context, c CaptureRequest) ([]byte, error) {
	if f.busy {
		return nil, ErrCaptureBusy
	}
	f.cap = c
	return []byte{0xd4, 0xc3, 0xb2, 0xa1}, nil
}

func TestDiagnosticsEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	op := env.login("op", opPW)
	aud.expect(http.MethodPost, "/api/v1/diagnostics/ping", map[string]any{"host": "1.1.1.1"}, 503)
	fd := &fakeDiag{}
	env.srv.opts.Diagnostics = fd

	out := decode[ToolOutput](t, aud.expect(http.MethodPost, "/api/v1/diagnostics/ping", map[string]any{"host": "1.1.1.1"}, 200))
	if !strings.Contains(out.Output, "3 received") || fd.count != 4 {
		t.Fatalf("ping: %+v count %d", out, fd.count)
	}
	for _, bad := range []string{"-c 1000 1.1.1.1", "a;reboot", "", "a..b"} {
		aud.expect(http.MethodPost, "/api/v1/diagnostics/ping", map[string]any{"host": bad}, 400)
	}
	aud.expect(http.MethodPost, "/api/v1/diagnostics/ping", map[string]any{"host": "x.example.com", "count": 50}, 400)
	aud.expect(http.MethodPost, "/api/v1/diagnostics/traceroute", map[string]any{"host": "www.example.com"}, 200)

	// Capture: operators only (traffic contents), returns a pcap file.
	aud.expect(http.MethodPost, "/api/v1/diagnostics/capture", map[string]any{"interface": "lan"}, 403)
	resp, body := op.do(http.MethodPost, "/api/v1/diagnostics/capture", map[string]any{"interface": "lan", "host": "10.1.0.10", "seconds": 5}, nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/vnd.tcpdump.pcap" || len(body) != 4 ||
		!strings.HasPrefix(resp.Header.Get("Content-Disposition"), `attachment; filename="capture-lan-`) {
		t.Fatalf("capture: %d %v %q", resp.StatusCode, resp.Header, body)
	}
	if fd.cap.Seconds != 5 || fd.cap.MaxPackets != 10000 || fd.cap.Host != "10.1.0.10" {
		t.Fatalf("capture request %+v", fd.cap)
	}
	op.expect(http.MethodPost, "/api/v1/diagnostics/capture", map[string]any{"interface": "lan", "host": "not-an-ip"}, 400)
	op.expect(http.MethodPost, "/api/v1/diagnostics/capture", map[string]any{"interface": "lan", "seconds": 600}, 400)
	fd.busy = true
	if b := op.expect(http.MethodPost, "/api/v1/diagnostics/capture", map[string]any{"interface": "lan"}, 409); errCode(t, b) != "diagnostics.busy" {
		t.Fatalf("busy: %s", b)
	}
}
