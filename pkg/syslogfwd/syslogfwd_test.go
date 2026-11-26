package syslogfwd

import (
	"bufio"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gencore/ngfw/pkg/appconfig"
)

var msg = Message{
	Time: time.Date(2026, 11, 16, 12, 0, 0, 123e6, time.UTC), Severity: SevWarning, Kind: "ids", ID: "2024217",
	Text: "ET EXPLOIT SMB\nsecond line", Fields: map[string]string{"src": "203.0.113.9", "dst": "10.20.10.5", "note": `a "quoted" ] = | value`},
}

func TestEncodings(t *testing.T) {
	rfc := string(Encode(FormatRFC5424, msg, "bo fw", "1.0"))
	want := `<36>1 2026-11-16T12:00:00.123Z bo_fw gencore-agent - 2024217 [gencore@32473 dst="10.20.10.5" note="a \"quoted\" \] = | value" src="203.0.113.9"] ET EXPLOIT SMB second line`
	if rfc != want {
		t.Fatalf("rfc5424:\n got %s\nwant %s", rfc, want)
	}
	audit := Message{Time: msg.Time, Severity: SevNotice, Kind: "audit", ID: "config.commit", Text: "x"}
	if got := string(Encode(FormatRFC5424, audit, "fw", "1")); !strings.HasPrefix(got, "<109>1 ") || !strings.Contains(got, " - x") {
		t.Fatalf("audit pri/sd: %s", got)
	}
	cef := string(Encode(FormatCEF, msg, "fw", "1.0|x"))
	if !strings.HasPrefix(cef, `CEF:0|Gencore|NGFW|1.0\|x|2024217|ET EXPLOIT SMB second line|6|rt=1794830400123 dvchost=fw cat=ids dst=10.20.10.5 note=a "quoted" ] \= | value src=203.0.113.9`) {
		t.Fatalf("cef: %s", cef)
	}
	var j map[string]any
	if err := json.Unmarshal(Encode(FormatJSON, msg, "fw", "1"), &j); err != nil || j["id"] != "2024217" || j["kind"] != "ids" || j["fields"].(map[string]any)["src"] != "203.0.113.9" {
		t.Fatalf("json: %v %v", j, err)
	}
}

func TestTCPFramingQueueAndReconfigure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				r := bufio.NewReader(c)
				for {
					lenStr, err := r.ReadString(' ')
					if err != nil {
						return
					}
					n, _ := strconv.Atoi(strings.TrimSpace(lenStr))
					buf := make([]byte, n)
					if _, err := ioReadFull(r, buf); err != nil {
						return
					}
					got <- string(buf)
				}
			}(c)
		}
	}()
	reg := prometheus.NewRegistry()
	f := New(Options{Hostname: "fw", Version: "1", Logger: slog.New(slog.DiscardHandler), Registerer: reg})
	defer f.Close()
	target := appconfig.SyslogTarget{Address: ln.Addr().String(), Protocol: "tcp", Format: "json"}
	f.Configure("fw-1", []appconfig.SyslogTarget{target})
	f.Send(msg)
	f.Send(Message{Kind: "audit", ID: "auth.login", Text: "login"})
	for i, wantID := range []string{"2024217", "auth.login"} {
		select {
		case m := <-got:
			var j map[string]any
			if err := json.Unmarshal([]byte(m), &j); err != nil || j["id"] != wantID || j["host"] != "fw-1" {
				t.Fatalf("message %d = %s", i, m)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("message %d not delivered", i)
		}
	}
	// Removing the target stops forwarding.
	f.Configure("", nil)
	f.Send(msg)
	select {
	case m := <-got:
		t.Fatalf("message after removal: %s", m)
	case <-time.After(200 * time.Millisecond):
	}
	if v := testutil.ToFloat64(f.mSent.WithLabelValues("tcp://" + target.Address + "#json")); v != 2 {
		t.Fatalf("sent counter = %v", v)
	}
}

func TestQueueDropsOldestWhenTargetIsDown(t *testing.T) {
	blocked := make(chan struct{})
	f := New(Options{Hostname: "fw", QueueSize: 2, Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(),
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case <-blocked:
			case <-ctx.Done():
			}
			return nil, context.Canceled
		}})
	f.Configure("fw", []appconfig.SyslogTarget{{Address: "192.0.2.1:514"}})
	for i := 0; i < 5; i++ {
		f.Send(Message{Kind: "ids", ID: strconv.Itoa(i), Text: "x"})
	}
	name := "udp://192.0.2.1:514#rfc5424"
	if d := testutil.ToFloat64(f.mDropped.WithLabelValues(name)); d < 2 {
		t.Fatalf("dropped = %v", d)
	}
	close(blocked)
	f.Close()
}

func TestUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	f := New(Options{Hostname: "fw", Logger: slog.New(slog.DiscardHandler)})
	defer f.Close()
	f.Configure("fw", []appconfig.SyslogTarget{{Address: pc.LocalAddr().String(), Protocol: "udp", Format: "rfc5424"}})
	f.Send(Message{Kind: "ids", ID: "1", Text: strings.Repeat("a", 5000), Severity: SevInfo})
	buf := make([]byte, 65536)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2048 || !strings.HasPrefix(string(buf[:n]), "<38>1 ") {
		t.Fatalf("udp datagram %d bytes: %q", n, string(buf[:40]))
	}
}

func ioReadFull(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// TestNATEventsOnlyToOptedInTargets: NAT events (ADR-0039) go only to targets with nat_events.
func TestNATEventsOnlyToOptedInTargets(t *testing.T) {
	listen := func() net.PacketConn {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	plain, nat := listen(), listen()
	f := New(Options{Hostname: "fw", Logger: slog.New(slog.DiscardHandler)})
	defer f.Close()
	f.Configure("fw", []appconfig.SyslogTarget{
		{Address: plain.LocalAddr().String(), Format: "json"},
		{Address: nat.LocalAddr().String(), Format: "json", NATEvents: true},
	})
	f.Send(NATMessage(time.Now(), "create", 6, "192.168.1.10", 50000, "203.0.113.5", 1024))
	f.Send(Message{Kind: "ids", ID: "1", Text: "alert", Severity: SevWarning})
	read := func(pc net.PacketConn) string {
		buf := make([]byte, 4096)
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
	if got := read(nat); !strings.Contains(got, `"kind":"nat"`) || !strings.Contains(got, `"nat_src":"203.0.113.5"`) {
		t.Fatalf("nat target first message: %s", got)
	}
	if got := read(plain); !strings.Contains(got, `"kind":"ids"`) {
		t.Fatalf("plain target received %s, want only the ids alert", got)
	}
}
