package alerting

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

func TestParamsAndChannels(t *testing.T) {
	if p, err := ParseParams("device_offline", nil); err != nil || p.Minutes != 10 {
		t.Fatalf("default: %+v %v", p, err)
	}
	if _, err := ParseParams("device_offline", json.RawMessage(`{"minutes":1}`)); err == nil {
		t.Fatal("minutes below bound accepted")
	}
	if _, err := ParseParams("ids_alerts", json.RawMessage(`{"bogus":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := ParseParams("nope", nil); err == nil {
		t.Fatal("unknown kind accepted")
	}
	bad := map[string]string{
		"webhook": `{"url":"http://example.com/hook"}`,
		"email":   `{"host":"smtp.example.com","port":587,"from":"a@b","to":["x@y\r\nBcc: evil@z"]}`,
		"syslog":  `{"address":"nohost"}`,
	}
	for kind, cfg := range bad {
		if err := ValidateChannel(kind, json.RawMessage(cfg)); err == nil {
			t.Errorf("%s accepted %s", kind, cfg)
		}
	}
	if err := ValidateChannel("email", json.RawMessage(`{"host":"smtp.example.com","port":25,"from":"a@b","to":["c@d"],"tls":"none"}`)); err == nil {
		t.Fatal("plaintext SMTP to a remote host accepted")
	}
	a, again, other := Sign("k", "1", []byte("b")), Sign("k", "1", []byte("b")), Sign("k", "2", []byte("b"))
	if a != again || a == other {
		t.Fatal("signature")
	}
}

// fakeSMTP accepts one plaintext session on localhost and returns the DATA section.
func fakeSMTP(t *testing.T) (addr string, got chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got = make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
				w("220 fake")
				var data strings.Builder
				inData := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if inData {
						if line == ".\r\n" {
							inData = false
							got <- data.String()
							w("250 ok")
							continue
						}
						data.WriteString(line)
						continue
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						w("250 fake")
					case strings.HasPrefix(cmd, "DATA"):
						inData = true
						w("354 go")
					case strings.HasPrefix(cmd, "QUIT"):
						w("221 bye")
						return
					default:
						w("250 ok")
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), got
}

func TestEvaluateNotifiesOnTransitions(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))

	var mu sync.Mutex
	var hooks []Notification
	var sigOK []bool
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var n Notification
		_ = json.Unmarshal(b, &n)
		mu.Lock()
		hooks = append(hooks, n)
		sigOK = append(sigOK, r.Header.Get("X-Gencore-Signature") == "sha256="+Sign("hook-secret", r.Header.Get("X-Gencore-Timestamp"), b))
		mu.Unlock()
	}))
	defer hook.Close()
	smtpAddr, mails := fakeSMTP(t)
	host, port, _ := net.SplitHostPort(smtpAddr)

	sealed := func(id, v string) *string { s, _ := box.Seal(v, id); return &s }
	wh, err := st.SaveChannel(ctx, "", store.AlertChannel{Name: "ops-hook", Kind: "webhook", Config: json.RawMessage(`{"url":"` + hook.URL + `"}`), Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	wh, _ = st.SaveChannel(ctx, wh.ID, wh, sealed(wh.ID, "hook-secret"))
	mail, _ := st.SaveChannel(ctx, "", store.AlertChannel{Name: "noc-mail", Kind: "email", Enabled: true,
		Config: json.RawMessage(`{"host":"` + host + `","port":` + port + `,"from":"central@example.com","to":["noc@example.com"],"tls":"none"}`)}, nil)

	dev := "6f1c2a3e-1b2c-4d5e-8f90-0000000000a1"
	_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: dev, Name: "lhr-fw-1"})
	// An enrolled, active device that has never sent a heartbeat counts as offline.
	_, _ = st.Enroll(ctx, enrollReq(t, st, dev), signer(t))
	rule, err := st.SaveRule(ctx, "", store.AlertRule{Name: "offline", Kind: "device_offline", Params: json.RawMessage(`{"minutes":5}`), Severity: "critical", ChannelIDs: []string{wh.ID, mail.ID}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{St: st, Box: box, Log: slog.New(slog.DiscardHandler), PublicURL: "https://central.example.com", Retry: time.Millisecond}
	defer e.Close()

	if err := e.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Evaluate(ctx); err != nil { // no repeat while still firing
		t.Fatal(err)
	}
	mu.Lock()
	if len(hooks) != 1 || hooks[0].Transition != "firing" || hooks[0].Subject.Name != "lhr-fw-1" || !sigOK[0] || hooks[0].Link != "https://central.example.com/devices/"+dev {
		t.Fatalf("firing webhook: %+v %v", hooks, sigOK)
	}
	mu.Unlock()
	select {
	case m := <-mails:
		if !strings.Contains(m, "Subject: [Gencore CRITICAL] firing: device lhr-fw-1 has not sent a heartbeat for 5 minutes") {
			t.Fatalf("mail: %s", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no mail")
	}
	active, _ := st.ActiveAlerts(ctx)
	if len(active) != 1 || active[0].RuleID != rule.ID {
		t.Fatalf("active: %+v", active)
	}

	// The device comes back: resolved once.
	_ = st.RecordHeartbeat(ctx, dev, heartbeat())
	if err := e.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(hooks) != 2 || hooks[1].Transition != "resolved" {
		t.Fatalf("resolved webhook: %+v", hooks)
	}
	mu.Unlock()
	if active, _ := st.ActiveAlerts(ctx); len(active) != 0 {
		t.Fatalf("still active: %+v", active)
	}
	events, _ := st.ListAlertEvents(ctx, 10)
	if len(events) != 4 { // firing + resolved, two channels each
		t.Fatalf("events: %+v", events)
	}
	for _, ev := range events {
		if !ev.Delivered {
			t.Fatalf("undelivered: %+v", ev)
		}
	}

	// A failing channel is recorded with its error; test-fire works.
	hook.Close()
	if err := e.Test(ctx, wh); err == nil {
		t.Fatal("test to a closed webhook succeeded")
	}
	events, _ = st.ListAlertEvents(ctx, 1)
	if events[0].Transition != "test" || events[0].Delivered || events[0].Error == "" {
		t.Fatalf("test event: %+v", events[0])
	}
}
