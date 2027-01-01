package ipdr

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDB answers the login query of a private lookup with one login; everything else is empty.
type fakeDB struct {
	mu    sync.Mutex
	block chan struct{} // when set, a query waits for it or the end of its context
	err   error
}

func (f *fakeDB) Query(ctx context.Context, sql string, p map[string]string, dst any) error {
	f.mu.Lock()
	block, err := f.block, f.err
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err != nil {
		return err
	}
	if strings.Contains(sql, "FROM logins FINAL") && p["ip"] == "::ffff:100.64.0.5" {
		return json.Unmarshal([]byte(`[{"device_id":"fw","login_id":"1","user":"alice","addr_s":"::ffff:100.64.0.5","mac":"02:00:00:00:00:01","start":1,"stop":0,"seen":4000000000000,"source":"pppoe","nas":"=cmd"}]`), dst)
	}
	return json.Unmarshal([]byte("[]"), dst)
}

type harness struct {
	t   *testing.T
	s   *Service
	db  *fakeDB
	now time.Time
	mux *http.ServeMux
}

func newHarness(t *testing.T, dir string) *harness {
	t.Helper()
	st, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := NewSigningKey()
	sg, err := NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, db: &fakeDB{}, now: time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC), mux: http.NewServeMux()}
	h.s = New(Host{Engine: &Engine{Q: h.db}, Store: st, Signer: sg, Name: func() string { return "fw1" }, Version: "0.0.5", Now: func() time.Time { return h.now },
		Scope: func(context.Context) (Scope, error) { return Scope{Devices: []string{"fw"}}, nil },
		Users: func(context.Context) ([]string, error) { return []string{"ann", "ben", "root"}, nil }})
	for _, op := range h.s.Ops() {
		h.mux.HandleFunc(op.Method+" "+op.Path, func(w http.ResponseWriter, r *http.Request) {
			a := Actor{Name: r.Header.Get("User")}
			a.Admin = a.Name == "root"
			out, err := op.Handle(r.Context(), &Call{Actor: a, HTTP: r, Detail: map[string]any{}})
			var e *Error
			switch {
			case errors.As(err, &e):
				http.Error(w, e.Code, e.Status)
			case err != nil:
				http.Error(w, err.Error(), 500)
			default:
				if f, ok := out.(*File); ok {
					_, _ = w.Write(f.Data)
					return
				}
				_ = json.NewEncoder(w).Encode(out)
			}
		})
	}
	return h
}

func (h *harness) do(user, method, path, body string, want int, dst any) string {
	h.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("User", user)
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	if w.Code != want {
		h.t.Fatalf("%s %s as %s: %d %s, want %d", method, path, user, w.Code, w.Body.String(), want)
	}
	if dst != nil {
		if err := json.Unmarshal(w.Body.Bytes(), dst); err != nil {
			h.t.Fatalf("%s: %v", w.Body.String(), err)
		}
	}
	return w.Body.String()
}

const ask = `"requests":[{"kind":"private","address":"100.64.0.5","at":1798800000000,"ref":"=1+1"},{"kind":"private","address":"bogus","at":1798800000000}]`

func TestCasesAndSearches(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir)

	// A purpose is needed, and a stranger's case is not one.
	h.do("ann", "POST", "/searches", `{`+ask+`}`, 400, nil)
	var c CaseView
	h.do("ann", "POST", "/cases", `{"title":"Fraud inquiry","agency":"Agency","reference":"R-1","due":`+fmt.Sprint(h.now.Add(10*time.Hour).UnixMilli())+`}`, 200, &c)
	if c.Case.Number != "2027-0001" || c.Case.Owner != "ann" {
		t.Fatalf("%+v", c)
	}
	id := c.Case.ID
	h.do("ben", "GET", "/cases/"+id, "", 404, nil)
	h.do("ben", "POST", "/searches", `{"case_id":"`+id+`",`+ask+`}`, 404, nil)
	h.do("ben", "GET", "/cases/..%2fsettings", "", 404, nil)

	var r SearchResult
	h.do("ann", "POST", "/searches", `{"case_id":"`+id+`",`+ask+`}`, 200, &r)
	if r.Search.Status != SearchDone || r.Search.Found != 1 || len(r.Answers) != 2 || r.Answers[0].Candidates[0].User != "alice" || r.Answers[1].Status != StatusRejected {
		t.Fatalf("%+v", r)
	}
	sid := r.Search.ID
	h.do("ben", "GET", "/searches/"+sid, "", 404, nil)
	// Assigned, ben sees the case and its searches.
	h.do("ann", "PATCH", "/cases/"+id, `{"revision":`+fmt.Sprint(c.Case.Revision)+`,"assignees":["ben"]}`, 409, nil) // the search changed it
	h.do("ann", "GET", "/cases/"+id, "", 200, &c)
	h.do("ann", "PATCH", "/cases/"+id, `{"revision":`+fmt.Sprint(c.Case.Revision)+`,"assignees":["nobody"]}`, 400, nil)
	h.do("ann", "PATCH", "/cases/"+id, `{"revision":`+fmt.Sprint(c.Case.Revision)+`,"assignees":["ben"],"note":"please look"}`, 200, &c)
	h.do("ben", "GET", "/searches/"+sid, "", 200, nil)

	// Evidence: verifies, also reformatted; a change shows.
	js := h.do("ben", "GET", "/searches/"+sid+"/files/json", "", 200, nil)
	var v Verdict
	if h.do("ann", "POST", "/verify", js, 200, &v); !v.Valid || !v.Known || v.ID != sid || v.Case != "2027-0001" {
		t.Errorf("%+v", v)
	}
	var loose any
	_ = json.Unmarshal([]byte(js), &loose)
	flat, _ := json.Marshal(loose)
	if h.do("ann", "POST", "/verify", string(flat), 200, &v); !v.Valid {
		t.Errorf("reformatted: %+v", v)
	}
	if h.do("ann", "POST", "/verify", strings.Replace(js, "alice", "alicf", 1), 200, &v); v.Valid {
		t.Error("a changed file verified")
	}
	if h.do("ann", "POST", "/verify", "{}", 200, &v); v.Valid {
		t.Error("an empty file verified")
	}
	if csv := h.do("ann", "GET", "/searches/"+sid+"/files/csv", "", 200, nil); !strings.Contains(csv, "'=1+1") || !strings.Contains(csv, "alice") {
		t.Errorf("csv: %s", csv)
	}
	z := h.do("ann", "GET", "/searches/"+sid+"/files/zip", "", 200, nil)
	if zr, err := zip.NewReader(strings.NewReader(z), int64(len(z))); err != nil || len(zr.File) != 3 {
		t.Errorf("zip: %v", err)
	}
	if pdf := h.do("ann", "GET", "/searches/"+sid+"/files/pdf", "", 200, nil); !strings.HasPrefix(pdf, "%PDF") {
		t.Error("no PDF")
	}
	h.do("ann", "GET", "/searches/"+sid+"/files/exe", "", 400, nil)

	// Viewing a subscriber is recorded, once.
	h.do("ann", "GET", "/subscriber?user=alice", "", 400, nil)
	for range 2 {
		h.do("ann", "GET", "/subscriber?user=alice&reason=customer+called", "", 200, nil)
	}
	h.do("ann", "GET", "/connections?user=alice&case_id="+id, "", 200, nil)
	var xs []Search
	if h.do("ann", "GET", "/searches", "", 200, &xs); len(xs) != 3 || xs[0].Evidence != nil {
		t.Errorf("searches: %+v", xs)
	}
	if h.do("ben", "GET", "/searches", "", 200, &xs); len(xs) != 0 {
		t.Errorf("ben's searches: %+v", xs)
	}
	if h.do("root", "GET", "/searches?by=ann", "", 200, &xs); len(xs) != 3 {
		t.Errorf("the administrator sees %d", len(xs))
	}

	// Closed is read-only until reopened.
	h.do("ben", "GET", "/cases/"+id, "", 200, &c)
	rev := func() string { h.do("ben", "GET", "/cases/"+id, "", 200, &c); return fmt.Sprint(c.Case.Revision) }
	h.do("ben", "PATCH", "/cases/"+id, `{"revision":`+rev()+`,"status":"closed"}`, 200, &c)
	h.do("ben", "POST", "/cases/"+id+"/notes", `{"text":"x"}`, 409, nil)
	h.do("ben", "POST", "/searches", `{"case_id":"`+id+`",`+ask+`}`, 409, nil)
	h.do("ben", "PATCH", "/cases/"+id, `{"revision":`+rev()+`,"title":"y"}`, 409, nil)
	h.do("ben", "PATCH", "/cases/"+id, `{"revision":`+rev()+`,"status":"open"}`, 200, &c)
	h.do("ben", "POST", "/cases/"+id+"/notes", `{"text":"again"}`, 200, &c)
	if pdf := h.do("ben", "GET", "/cases/"+id+"/report", "", 200, nil); !strings.HasPrefix(pdf, "%PDF") {
		t.Error("no case PDF")
	}
	var kinds []string
	for _, e := range c.Case.Events {
		kinds = append(kinds, e.Kind)
	}
	if got := strings.Join(kinds, " "); got != "created search changed note download download download download search closed reopened note" {
		t.Errorf("history: %s", got)
	}

	// Reminders: one ahead, one when overdue.
	rem := func() int {
		r, err := h.s.Reminders(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(r)
	}
	if rem() != 1 || rem() != 0 {
		t.Error("reminder ahead")
	}
	h.now = h.now.Add(11 * time.Hour)
	if rem() != 1 || rem() != 0 {
		t.Error("reminder overdue")
	}
	var o Overview
	if h.do("ben", "GET", "/overview", "", 200, &o); o.OpenCases != 1 || o.OverdueCases != 1 || len(o.Attention) == 0 {
		t.Errorf("%+v", o)
	}

	// The archive restores everything elsewhere, and nothing twice.
	h.do("root", "POST", "/contacts", `{"contacts":{"alice":{"name":"Alice"}}}`, 200, nil)
	ar := h.do("root", "GET", "/archive", "", 200, nil)
	h3 := newHarness(t, t.TempDir())
	var res ArchiveResult
	if h3.do("root", "POST", "/archive", ar, 200, &res); res != (ArchiveResult{1, 3, 1, 0}) {
		t.Errorf("%+v", res)
	}
	if h3.do("root", "POST", "/archive", ar, 200, &res); res != (ArchiveResult{0, 0, 0, 5}) {
		t.Errorf("again: %+v", res)
	}
	h3.do("ben", "GET", "/searches/"+sid+"/files/zip", "", 200, nil)
	h3.do("root", "POST", "/archive", "PK", 400, nil)

	// Everything survives a restart.
	h2 := newHarness(t, dir)
	h2.do("ben", "GET", "/cases/"+id, "", 200, &c)
	if h2.do("root", "GET", "/searches", "", 200, &xs); len(xs) != 3 || len(c.Searches) != 2 {
		t.Errorf("after a restart: %d searches, %d in the case", len(xs), len(c.Searches))
	}
	h2.do("ann", "POST", "/cases", `{"title":"Second"}`, 200, &c)
	if c.Case.Number != "2027-0002" {
		t.Errorf("number %s", c.Case.Number)
	}
}

func TestLongSearch(t *testing.T) {
	h := newHarness(t, t.TempDir())
	h.db.block = make(chan struct{})
	body := `{"reason":"test of a long search",` + ask + `}`
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := func(ctx context.Context) SearchResult {
		r := httptest.NewRequest("POST", "/searches", strings.NewReader(body)).WithContext(ctx)
		r.Header.Set("User", "ann")
		w := httptest.NewRecorder()
		h.mux.ServeHTTP(w, r)
		var out SearchResult
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(w.Body.String())
		}
		return out
	}
	// The caller went away; the search goes on and is answered later.
	a, b := start(ctx), start(ctx)
	if a.Search.Status != SearchRunning {
		t.Fatalf("%+v", a)
	}
	var r SearchResult
	h.do("ann", "POST", "/searches/"+b.Search.ID+"/cancel", "", 200, &r)
	if r.Search.Status != SearchCancelled {
		t.Errorf("%+v", r)
	}
	close(h.db.block)
	for range 200 {
		if h.do("ann", "GET", "/searches/"+a.Search.ID, "", 200, &r); r.Search.Status != SearchRunning {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r.Search.Status != SearchDone || len(r.Answers) != 2 {
		t.Errorf("%+v", r)
	}
	h.db.mu.Lock()
	h.db.err = errors.New("connection refused")
	h.db.mu.Unlock()
	if h.do("ann", "POST", "/searches", body, 200, &r); r.Search.Status != SearchFailed || !strings.Contains(r.Search.Error, "refused") {
		t.Errorf("%+v", r)
	}
	h.do("ann", "GET", "/searches/"+r.Search.ID+"/files/pdf", "", 409, nil)
}

func TestSettingsAndContacts(t *testing.T) {
	h := newHarness(t, t.TempDir())
	var b bytes.Buffer
	_ = png.Encode(&b, image.NewNRGBA(image.Rect(0, 0, 40, 20)))
	logo := base64.StdEncoding.EncodeToString(b.Bytes())
	for _, bad := range []string{`{"time_zone":"Mars/Base"}`, `{"color":"red"}`, `{"logo":"AAAA"}`, `{"remind_hours":-1}`, `{"unknown":1}`} {
		h.do("root", "PUT", "/settings", bad, 400, nil)
	}
	h.do("root", "PUT", "/settings", `{"organisation":"Example ISP","time_zone":"Asia/Karachi","color":"#123456","statement":"Confidential.","logo":"`+logo+`"}`, 200, nil)
	var m Me
	if h.do("ann", "GET", "/me", "", 200, &m); m.Settings.LogoType != "image/png" || m.TimeZone != "Asia/Karachi" || m.Admin || len(m.Users) != 3 {
		t.Errorf("%+v", m)
	}
	var p Parsed
	if h.do("ann", "POST", "/parse", `{"text":"203.0.113.4 4000 2026-07-12 19:38:25"}`, 200, &p); len(p.Items) != 1 || p.Items[0].Request.At != at("2026-07-12T19:38:25+05:00") {
		t.Errorf("%+v", p)
	}
	h.do("root", "POST", "/contacts", `{"contacts":{"Alice":{"name":"Alice Example","phone":"555"},"bob":{"name":"Bob"}}}`, 200, nil)
	h.do("root", "POST", "/contacts", `{"contacts":{"bob":null}}`, 200, nil)
	var cs map[string]Contact
	if h.do("root", "GET", "/contacts", "", 200, &cs); len(cs) != 1 || cs["alice"].Phone != "555" {
		t.Errorf("%+v", cs)
	}
	var r SearchResult
	if h.do("ann", "POST", "/searches", `{"reason":"customer called",`+ask+`}`, 200, &r); r.Answers[0].Candidates[0].Contact == nil {
		t.Error("the customer is not in the answer")
	}
	if pdf := h.do("ann", "GET", "/searches/"+r.Search.ID+"/files/pdf", "", 200, nil); !strings.Contains(pdf, "/Im1") {
		t.Error("no logo")
	} else if f := os.Getenv("GENCORE_KEEP_PDF"); f != "" {
		_ = os.WriteFile(f, []byte(pdf), 0o600)
	}
}
