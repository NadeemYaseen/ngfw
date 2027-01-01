package ipdr

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/openapi"
)

// Actor is who calls an operation.
type Actor struct {
	Name string
	// Admin sees all cases and searches and changes settings.
	Admin bool
}

// Host is what the appliance or Central supplies.
type Host struct {
	Engine *Engine
	Store  Store
	Signer *Signer
	// Scope returns the appliances and routers the caller of ctx may search.
	Scope func(ctx context.Context) (Scope, error)
	// Name and Version identify the host in evidence.
	Name    func() string
	Version string
	// Users lists the names a case can be assigned to; nil: any name is accepted.
	Users func(ctx context.Context) ([]string, error)
	// Detach returns a context that outlives the request but keeps what Store and Scope read
	// from it (the tenant). nil: context.WithoutCancel.
	Detach func(ctx context.Context) context.Context
	// Realm names the tenant of ctx; nil: there is one.
	Realm func(ctx context.Context) string
	// TimeZone is used when the settings have none.
	TimeZone func() *time.Location
	// Attention adds the host's own warnings to the overview (retention, disk).
	Attention func(ctx context.Context) []Attention
	Logger    *slog.Logger
	Now       func() time.Time
}

// Service serves the IPDR operations of one host.
type Service struct {
	h     Host
	slots chan struct{}

	mu      sync.Mutex
	running map[string]*job
	viewed  map[string]time.Time
}

type job struct {
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	s      Search
}

func (j *job) snapshot() Search { j.mu.Lock(); defer j.mu.Unlock(); return j.s }

// Limits of searches.
const (
	maxBatch     = 200
	searchSlots  = 2
	searchLimit  = 25 * time.Minute
	searchAnswer = 8 * time.Second // how long POST /searches waits before it answers "running"
	maxPerUser   = 5
)

// New creates the service.
func New(h Host) *Service {
	if h.Now == nil {
		h.Now = time.Now
	}
	if h.Detach == nil {
		h.Detach = context.WithoutCancel
	}
	if h.Realm == nil {
		h.Realm = func(context.Context) string { return "" }
	}
	if h.Logger == nil {
		h.Logger = slog.Default()
	}
	if h.TimeZone == nil {
		h.TimeZone = func() *time.Location { return time.UTC }
	}
	s := &Service{h: h, slots: make(chan struct{}, searchSlots), running: map[string]*job{}, viewed: map[string]time.Time{}}
	if h.Engine.Now == nil {
		h.Engine.Now = h.Now
	}
	h.Engine.Contact = s.contact
	return s
}

// Op is one HTTP operation, mounted below /api/v1/ipdr by the host.
type Op struct {
	Method, Path, ID, Summary, Description string
	// Admin operations need an administrator; Public ones no sign-in.
	Admin, Public bool
	// Audit operations are recorded in the host's audit log.
	Audit    bool
	Params   []openapi.Param
	Request  any
	Response any
	// File operations answer with a *File.
	File    bool
	MaxBody int64
	Timeout time.Duration
	Handle  func(ctx context.Context, c *Call) (any, error)
}

// Call is one request to an Op.
type Call struct {
	Actor Actor
	HTTP  *http.Request
	// Detail is added to the audit entry.
	Detail map[string]any
}

// errReader ends a body with the error its reading had.
type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) {
	if e.err == nil {
		return 0, io.EOF
	}
	return 0, e.err
}

func (c *Call) body(v any) error {
	b, err := io.ReadAll(c.HTTP.Body)
	if err == nil && bytes.Contains(b, []byte(`\u0000`)) {
		return bad("the text contains a NUL character")
	}
	d := json.NewDecoder(io.MultiReader(bytes.NewReader(b), errReader{err}))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			return errf(http.StatusRequestEntityTooLarge, "ipdr.too_large", "the request is too large")
		}
		return bad("%v", err)
	}
	return nil
}

func (c *Call) q(name string) string { return strings.TrimSpace(c.HTTP.URL.Query().Get(name)) }

func (c *Call) num(name string) (int64, error) {
	v := c.q(name)
	if v == "" {
		return 0, nil
	}
	var n int64
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n < 0 {
		return 0, bad("%s: %q is not a number", name, v)
	}
	return n, nil
}

// Purpose is why someone searches: a case, or a written reason.
type Purpose struct {
	CaseID string `json:"case_id,omitempty" jsonschema:"maxLength=40"`
	Reason string `json:"reason,omitempty" jsonschema:"maxLength=500"`
}

// SearchRequest starts a search.
type SearchRequest struct {
	Purpose
	Requests []Request `json:"requests" jsonschema:"required,minItems=1,maxItems=200"`
}

// SearchResult is a search with its answers.
type SearchResult struct {
	Search  Search   `json:"search"`
	Answers []Answer `json:"answers"`
}

// ParseRequest is the text of a request to read.
type ParseRequest struct {
	Text string `json:"text" jsonschema:"required,maxLength=524288"`
	// TimeZone (IANA) is for times written without one; "": the portal's.
	TimeZone string `json:"time_zone,omitempty" jsonschema:"maxLength=64"`
}

// CaseUpdate changes a case: all of its descriptive fields, or none of them, and the others
// where present.
type CaseUpdate struct {
	Revision int `json:"revision" jsonschema:"required"`
	*CaseFields
	Status    string    `json:"status,omitempty" jsonschema:"enum=,enum=open,enum=closed"`
	Assignees *[]string `json:"assignees,omitempty"`
	// Note is added to the history.
	Note string `json:"note,omitempty" jsonschema:"maxLength=5000"`
}

// NoteRequest adds a note to a case.
type NoteRequest struct {
	Text string `json:"text" jsonschema:"required,maxLength=5000"`
}

// CaseView is a case with its searches.
type CaseView struct {
	Case     Case     `json:"case"`
	Searches []Search `json:"searches"`
}

// ContactImport replaces or adds contacts; a null value removes one.
type ContactImport struct {
	Contacts map[string]*Contact `json:"contacts" jsonschema:"required"`
}

// Branding is what the portal's sign-in page shows before anybody signed in.
type Branding struct {
	Organisation string `json:"organisation"`
	Logo         string `json:"logo"`
	LogoType     string `json:"logo_type"`
	Color        string `json:"color"`
}

// Me tells the portal's pages who uses them and how to present themselves.
type Me struct {
	Name     string   `json:"name"`
	Admin    bool     `json:"admin"`
	Settings Settings `json:"settings"`
	TimeZone string   `json:"time_zone"`
	Host     string   `json:"host"`
	Devices  []Device `json:"devices"`
	// Users are the names a case can be assigned to.
	Users     []string `json:"users"`
	KeyID     string   `json:"key_id"`
	PublicKey string   `json:"public_key"`
}

// Device is one appliance or router that is searched.
type Device struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (s *Service) zone(ctx context.Context) *time.Location {
	if st, err := s.h.Store.Settings(ctx); err == nil && st.TimeZone != "" {
		if l, err := time.LoadLocation(st.TimeZone); err == nil {
			return l
		}
	}
	return s.h.TimeZone()
}

func (s *Service) contact(ctx context.Context, user string) *Contact {
	c, err := s.h.Store.Contact(ctx, strings.ToLower(user))
	if err != nil {
		return nil
	}
	return c
}

// newID is a random identifier.
func newID() string { return strings.ToLower(rand.Text())[:20] }

func fromStore(err error, what string) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return errf(http.StatusNotFound, "ipdr.not_found", "%s was not found", what)
	case errors.Is(err, ErrConflict):
		return errf(http.StatusConflict, "ipdr.conflict", "%s was changed by someone else in the meantime; load it again", what)
	}
	return err
}

// visibleCase loads a case the actor may see; others look like missing ones.
func (s *Service) visibleCase(ctx context.Context, a Actor, id string) (*Case, error) {
	c, err := s.h.Store.Case(ctx, id)
	if err != nil {
		return nil, fromStore(err, "the case")
	}
	if !c.Visible(a.Name, a.Admin) {
		return nil, fromStore(ErrNotFound, "the case")
	}
	return c, nil
}

// purpose checks why a search is made. The case, when there is one, must be open.
func (s *Service) purpose(ctx context.Context, a Actor, p Purpose) (*Case, error) {
	if p.CaseID != "" {
		c, err := s.visibleCase(ctx, a, p.CaseID)
		if err != nil {
			return nil, err
		}
		if c.Status != CaseOpen {
			return nil, errf(http.StatusConflict, "ipdr.case_closed", "case %s is closed; reopen it to search in it", c.Number)
		}
		return c, nil
	}
	if len(strings.TrimSpace(p.Reason)) < 5 {
		return nil, errf(http.StatusBadRequest, "ipdr.purpose_required", "choose a case or write the reason for this search (5 letters or more)")
	}
	return nil, nil
}

// addEvent records something in a case's history, whatever else changes meanwhile.
func (s *Service) addEvent(ctx context.Context, id, by, kind, text, search string) error {
	for range 20 {
		c, err := s.h.Store.Case(ctx, id)
		if err != nil {
			return err
		}
		c.event(s.h.Now(), by, kind, text, search)
		if err = s.h.Store.UpdateCase(ctx, c, c.Revision); !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return ErrConflict
}

// ---- searches

func (s *Service) startSearch(ctx context.Context, c *Call) (any, error) {
	var req SearchRequest
	if err := c.body(&req); err != nil {
		return nil, err
	}
	if len(req.Requests) == 0 || len(req.Requests) > maxBatch {
		return nil, bad("1 to %d questions in one search", maxBatch)
	}
	cs, err := s.purpose(ctx, c.Actor, req.Purpose)
	if err != nil {
		return nil, err
	}
	sc, err := s.h.Scope(ctx)
	if err != nil {
		return nil, err
	}
	loc := s.zone(ctx)
	x := Search{ID: newID(), Kind: "lookup", By: c.Actor.Name, Reason: strings.TrimSpace(req.Reason), Created: s.h.Now().UnixMilli(), Status: SearchRunning, Items: len(req.Requests),
		Title: req.Requests[0].Describe(loc)}
	if n := len(req.Requests); n > 1 {
		x.Title += fmt.Sprintf(" and %d more", n-1)
	}
	if cs != nil {
		x.CaseID, x.Case = cs.ID, cs.Number
	}
	c.Detail["search"], c.Detail["questions"], c.Detail["question"] = x.ID, x.Items, x.Title
	if x.Case != "" {
		c.Detail["case"] = x.Case
	} else {
		c.Detail["reason"] = x.Reason
	}
	s.mu.Lock()
	mine := 0
	for _, j := range s.running {
		if j.snapshot().By == x.By {
			mine++
		}
	}
	s.mu.Unlock()
	if mine >= maxPerUser {
		return nil, errf(http.StatusTooManyRequests, "ipdr.busy", "you have %d searches running; wait for one to finish", mine)
	}
	if err := s.h.Store.PutSearch(ctx, &x); err != nil {
		return nil, err
	}
	bg, cancel := context.WithTimeout(s.h.Detach(ctx), searchLimit)
	j := &job{cancel: cancel, done: make(chan struct{}), s: x}
	s.mu.Lock()
	s.running[x.ID] = j
	s.mu.Unlock()
	go s.run(bg, j, sc, cs, req.Requests)
	select {
	case <-j.done:
		return s.result(ctx, x.ID)
	case <-time.After(searchAnswer):
	case <-ctx.Done():
	}
	return SearchResult{Search: j.snapshot(), Answers: []Answer{}}, nil
}

// run answers the questions of a search and stores the evidence.
func (s *Service) run(ctx context.Context, j *job, sc Scope, cs *Case, reqs []Request) {
	defer j.cancel()
	answers, err := s.answer(ctx, j, sc, reqs)
	x := j.snapshot()
	x.Finished = s.h.Now().UnixMilli()
	switch {
	case err == nil:
		x.Status = SearchDone
		e := Evidence{Format: EvidenceFormat, ID: x.ID, Host: s.h.Name(), Version: s.h.Version, By: x.By, Case: x.Case, Reason: x.Reason, Created: x.Created, Finished: x.Finished, Answers: answers}
		if cs != nil {
			e.Agency, e.Ref = cs.Agency, cs.Reference
		}
		if err := s.h.Signer.seal(&x, e); err != nil {
			x.Status, x.Error = SearchFailed, err.Error()
		}
	case errors.Is(ctx.Err(), context.Canceled):
		x.Status, x.Error = SearchCancelled, "Cancelled."
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		x.Status, x.Error = SearchFailed, "The search took longer than 25 minutes. Choose a shorter period or fewer questions."
	default:
		s.h.Logger.Error("IPDR search failed", "search", x.ID, "err", err)
		x.Status, x.Error = SearchFailed, "The records could not be read: "+err.Error()
	}
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := s.h.Store.PutSearch(save, &x); err != nil {
		s.h.Logger.Error("IPDR search could not be stored", "search", x.ID, "err", err)
	}
	if x.CaseID != "" {
		text := x.Title
		if x.Status != SearchDone {
			text += " (" + x.Status + ")"
		}
		if err := s.addEvent(save, x.CaseID, x.By, "search", text, x.ID); err != nil {
			s.h.Logger.Error("IPDR case history", "case", x.Case, "err", err)
		}
	}
	j.mu.Lock()
	j.s = x
	j.mu.Unlock()
	s.mu.Lock()
	delete(s.running, x.ID)
	s.mu.Unlock()
	close(j.done)
}

func (s *Service) answer(ctx context.Context, j *job, sc Scope, reqs []Request) ([]Answer, error) {
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	out := make([]Answer, 0, len(reqs))
	for _, r := range reqs {
		a, err := s.h.Engine.Lookup(ctx, sc, r)
		var e *Error
		if errors.As(err, &e) {
			// One unusable line does not stop a request with fifty others.
			a, err = &Answer{Request: r, Status: StatusRejected, Candidates: []Candidate{}, Notes: []string{"Not searched: " + e.Detail + "."}, Searched: []string{}}, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
		j.mu.Lock()
		j.s.Done++
		if a.Status == StatusMatch || a.Status == StatusSeveral || a.Status == StatusAddress {
			j.s.Found++
		}
		j.mu.Unlock()
	}
	return out, nil
}

// visibleSearch loads a search the actor may see: their own, one of a case they see, or any for
// an administrator.
func (s *Service) visibleSearch(ctx context.Context, a Actor, id string) (*Search, error) {
	x, err := s.h.Store.Search(ctx, id)
	if err != nil {
		return nil, fromStore(err, "the search")
	}
	if a.Admin || x.By == a.Name {
		return x, nil
	}
	if x.CaseID != "" {
		if _, err := s.visibleCase(ctx, a, x.CaseID); err == nil {
			return x, nil
		}
	}
	return nil, fromStore(ErrNotFound, "the search")
}

func (s *Service) result(ctx context.Context, id string) (any, error) {
	x, err := s.h.Store.Search(ctx, id)
	if err != nil {
		return nil, fromStore(err, "the search")
	}
	s.mu.Lock()
	j := s.running[id]
	s.mu.Unlock()
	if j != nil {
		x2 := j.snapshot()
		x2.Evidence = nil
		return SearchResult{Search: x2, Answers: []Answer{}}, nil
	}
	r := SearchResult{Answers: []Answer{}}
	if len(x.Evidence) > 0 {
		e, err := x.evidence()
		if err != nil {
			return nil, err
		}
		r.Answers = e.Answers
	}
	x.Evidence = nil
	r.Search = *x
	return r, nil
}

func (s *Service) searchFile(ctx context.Context, c *Call) (any, error) {
	x, err := s.visibleSearch(ctx, c.Actor, c.HTTP.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if x.Status != SearchDone || len(x.Evidence) == 0 {
		return nil, errf(http.StatusConflict, "ipdr.no_evidence", "this search has no result to download")
	}
	e, err := x.evidence()
	if err != nil {
		return nil, err
	}
	st, err := s.h.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	loc, now := s.zone(ctx), s.h.Now()
	pdf := File{Name: "ipdr-" + x.ID + ".pdf", Type: "application/pdf"}
	var f File
	kind := c.HTTP.PathValue("format")
	switch kind {
	case "pdf":
		pdf.Data = searchPDF(x, e, st, loc, now)
		f = pdf
	case "csv":
		f = searchCSV(x, e, loc)
	case "json":
		f, err = signedFile(x, s.h.Signer.PublicKey())
	case "zip":
		pdf.Data = searchPDF(x, e, st, loc, now)
		var js File
		if js, err = signedFile(x, s.h.Signer.PublicKey()); err == nil {
			f, err = zipFiles("ipdr-"+x.ID+".zip", []File{pdf, searchCSV(x, e, loc), js})
		}
	default:
		return nil, bad("format %q is not pdf, csv, json or zip", kind)
	}
	if err != nil {
		return nil, err
	}
	c.Detail["search"], c.Detail["format"] = x.ID, kind
	if x.CaseID != "" {
		if err := s.addEvent(ctx, x.CaseID, c.Actor.Name, "download", "Downloaded the "+strings.ToUpper(kind)+" of: "+x.Title, x.ID); err != nil {
			return nil, err
		}
	}
	return &f, nil
}

// view records that someone opened a subscriber's records, once in ten minutes.
func (s *Service) view(ctx context.Context, c *Call, title string) error {
	p := Purpose{CaseID: c.q("case_id"), Reason: c.q("reason")}
	cs, err := s.purpose(ctx, c.Actor, p)
	if err != nil {
		return err
	}
	now := s.h.Now()
	key := fmt.Sprintf("%s/%s/%s/%s/%s", s.h.Realm(ctx), c.Actor.Name, p.CaseID, p.Reason, title)
	s.mu.Lock()
	for k, t := range s.viewed {
		if now.Sub(t) > 10*time.Minute {
			delete(s.viewed, k)
		}
	}
	_, seen := s.viewed[key]
	s.viewed[key] = now
	s.mu.Unlock()
	c.Detail["question"] = title
	if seen {
		return nil
	}
	x := Search{ID: newID(), Kind: "view", By: c.Actor.Name, Reason: p.Reason, Created: now.UnixMilli(), Finished: now.UnixMilli(), Status: SearchDone, Title: title, Items: 1, Done: 1}
	if cs != nil {
		x.CaseID, x.Case = cs.ID, cs.Number
	}
	if err := s.h.Store.PutSearch(ctx, &x); err != nil {
		return err
	}
	if cs != nil {
		return s.addEvent(ctx, cs.ID, c.Actor.Name, "search", title, x.ID)
	}
	return nil
}

// ---- cases

func (f *CaseFields) clean() error {
	f.Title = strings.TrimSpace(f.Title)
	if f.Title == "" {
		return bad("the title is missing")
	}
	for n, v := range map[string]struct {
		s   string
		max int
	}{"title": {f.Title, 200}, "agency": {f.Agency, 200}, "reference": {f.Reference, 200}, "officer": {f.Officer, 200}, "contact": {f.Contact, 200}, "legal basis": {f.LegalBasis, 500}, "request": {f.Request, 100000}} {
		if len(v.s) > v.max {
			return bad("the %s is longer than %d bytes", n, v.max)
		}
	}
	if f.Received < 0 || f.Due < 0 {
		return bad("a date is negative")
	}
	return nil
}

func (s *Service) checkUsers(ctx context.Context, names []string) error {
	if len(names) > 50 {
		return bad("more than 50 assignees")
	}
	if s.h.Users == nil {
		return nil
	}
	known, err := s.h.Users(ctx)
	if err != nil {
		return err
	}
	for _, n := range names {
		if !slices.Contains(known, n) {
			return bad("%q is not a user with access to IPDR", n)
		}
	}
	return nil
}

func (s *Service) createCase(ctx context.Context, c *Call) (any, error) {
	var f CaseFields
	if err := c.body(&f); err != nil {
		return nil, err
	}
	if err := f.clean(); err != nil {
		return nil, err
	}
	now := s.h.Now()
	if f.Received == 0 {
		f.Received = now.UnixMilli()
	}
	cs := &Case{ID: newID(), CaseFields: f, Status: CaseOpen, Owner: c.Actor.Name, Assignees: []string{}, Created: now.UnixMilli()}
	cs.event(now, c.Actor.Name, "created", "", "")
	if err := s.h.Store.CreateCase(ctx, cs); err != nil {
		return nil, err
	}
	c.Detail["case"] = cs.Number
	return CaseView{*cs, []Search{}}, nil
}

func (s *Service) updateCase(ctx context.Context, c *Call) (any, error) {
	var u CaseUpdate
	if err := c.body(&u); err != nil {
		return nil, err
	}
	cs, err := s.visibleCase(ctx, c.Actor, c.HTTP.PathValue("id"))
	if err != nil {
		return nil, err
	}
	c.Detail["case"] = cs.Number
	if cs.Status == CaseClosed && u.Status != CaseOpen {
		return nil, errf(http.StatusConflict, "ipdr.case_closed", "case %s is closed; reopen it to change it", cs.Number)
	}
	now, by := s.h.Now(), c.Actor.Name
	if u.CaseFields != nil {
		if err := u.clean(); err != nil {
			return nil, err
		}
		if changed := cs.diff(*u.CaseFields); len(changed) > 0 {
			if u.Due != cs.Due {
				cs.Reminded = ""
			}
			cs.CaseFields = *u.CaseFields
			cs.event(now, by, "changed", "Changed "+strings.Join(changed, ", ")+".", "")
		}
	}
	if u.Assignees != nil {
		next := slices.Compact(slices.Sorted(slices.Values(*u.Assignees)))
		if !slices.Equal(next, cs.Assignees) {
			if err := s.checkUsers(ctx, next); err != nil {
				return nil, err
			}
			cs.Assignees = append([]string{}, next...)
			who := strings.Join(next, ", ")
			if who == "" {
				who = "nobody"
			}
			cs.event(now, by, "changed", "Assigned to "+who+".", "")
		}
	}
	if n := strings.TrimSpace(u.Note); n != "" {
		cs.event(now, by, "note", n, "")
	}
	switch {
	case u.Status == CaseClosed && cs.Status == CaseOpen:
		cs.Status, cs.Closed = CaseClosed, now.UnixMilli()
		cs.event(now, by, "closed", "", "")
	case u.Status == CaseOpen && cs.Status == CaseClosed:
		cs.Status, cs.Closed = CaseOpen, 0
		cs.event(now, by, "reopened", "", "")
	case u.Status != "" && u.Status != CaseOpen && u.Status != CaseClosed:
		return nil, bad("status %q is not open or closed", u.Status)
	}
	if err := s.h.Store.UpdateCase(ctx, cs, u.Revision); err != nil {
		return nil, fromStore(err, "the case")
	}
	return s.caseView(ctx, cs)
}

// diff names the fields that differ.
func (c *Case) diff(f CaseFields) []string {
	var out []string
	o := c.CaseFields
	for _, d := range []struct {
		name string
		same bool
	}{{"title", o.Title == f.Title}, {"agency", o.Agency == f.Agency}, {"reference", o.Reference == f.Reference}, {"officer", o.Officer == f.Officer}, {"contact", o.Contact == f.Contact},
		{"legal basis", o.LegalBasis == f.LegalBasis}, {"date received", o.Received == f.Received}, {"due date", o.Due == f.Due}, {"request text", o.Request == f.Request}} {
		if !d.same {
			out = append(out, d.name)
		}
	}
	return out
}

func (s *Service) caseView(ctx context.Context, cs *Case) (any, error) {
	xs, err := s.h.Store.Searches(ctx, SearchFilter{CaseID: cs.ID, Limit: 500})
	if err != nil {
		return nil, err
	}
	return CaseView{*cs, xs}, nil
}

// ---- settings

var reColor = regexp.MustCompile(`^(#[0-9a-fA-F]{6})?$`)

func checkSettings(v *Settings) error {
	if v.TimeZone != "" {
		if _, err := time.LoadLocation(v.TimeZone); err != nil || v.TimeZone == "Local" {
			return bad("%q is not a time zone (like Asia/Karachi)", v.TimeZone)
		}
	}
	if !reColor.MatchString(v.Color) {
		return bad("colour %q is not #rrggbb", v.Color)
	}
	if v.RemindHours < 0 || v.RemindHours > 720 {
		return bad("the reminder is 0 to 720 hours ahead")
	}
	if len(v.Organisation) > 120 || len(v.Address) > 400 || len(v.Contact) > 200 || len(v.Statement) > 2000 {
		return bad("a text is too long")
	}
	v.LogoType = ""
	if v.Logo != "" {
		b, err := base64.StdEncoding.DecodeString(v.Logo)
		if err != nil || len(b) > 300<<10 {
			return bad("the logo must be a PNG or JPEG image of at most 300 KB")
		}
		c, kind, err := image.DecodeConfig(bytes.NewReader(b))
		if err != nil || (kind != "png" && kind != "jpeg") || c.Width*c.Height > 4<<20 {
			return bad("the logo must be a PNG or JPEG image of at most 4 million pixels")
		}
		v.LogoType = "image/" + kind
	}
	return nil
}

// ---- reminders

// Reminder is a case that is due soon or overdue.
type Reminder struct {
	Case Case
	Text string
}

// Reminders returns the cases whose due date needs a mail now, and marks them as reminded: once
// ahead of the date and once when it has passed.
func (s *Service) Reminders(ctx context.Context) ([]Reminder, error) {
	cases, err := s.h.Store.Cases(ctx, CaseFilter{Status: CaseOpen})
	if err != nil {
		return nil, err
	}
	st, err := s.h.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	ahead := 24 * time.Hour
	if st.RemindHours > 0 {
		ahead = time.Duration(st.RemindHours) * time.Hour
	}
	now, loc := s.h.Now(), s.zone(ctx)
	var out []Reminder
	for _, c := range cases {
		if c.Due == 0 {
			continue
		}
		stage, text := "", ""
		switch due := time.UnixMilli(c.Due); {
		case now.After(due):
			stage, text = "overdue", fmt.Sprintf("IPDR case %s was due at %s", c.Number, when(c.Due, loc))
		case now.Add(ahead).After(due):
			stage, text = "due", fmt.Sprintf("IPDR case %s is due at %s", c.Number, when(c.Due, loc))
		}
		if stage == "" || c.Reminded == stage {
			continue
		}
		full, err := s.h.Store.Case(ctx, c.ID)
		if err != nil {
			return out, err
		}
		full.Reminded = stage
		if err := s.h.Store.UpdateCase(ctx, full, full.Revision); errors.Is(err, ErrConflict) {
			continue // the next round
		} else if err != nil {
			return out, err
		}
		out = append(out, Reminder{*full, text}) // no title: mail is not the place for case details
	}
	return out, nil
}
