package ipdr

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/openapi"
)

func str() map[string]any     { return map[string]any{"type": "string"} }
func integer() map[string]any { return map[string]any{"type": "integer"} }

func path(name, desc string) openapi.Param {
	return openapi.Param{Name: name, In: "path", Description: desc, Required: true, Schema: str()}
}

func query(name, desc string, schema map[string]any) openapi.Param {
	return openapi.Param{Name: name, In: "query", Description: desc, Schema: schema}
}

var purposeParams = []openapi.Param{
	query("case_id", "The case this is looked up for", str()),
	query("reason", "Why, when there is no case", str()),
}

// Ops are the operations; the host mounts each at /api/v1/ipdr + Path.
func (s *Service) Ops() []Op {
	slow := 90 * time.Second
	return []Op{
		{Method: "GET", Path: "/branding", ID: "ipdr.branding", Summary: "The operator's name and logo, for the portal's sign-in page", Public: true, Response: Branding{},
			Handle: func(ctx context.Context, _ *Call) (any, error) {
				st, err := s.h.Store.Settings(ctx)
				return Branding{st.Organisation, st.Logo, st.LogoType, st.Color}, err
			}},
		{Method: "GET", Path: "/me", ID: "ipdr.me", Summary: "The caller, the portal's settings and what it searches", Response: Me{}, Handle: s.me},
		{Method: "GET", Path: "/overview", ID: "ipdr.overview", Summary: "The portal's first page", Response: Overview{}, Timeout: slow, Handle: s.overview},
		{Method: "GET", Path: "/capacity", ID: "ipdr.capacity", Summary: "How full the NAT was in the last 24 hours", Response: Capacity{}, Timeout: slow,
			Handle: func(ctx context.Context, _ *Call) (any, error) {
				sc, err := s.h.Scope(ctx)
				if err != nil {
					return nil, err
				}
				return s.h.Engine.Capacity(ctx, sc)
			}},

		{Method: "POST", Path: "/parse", ID: "ipdr.parse", Summary: "Read the questions in the text of a request",
			Description: "Understands agencies' tables (date, time, address, port), plain lines, tcpdump and NetFlow lines, ACNS copyright notices and key: value abuse reports. Nothing is stored.",
			Request:     ParseRequest{}, Response: Parsed{}, MaxBody: 1 << 20, Handle: s.parse},
		{Method: "POST", Path: "/searches", ID: "ipdr.search", Summary: "Search for subscribers, their logins or a server's visitors", Audit: true,
			Description: "Every search needs a case or a reason, and is stored with its signed answer. A search that takes longer than a few seconds answers with status running; read it again with GET /searches/{id}.",
			Request:     SearchRequest{}, Response: SearchResult{}, MaxBody: 1 << 20, Timeout: 30 * time.Second, Handle: s.startSearch},
		{Method: "GET", Path: "/searches", ID: "ipdr.searches", Summary: "Searches made, newest first", Response: []Search{},
			Params: []openapi.Param{query("before", "Only older ones (unix ms)", integer()), query("limit", "At most this many (default 100, at most 500)", integer()), query("by", "Only this user's (administrators)", str())}, Handle: s.searches},
		{Method: "GET", Path: "/searches/{id}", ID: "ipdr.search_get", Summary: "One search and its answers", Response: SearchResult{}, Params: []openapi.Param{path("id", "Search")},
			Handle: func(ctx context.Context, c *Call) (any, error) {
				if _, err := s.visibleSearch(ctx, c.Actor, c.HTTP.PathValue("id")); err != nil {
					return nil, err
				}
				return s.result(ctx, c.HTTP.PathValue("id"))
			}},
		{Method: "POST", Path: "/searches/{id}/cancel", ID: "ipdr.search_cancel", Summary: "Stop a running search", Audit: true, Response: SearchResult{}, Params: []openapi.Param{path("id", "Search")}, Handle: s.cancel},
		{Method: "GET", Path: "/searches/{id}/files/{format}", ID: "ipdr.search_download", Summary: "A search's report (pdf), table (csv), signed evidence (json) or all three (zip)", Audit: true, File: true,
			Params: []openapi.Param{path("id", "Search"), {Name: "format", In: "path", Required: true, Schema: map[string]any{"type": "string", "enum": []string{"pdf", "csv", "json", "zip"}}}}, Handle: s.searchFile},
		{Method: "POST", Path: "/verify", ID: "ipdr.verify", Summary: "Check whether an evidence file is genuine", Request: Signed{}, Response: Verdict{}, MaxBody: 64 << 20, Handle: s.verify},

		{Method: "GET", Path: "/cases", ID: "ipdr.cases", Summary: "Cases the caller sees, newest first", Response: []Case{},
			Params: []openapi.Param{query("status", "open or closed", map[string]any{"type": "string", "enum": []string{"open", "closed"}}), query("q", "Text in the number, title, agency, reference or people", str())}, Handle: s.cases},
		{Method: "POST", Path: "/cases", ID: "ipdr.case_create", Summary: "Open a case", Audit: true, Request: CaseFields{}, Response: CaseView{}, MaxBody: 1 << 20, Handle: s.createCase},
		{Method: "GET", Path: "/cases/{id}", ID: "ipdr.case_get", Summary: "One case with its history and searches", Response: CaseView{}, Params: []openapi.Param{path("id", "Case")},
			Handle: func(ctx context.Context, c *Call) (any, error) {
				cs, err := s.visibleCase(ctx, c.Actor, c.HTTP.PathValue("id"))
				if err != nil {
					return nil, err
				}
				return s.caseView(ctx, cs)
			}},
		{Method: "PATCH", Path: "/cases/{id}", ID: "ipdr.case_update", Summary: "Change, assign, close or reopen a case", Audit: true, Request: CaseUpdate{}, Response: CaseView{}, MaxBody: 1 << 20, Params: []openapi.Param{path("id", "Case")}, Handle: s.updateCase},
		{Method: "POST", Path: "/cases/{id}/notes", ID: "ipdr.case_note", Summary: "Add a note to a case", Audit: true, Request: NoteRequest{}, Response: CaseView{}, Params: []openapi.Param{path("id", "Case")}, Handle: s.note},
		{Method: "GET", Path: "/cases/{id}/report", ID: "ipdr.case_report", Summary: "The case as PDF: facts, searches and history", Audit: true, File: true, Params: []openapi.Param{path("id", "Case")}, Handle: s.caseReport},

		{Method: "GET", Path: "/subscribers", ID: "ipdr.subscribers", Summary: "Find subscribers by name, customer, address or MAC; without q, those online", Response: []Found{}, Audit: true, Timeout: slow,
			Params: append([]openapi.Param{query("q", "Name, customer, address or MAC", str())}, purposeParams...), Handle: s.find},
		{Method: "GET", Path: "/subscriber", ID: "ipdr.subscriber", Summary: "One subscriber: logins, public addresses, destinations", Response: Subscriber{}, Audit: true, Timeout: slow,
			Params: append([]openapi.Param{{Name: "user", In: "query", Required: true, Schema: str()}, query("from", "Unix ms", integer()), query("to", "Unix ms", integer())}, purposeParams...), Handle: s.subscriber},
		{Method: "GET", Path: "/connections", ID: "ipdr.connections", Summary: "A subscriber's or an address's connections, newest first", Response: []Connection{}, Audit: true, Timeout: slow,
			Params: append([]openapi.Param{query("user", "Subscriber", str()), query("address", "Inside address", str()), query("dst", "Server", str()), query("dst_port", "Server port", integer()),
				query("from", "Unix ms", integer()), query("to", "Unix ms", integer()), query("before", "Only older ones (unix ms)", integer()), query("limit", "Default 200, at most 1000", integer())}, purposeParams...), Handle: s.connections},

		{Method: "GET", Path: "/contacts", ID: "ipdr.contacts", Summary: "Customers by subscriber name", Response: map[string]Contact{}, Admin: true,
			Handle: func(ctx context.Context, _ *Call) (any, error) { return s.h.Store.Contacts(ctx) }},
		{Method: "POST", Path: "/contacts", ID: "ipdr.contacts_import", Summary: "Add, replace or (with null) remove customers", Request: ContactImport{}, Admin: true, Audit: true, MaxBody: 32 << 20, Handle: s.importContacts},
		{Method: "GET", Path: "/archive", ID: "ipdr.archive", Summary: "All cases, searches, customers and settings as a ZIP (the portal's backup)", Admin: true, Audit: true, File: true, Timeout: 10 * time.Minute, Handle: s.export},
		{Method: "POST", Path: "/archive", ID: "ipdr.archive_import", Summary: "Add the records of an archive that are not here yet", Description: "The body is the ZIP. Nothing that exists is overwritten.",
			Admin: true, Audit: true, Response: ArchiveResult{}, MaxBody: maxArchive, Timeout: 10 * time.Minute, Handle: s.restore},
		{Method: "GET", Path: "/settings", ID: "ipdr.settings", Summary: "The portal's name, logo, time zone and report text", Response: Settings{}, Admin: true,
			Handle: func(ctx context.Context, _ *Call) (any, error) { return s.h.Store.Settings(ctx) }},
		{Method: "PUT", Path: "/settings", ID: "ipdr.settings_update", Summary: "Change the portal's settings", Request: Settings{}, Response: Settings{}, Admin: true, Audit: true, MaxBody: 1 << 20,
			Handle: func(ctx context.Context, c *Call) (any, error) {
				var v Settings
				if err := c.body(&v); err != nil {
					return nil, err
				}
				if err := checkSettings(&v); err != nil {
					return nil, err
				}
				return v, s.h.Store.PutSettings(ctx, v)
			}},
	}
}

// FileResponse documents the answer of a File operation in OpenAPI.
func FileResponse() map[string]any {
	content := map[string]any{}
	for _, t := range []string{"application/pdf", "text/csv", "application/json", "application/zip"} {
		content[t] = map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}
	}
	return map[string]any{"description": "The file", "content": content}
}

func (s *Service) me(ctx context.Context, c *Call) (any, error) {
	st, err := s.h.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	sc, err := s.h.Scope(ctx)
	if err != nil {
		return nil, err
	}
	m := Me{Name: c.Actor.Name, Admin: c.Actor.Admin, Settings: st, TimeZone: s.zone(ctx).String(), Host: s.h.Name(), Devices: []Device{}, Users: []string{}, KeyID: s.h.Signer.KeyID(), PublicKey: s.h.Signer.PublicKey()}
	for _, d := range sc.Devices {
		m.Devices = append(m.Devices, Device{d, sc.name(d)})
	}
	if s.h.Users != nil {
		if m.Users, err = s.h.Users(ctx); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (s *Service) overview(ctx context.Context, c *Call) (any, error) {
	sc, err := s.h.Scope(ctx)
	if err != nil {
		return nil, err
	}
	o, err := s.h.Engine.Overview(ctx, sc)
	if err != nil {
		return nil, err
	}
	user := c.Actor.Name
	if c.Actor.Admin {
		user = ""
	}
	cases, err := s.h.Store.Cases(ctx, CaseFilter{User: user, Status: CaseOpen})
	if err != nil {
		return nil, err
	}
	now := s.h.Now()
	o.OpenCases = len(cases)
	var due []Attention
	for _, x := range cases {
		switch {
		case x.Due == 0:
		case x.Due < now.UnixMilli():
			o.OverdueCases++
			due = append(due, Attention{"critical", "Case " + x.Number + " (" + x.Title + ") is overdue.", "case/" + x.ID})
		case x.Due < now.Add(48*time.Hour).UnixMilli():
			due = append(due, Attention{"warning", "Case " + x.Number + " (" + x.Title + ") is due within two days.", "case/" + x.ID})
		}
	}
	o.Attention = append(due, o.Attention...)
	xs, err := s.h.Store.Searches(ctx, SearchFilter{By: user, Limit: 5000})
	if err != nil {
		return nil, err
	}
	month := now.Add(-30 * 24 * time.Hour).UnixMilli()
	for _, x := range xs {
		switch {
		case x.Created >= month:
			o.Searches30d++
		case x.Created >= now.Add(-60*24*time.Hour).UnixMilli():
			o.SearchesPrior++
		}
	}
	o.RecentSearches = cut(xs, 8)
	if s.h.Attention != nil && c.Actor.Admin {
		o.Attention = append(o.Attention, s.h.Attention(ctx)...)
	}
	return o, nil
}

func (s *Service) parse(ctx context.Context, c *Call) (any, error) {
	var r ParseRequest
	if err := c.body(&r); err != nil {
		return nil, err
	}
	loc := s.zone(ctx)
	if r.TimeZone != "" {
		l, err := time.LoadLocation(r.TimeZone)
		if err != nil {
			return nil, bad("%q is not a time zone (like Asia/Karachi)", r.TimeZone)
		}
		loc = l
	}
	return Parse(r.Text, loc)
}

func (s *Service) searches(ctx context.Context, c *Call) (any, error) {
	before, err := c.num("before")
	if err != nil {
		return nil, err
	}
	limit, err := c.num("limit")
	if err != nil {
		return nil, err
	}
	if limit == 0 || limit > 500 {
		limit = 100
	}
	by := c.Actor.Name
	if c.Actor.Admin {
		by = c.q("by")
	}
	return s.h.Store.Searches(ctx, SearchFilter{By: by, Before: before, Limit: int(limit)})
}

func (s *Service) cancel(ctx context.Context, c *Call) (any, error) {
	id := c.HTTP.PathValue("id")
	if _, err := s.visibleSearch(ctx, c.Actor, id); err != nil {
		return nil, err
	}
	s.mu.Lock()
	j := s.running[id]
	s.mu.Unlock()
	if j != nil {
		j.cancel()
		select {
		case <-j.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.result(ctx, id)
}

func (s *Service) verify(ctx context.Context, c *Call) (any, error) {
	b, err := io.ReadAll(c.HTTP.Body)
	if err != nil {
		return nil, errf(http.StatusRequestEntityTooLarge, "ipdr.too_large", "the file is too large")
	}
	v := s.h.Signer.Verify(b)
	if v.Valid {
		if x, err := s.h.Store.Search(ctx, v.ID); err == nil {
			v.Known = x.SHA256 == v.SHA256
		}
	}
	return v, nil
}

func (s *Service) cases(ctx context.Context, c *Call) (any, error) {
	f := CaseFilter{User: c.Actor.Name, Status: c.q("status"), Q: c.q("q"), Limit: 1000}
	if c.Actor.Admin {
		f.User = ""
	}
	out, err := s.h.Store.Cases(ctx, f)
	for i := range out {
		out[i].Events = []Event{}
		out[i].Request = ""
	}
	return out, err
}

func (s *Service) note(ctx context.Context, c *Call) (any, error) {
	var r NoteRequest
	if err := c.body(&r); err != nil {
		return nil, err
	}
	r.Text = strings.TrimSpace(r.Text)
	if r.Text == "" || len(r.Text) > 5000 {
		return nil, bad("a note has 1 to 5000 characters")
	}
	cs, err := s.visibleCase(ctx, c.Actor, c.HTTP.PathValue("id"))
	if err != nil {
		return nil, err
	}
	c.Detail["case"] = cs.Number
	if cs.Status == CaseClosed {
		return nil, errf(http.StatusConflict, "ipdr.case_closed", "case %s is closed; reopen it to change it", cs.Number)
	}
	if err := s.addEvent(ctx, cs.ID, c.Actor.Name, "note", r.Text, ""); err != nil {
		return nil, fromStore(err, "the case")
	}
	if cs, err = s.h.Store.Case(ctx, cs.ID); err != nil {
		return nil, err
	}
	return s.caseView(ctx, cs)
}

func (s *Service) caseReport(ctx context.Context, c *Call) (any, error) {
	cs, err := s.visibleCase(ctx, c.Actor, c.HTTP.PathValue("id"))
	if err != nil {
		return nil, err
	}
	xs, err := s.h.Store.Searches(ctx, SearchFilter{CaseID: cs.ID, Limit: 2000})
	if err != nil {
		return nil, err
	}
	st, err := s.h.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	c.Detail["case"] = cs.Number
	return &File{Name: "ipdr-case-" + cs.Number + ".pdf", Type: "application/pdf", Data: casePDF(cs, xs, st, s.zone(ctx), s.h.Now())}, nil
}

func (s *Service) find(ctx context.Context, c *Call) (any, error) {
	q := c.q("q")
	title := "Found subscribers: " + q
	if q == "" {
		title = "Listed the subscribers online"
	}
	if err := s.view(ctx, c, title); err != nil {
		return nil, err
	}
	sc, err := s.h.Scope(ctx)
	if err != nil {
		return nil, err
	}
	// A customer's name, phone or number leads to the subscriber names it belongs to.
	var names []string
	if q != "" {
		if names, err = s.h.Store.FindContacts(ctx, q); err != nil {
			return nil, err
		}
	}
	return s.h.Engine.Find(ctx, sc, q, names)
}

func (s *Service) subscriber(ctx context.Context, c *Call) (any, error) {
	from, err := c.num("from")
	if err != nil {
		return nil, err
	}
	to, err := c.num("to")
	if err != nil {
		return nil, err
	}
	if c.q("user") == "" {
		return nil, bad("the user name is missing")
	}
	if err := s.view(ctx, c, "Opened the records of subscriber "+c.q("user")); err != nil {
		return nil, err
	}
	sc, err := s.h.Scope(ctx)
	if err != nil {
		return nil, err
	}
	return s.h.Engine.SubscriberPage(ctx, sc, c.q("user"), from, to)
}

func (s *Service) connections(ctx context.Context, c *Call) (any, error) {
	f := ConnFilter{User: c.q("user"), Address: c.q("address"), Dst: c.q("dst")}
	var n [5]int64
	for i, k := range []string{"from", "to", "before", "limit", "dst_port"} {
		v, err := c.num(k)
		if err != nil {
			return nil, err
		}
		n[i] = v
	}
	if n[4] > 65535 {
		return nil, bad("port %d", n[4])
	}
	f.From, f.To, f.Before, f.Limit, f.DstPort = n[0], n[1], n[2], int(min(n[3], 1000)), uint16(n[4])
	if f.User == "" && f.Address == "" && f.Dst == "" {
		return nil, bad("give a subscriber, an address or a server")
	}
	title := "Listed connections of " + strings.TrimSpace(f.User+" "+f.Address)
	if f.Dst != "" {
		title += " to " + f.Dst
	}
	if err := s.view(ctx, c, title); err != nil {
		return nil, err
	}
	sc, err := s.h.Scope(ctx)
	if err != nil {
		return nil, err
	}
	return s.h.Engine.Connections(ctx, sc, f)
}

func (s *Service) importContacts(ctx context.Context, c *Call) (any, error) {
	var r ContactImport
	if err := c.body(&r); err != nil {
		return nil, err
	}
	if len(r.Contacts) > 200000 {
		return nil, bad("more than 200000 customers")
	}
	in := make(map[string]*Contact, len(r.Contacts))
	for k, v := range r.Contacts {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" || len(k) > 128 {
			return nil, bad("subscriber name %q", k)
		}
		if v != nil && len(v.Name)+len(v.Phone)+len(v.Email)+len(v.Address)+len(v.ID)+len(v.Note) > 4000 {
			return nil, bad("the details of %q are too long", k)
		}
		in[k] = v
	}
	c.Detail["contacts"] = len(in)
	return nil, s.h.Store.PutContacts(ctx, in)
}
