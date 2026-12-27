// Package ldapdir looks users up in an LDAP or Active Directory directory (ADR-0152): the groups
// of logged-in users, kept in a cache that lookups in the background fill, and password checks
// for the captive portal and the OpenVPN server.
package ldapdir

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/gencore/ngfw/pkg/appconfig"
)

var (
	// ErrNotFound is a user the directory does not have (or has twice).
	ErrNotFound = errors.New("user not found in the directory")
	// ErrCredentials is a wrong password.
	ErrCredentials = errors.New("wrong user name or password")
	// ErrUnavailable is no server that answered, or a service account the servers refuse.
	ErrUnavailable = errors.New("directory not available")
)

// Limits (ADR-0152 §4).
const (
	Workers       = 4
	MaxCached     = 100000
	NotFoundTTL   = 5 * time.Minute
	maxGroups     = 1000
	queueLen      = 10000
	dialTimeout   = 5 * time.Second
	opTimeout     = 10 * time.Second
	inChainOID    = "1.2.840.113556.1.4.1941" // LDAP_MATCHING_RULE_IN_CHAIN (Active Directory)
	refreshPeriod = time.Minute
)

// Result is what the directory knows of a user.
type Result struct {
	DN     string   `json:"dn"`
	Groups []string `json:"groups"`
}

// Options configure a Directory.
type Options struct {
	// Config is the running identity.ldap (nil: none).
	Config func() *appconfig.LDAP
	// Secret resolves secret:// references.
	Secret func(ref string) (string, error)
	// Active lists the users logged in now: their groups are kept fresh.
	Active func() []string
	// Changed is called (without locks held) when a user's groups changed.
	Changed func()
	Now     func() time.Time
	Logger  *slog.Logger
}

type entry struct {
	groups  []string
	found   bool
	fetched time.Time
}

// Directory is the group cache over one LDAP directory.
type Directory struct {
	o        Options
	mu       sync.Mutex
	cache    map[string]entry
	inflight map[string]bool
	queue    chan string
	key      string // the settings the cache was filled with
	lastErr  error
	lastErrT time.Time
}

// New creates a Directory; Run starts its lookups.
func New(o Options) *Directory {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Directory{o: o, cache: map[string]entry{}, inflight: map[string]bool{}, queue: make(chan string, queueLen)}
}

// settingsKey identifies the settings a cached answer came from.
func settingsKey(l *appconfig.LDAP) string {
	if l == nil {
		return ""
	}
	return fmt.Sprintf("%q|%v|%q|%q|%q|%q|%q|%q|%v", l.Servers, l.StartTLS, l.CA, l.BindDN, l.BindPassword, l.BaseDN, l.Attribute(), l.Filter(), l.Nested)
}

// config is the running settings; a change empties the cache. Caller holds mu.
func (d *Directory) config() *appconfig.LDAP {
	var l *appconfig.LDAP
	if d.o.Config != nil {
		l = d.o.Config()
	}
	if k := settingsKey(l); k != d.key {
		d.key = k
		clear(d.cache)
	}
	return l
}

// Groups returns the cached directory groups of a user without waiting: a user not cached (or
// cached too long) is queued for a lookup, whose result reaches the logins through Changed.
func (d *Directory) Groups(user string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.config()
	if l == nil {
		return nil
	}
	k := strings.ToLower(user)
	e, ok := d.cache[k]
	if !ok || d.stale(l, e) {
		d.enqueue(k)
	}
	return slices.Clone(e.groups)
}

// Cached is like Groups, and also reports whether the user is cached at all: a user the
// directory no longer has is cached with no groups.
func (d *Directory) Cached(user string) ([]string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.config()
	if l == nil {
		return nil, false
	}
	k := strings.ToLower(user)
	e, ok := d.cache[k]
	if !ok || d.stale(l, e) {
		d.enqueue(k)
	}
	return slices.Clone(e.groups), ok
}

// stale reports whether a cached answer is due for a lookup. Caller holds mu.
func (d *Directory) stale(l *appconfig.LDAP, e entry) bool {
	ttl := l.RefreshInterval()
	if !e.found {
		ttl = NotFoundTTL
	}
	return d.o.Now().Sub(e.fetched) >= ttl
}

// enqueue queues one lookup per user. Caller holds mu.
func (d *Directory) enqueue(k string) {
	if d.inflight[k] {
		return
	}
	select {
	case d.queue <- k:
		d.inflight[k] = true
	default: // full: the next Groups or refresh queues it again
	}
}

// Run looks users up until ctx ends, and keeps the groups of logged-in users fresh.
func (d *Directory) Run(ctx context.Context) {
	for range Workers {
		go d.worker(ctx)
	}
	t := time.NewTicker(refreshPeriod)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.refresh()
		}
	}
}

// refresh queues the logged-in users whose groups are stale, and forgets the others.
func (d *Directory) refresh() {
	var active []string
	if d.o.Active != nil {
		active = d.o.Active()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.config()
	if l == nil {
		return
	}
	keep := map[string]bool{}
	for _, u := range active {
		k := strings.ToLower(u)
		keep[k] = true
		if e, ok := d.cache[k]; !ok || d.stale(l, e) {
			d.enqueue(k)
		}
	}
	for k, e := range d.cache {
		if !keep[k] && d.stale(l, e) {
			delete(d.cache, k)
		}
	}
}

func (d *Directory) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case k := <-d.queue:
			d.lookupOne(ctx, k)
		}
	}
}

// lookupOne refreshes one user's cache entry.
func (d *Directory) lookupOne(ctx context.Context, k string) {
	d.mu.Lock()
	l := d.config()
	key := d.key
	d.mu.Unlock()
	var (
		r   Result
		err error
	)
	if l != nil {
		r, err = Lookup(ctx, l, d.o.Secret, k)
	}
	d.mu.Lock()
	delete(d.inflight, k)
	if l == nil || key != d.key {
		d.mu.Unlock()
		return
	}
	prev, had := d.cache[k]
	switch {
	case err == nil:
		d.store(k, entry{groups: r.Groups, found: true, fetched: d.o.Now()})
	case errors.Is(err, ErrNotFound):
		d.store(k, entry{fetched: d.o.Now()})
	default:
		// Unreachable: the last known groups stay, and the lookup is retried at the next
		// refresh (ADR-0152 §4).
		d.lastErr, d.lastErrT = err, d.o.Now()
		if had {
			prev.fetched = d.o.Now()
			d.cache[k] = prev
		}
		d.mu.Unlock()
		d.o.Logger.Warn("directory lookup failed", "user", k, "err", err)
		return
	}
	if err == nil || errors.Is(err, ErrNotFound) {
		d.lastErr = nil
	}
	changed := !slices.Equal(prev.groups, d.cache[k].groups)
	d.mu.Unlock()
	if changed && d.o.Changed != nil {
		d.o.Changed()
	}
}

// store caches an answer, within MaxCached. Caller holds mu.
func (d *Directory) store(k string, e entry) {
	if _, ok := d.cache[k]; !ok && len(d.cache) >= MaxCached {
		return
	}
	d.cache[k] = e
}

// Authenticate checks a user's password by binding as them, and returns their groups (the
// cache is updated with them).
func (d *Directory) Authenticate(ctx context.Context, user, password string) (Result, error) {
	d.mu.Lock()
	l := d.config()
	d.mu.Unlock()
	if l == nil {
		return Result{}, ErrUnavailable
	}
	r, err := Authenticate(ctx, l, d.o.Secret, user, password)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			d.mu.Lock()
			d.lastErr, d.lastErrT = err, d.o.Now()
			d.mu.Unlock()
		}
		return r, err
	}
	d.mu.Lock()
	k := strings.ToLower(user)
	changed := !slices.Equal(d.cache[k].groups, r.Groups)
	d.store(k, entry{groups: r.Groups, found: true, fetched: d.o.Now()})
	d.mu.Unlock()
	if changed && d.o.Changed != nil {
		d.o.Changed()
	}
	return r, nil
}

// Status is the directory's state for the API (identity logins).
type Status struct {
	Cached int `json:"cached" jsonschema:"description=Users whose groups are cached"`
	// Error is the last lookup's failure to reach the directory, while it lasts; logins keep
	// their last known groups meanwhile.
	Error string    `json:"error,omitempty"`
	Since time.Time `json:"error_since,omitzero"`
}

// Status reports the cache and the last failure to reach the directory (nil: no directory).
// A directory that cannot be reached is not a readiness failure of the appliance.
func (d *Directory) Status() *Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.config() == nil {
		return nil
	}
	st := &Status{Cached: len(d.cache)}
	if d.lastErr != nil {
		st.Error, st.Since = d.lastErr.Error(), d.lastErrT.UTC()
	}
	return st
}

// Names splits a login name into the short name (no DOMAIN\ prefix, no @realm) and the full
// one (with the realm).
func Names(user string) (short, full string) {
	if i := strings.LastIndexByte(user, '\\'); i >= 0 {
		user = user[i+1:]
	}
	full = user
	if i := strings.IndexByte(user, '@'); i > 0 {
		return user[:i], full
	}
	return user, full
}

// userFilter is the search for a login name.
func userFilter(l *appconfig.LDAP, user string) string {
	short, full := Names(user)
	attr := l.Attribute()
	match := "(" + attr + "=" + ldap.EscapeFilter(short) + ")"
	if full != short {
		match = "(|" + match + "(" + attr + "=" + ldap.EscapeFilter(full) + ")(userPrincipalName=" + ldap.EscapeFilter(full) + "))"
	}
	return "(&" + l.Filter() + match + ")"
}

// groupName is the CN of a group DN ("" when it has none).
func groupName(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil || len(p.RDNs) == 0 {
		return ""
	}
	for _, a := range p.RDNs[0].Attributes {
		if strings.EqualFold(a.Type, "cn") {
			return a.Value
		}
	}
	return ""
}

// tidy sorts names, drops empty ones and duplicates (case-insensitively), and bounds them.
func tidy(names []string) []string {
	var out []string
	for _, n := range names {
		if n != "" && !slices.ContainsFunc(out, func(x string) bool { return strings.EqualFold(x, n) }) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	if len(out) > maxGroups {
		out = out[:maxGroups]
	}
	return out
}

// dial connects to the first server that answers, over TLS, and binds the service account.
func dial(ctx context.Context, l *appconfig.LDAP, secret func(string) (string, error)) (*ldap.Conn, error) {
	pw := ""
	if secret != nil {
		var err error
		if pw, err = secret(l.BindPassword); err != nil {
			return nil, fmt.Errorf("%w: bind password: %v", ErrUnavailable, err)
		}
	}
	if pw == "" {
		return nil, fmt.Errorf("%w: the bind password is empty", ErrUnavailable)
	}
	c, err := connect(ctx, l)
	if err != nil {
		return nil, err
	}
	if err := c.Bind(l.BindDN, pw); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("%w: service account bind: %v", ErrUnavailable, err)
	}
	return c, nil
}

// connect opens a TLS connection (ldaps:// or StartTLS) to the first server that answers.
func connect(ctx context.Context, l *appconfig.LDAP) (*ldap.Conn, error) {
	var errs []error
	for _, s := range l.Servers {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, ctx.Err())
		}
		c, err := connectOne(l, s)
		if err == nil {
			return c, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", s, err))
	}
	return nil, fmt.Errorf("%w: %v", ErrUnavailable, errors.Join(errs...))
}

func connectOne(l *appconfig.LDAP, server string) (*ldap.Conn, error) {
	u, err := url.Parse(server)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if l.CA != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(l.CA)) {
			return nil, errors.New("no certificate in ca")
		}
		tc.RootCAs = pool
	}
	switch {
	case u.Scheme == "ldaps":
	case u.Scheme == "ldap" && l.StartTLS:
	default:
		return nil, errors.New("plain LDAP is not used: ldaps:// or start_tls")
	}
	c, err := ldap.DialURL(server, ldap.DialWithDialer(&net.Dialer{Timeout: dialTimeout}), ldap.DialWithTLSConfig(tc))
	if err != nil {
		return nil, err
	}
	c.SetTimeout(opTimeout)
	if u.Scheme == "ldap" {
		if err := c.StartTLS(tc); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	return c, nil
}

// find searches one user: their DN and groups.
func find(c *ldap.Conn, l *appconfig.LDAP, user string) (Result, error) {
	sr, err := c.Search(ldap.NewSearchRequest(l.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(opTimeout/time.Second), false,
		userFilter(l, user), []string{"memberOf"}, nil))
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return Result{}, fmt.Errorf("%w: %q matches more than one entry", ErrNotFound, user)
		}
		return Result{}, fmt.Errorf("%w: search: %v", ErrUnavailable, err)
	}
	switch len(sr.Entries) {
	case 0:
		return Result{}, ErrNotFound
	case 1:
	default:
		return Result{}, fmt.Errorf("%w: %q matches more than one entry", ErrNotFound, user)
	}
	e := sr.Entries[0]
	r := Result{DN: e.DN}
	var names []string
	switch {
	case l.Nested:
		// Every group the user is in, directly or through other groups (Active Directory).
		gs, err := c.Search(ldap.NewSearchRequest(l.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, maxGroups, int(opTimeout/time.Second), false,
			"(member:"+inChainOID+":="+ldap.EscapeFilter(e.DN)+")", []string{"cn"}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return Result{}, fmt.Errorf("%w: nested groups: %v", ErrUnavailable, err)
		}
		if gs != nil {
			for _, g := range gs.Entries {
				names = append(names, g.GetAttributeValue("cn"))
			}
		}
	case len(e.GetAttributeValues("memberOf")) > 0:
		for _, dn := range e.GetAttributeValues("memberOf") {
			names = append(names, groupName(dn))
		}
	default:
		// No memberOf (OpenLDAP without the memberof overlay): the groups that list the user.
		short, _ := Names(user)
		gs, err := c.Search(ldap.NewSearchRequest(l.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, maxGroups, int(opTimeout/time.Second), false,
			"(|(member="+ldap.EscapeFilter(e.DN)+")(uniqueMember="+ldap.EscapeFilter(e.DN)+")(memberUid="+ldap.EscapeFilter(short)+"))", []string{"cn"}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return Result{}, fmt.Errorf("%w: groups: %v", ErrUnavailable, err)
		}
		if gs != nil {
			for _, g := range gs.Entries {
				names = append(names, g.GetAttributeValue("cn"))
			}
		}
	}
	r.Groups = tidy(names)
	return r, nil
}

// Lookup finds a user and their groups with the given settings (also for the API's test, with
// settings not yet committed).
func Lookup(ctx context.Context, l *appconfig.LDAP, secret func(string) (string, error), user string) (Result, error) {
	if user == "" || len(user) > 256 {
		return Result{}, ErrNotFound
	}
	c, err := dial(ctx, l, secret)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = c.Close() }()
	return find(c, l, user)
}

// Authenticate checks a password: the service account finds the user, then a second connection
// binds as their DN. An empty password is refused (it would be an unauthenticated bind, which
// servers accept).
func Authenticate(ctx context.Context, l *appconfig.LDAP, secret func(string) (string, error), user, password string) (Result, error) {
	if password == "" {
		return Result{}, ErrCredentials
	}
	r, err := Lookup(ctx, l, secret, user)
	if errors.Is(err, ErrNotFound) {
		return Result{}, ErrCredentials
	}
	if err != nil {
		return Result{}, err
	}
	c, err := connect(ctx, l)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = c.Close() }()
	if err := c.Bind(r.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return Result{}, ErrCredentials
		}
		return Result{}, fmt.Errorf("%w: bind: %v", ErrUnavailable, err)
	}
	return r, nil
}
