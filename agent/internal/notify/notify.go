// Package notify mails the administrators of a standalone appliance about what needs attention
// (AGT-12, ADR-0044): readiness checks that fail or recover, IPsec connections that go down or
// come back, and critical IDS alerts. Events are batched into one mail per minute at most and
// rate-limited, so a flapping link or an attack does not flood the mailbox.
package notify

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/mailer"
)

// Check is one readiness check result.
type Check struct {
	Name  string
	OK    bool
	Error string
}

// Tunnel is one IPsec connection's state.
type Tunnel struct {
	Name string
	Up   bool
}

// NetState is the state of one network object watched for the "network" event: a data-plane
// interface's link, or a BGP session. Name is what the mail calls it, e.g. `link of interface
// "wan"` or `BGP session with 10.2.0.10 (ISP)`; Detail is added when it is down.
type NetState struct {
	Key    string
	Name   string
	Up     bool
	Detail string
}

// Options wire the notifier.
type Options struct {
	// Config returns the running notification settings and the appliance host name.
	Config func() (appconfig.Notifications, string)
	// Secret resolves secret:// references (the SMTP password).
	Secret func(ref string) (string, error)
	// Health and Tunnels return the current state; either may be nil.
	Health  func(ctx context.Context) []Check
	Tunnels func(ctx context.Context) ([]Tunnel, error)
	// Network returns links and BGP sessions (the "network" event); may be nil.
	Network func(ctx context.Context) ([]NetState, error)
	// License returns the licence reminder due (the "license" event, ADR-0173): a key and the
	// sentence, key "" when none is due. LicenseReminded records that key was queued for mail,
	// so it is not repeated. Either may be nil.
	License         func() (key, text string)
	LicenseReminded func(key string)
	// Cases returns the IPDR cases to remind of now, each once (the "ipdr" event, ADR-0183);
	// may be nil.
	Cases func(ctx context.Context) []string
	// Send delivers mail (mailer.Send in production).
	Send func(ctx context.Context, cfg mailer.Config, password string, m mailer.Message) error
	// Poll is the state polling interval (default 30 s); Flush the batching interval (default 1 min).
	Poll, Flush time.Duration
	// MaxPerHour caps the mails per hour (default 12); further events are summarised in the next
	// allowed mail.
	MaxPerHour int
	Now        func() time.Time
	Logger     *slog.Logger
}

// Notifier tracks state transitions and sends batched mail.
type Notifier struct {
	o   Options
	log *slog.Logger

	mu      sync.Mutex
	pending []string
	dropped int
	sent    []time.Time
	// last confirmed state and a candidate seen once (a change must be seen twice).
	health, healthSeen map[string]Check
	tunnel, tunnelSeen map[string]bool
	net, netSeen       map[string]bool
	idsCount           int
	idsLast            string
}

// New creates a notifier.
func New(o Options) *Notifier {
	if o.Poll <= 0 {
		o.Poll = 30 * time.Second
	}
	if o.Flush <= 0 {
		o.Flush = time.Minute
	}
	if o.MaxPerHour <= 0 {
		o.MaxPerHour = 12
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Send == nil {
		o.Send = mailer.Send
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Notifier{o: o, log: o.Logger.With("component", "notify"), health: map[string]Check{}, healthSeen: map[string]Check{},
		tunnel: map[string]bool{}, tunnelSeen: map[string]bool{}, net: map[string]bool{}, netSeen: map[string]bool{}}
}

func (n *Notifier) wants(cfg appconfig.Notifications, event string) bool {
	return cfg.Email != nil && (len(cfg.Events) == 0 || slices.Contains(cfg.Events, event))
}

// IDSAlert records an IDS alert; critical ones (per ids_severity) are mailed in the next batch.
func (n *Notifier) IDSAlert(severity int, signature, src, dst string) {
	cfg, _ := n.o.Config()
	limit := cfg.IDSSeverity
	if limit == 0 {
		limit = 1
	}
	if !n.wants(cfg, "ids") || severity < 1 || severity > limit {
		return
	}
	n.mu.Lock()
	n.idsCount++
	n.idsLast = fmt.Sprintf("%s (%s → %s, severity %d)", signature, src, dst, severity)
	n.mu.Unlock()
}

// Subscriber records a PPPoE subscriber event (ADR-0093 §7): a quota reached, a user moved to
// a slower profile or into notice mode. It is mailed in the next batch.
func (n *Notifier) Subscriber(line string) {
	cfg, _ := n.o.Config()
	if !n.wants(cfg, "subscribers") {
		return
	}
	n.mu.Lock()
	n.pending = append(n.pending, "SUBSCRIBER "+line)
	n.mu.Unlock()
}

// L2Alert records a critical L2 guard alert (FW-14, ADR-0103): ARP spoofing of a gateway, a
// host claiming the appliance's address, a storm or a loop. It is mailed in the next batch;
// the hold-down of the guard keeps an ongoing one to a line every few minutes.
func (n *Notifier) L2Alert(critical bool, text string) {
	cfg, _ := n.o.Config()
	if !critical || !n.wants(cfg, "l2") {
		return
	}
	n.mu.Lock()
	n.pending = append(n.pending, "L2 ALERT   "+text)
	n.mu.Unlock()
}

// PollOnce observes health and tunnels once; a change is reported after it is seen twice in a row.
func (n *Notifier) PollOnce(ctx context.Context) {
	cfg, _ := n.o.Config()
	var events []string
	if n.o.Health != nil && n.wants(cfg, "health") {
		for _, c := range n.o.Health(ctx) {
			n.mu.Lock()
			prev, known := n.health[c.Name]
			seen, wasSeen := n.healthSeen[c.Name]
			switch {
			case !known:
				n.health[c.Name] = c // the first observation is the baseline
			case prev.OK == c.OK:
				delete(n.healthSeen, c.Name)
			case wasSeen && seen.OK == c.OK:
				n.health[c.Name] = c
				delete(n.healthSeen, c.Name)
				if c.OK {
					events = append(events, fmt.Sprintf("RECOVERED  readiness check %q is OK again", c.Name))
				} else {
					events = append(events, fmt.Sprintf("PROBLEM    readiness check %q fails: %s", c.Name, c.Error))
				}
			default:
				n.healthSeen[c.Name] = c
			}
			n.mu.Unlock()
		}
	}
	if n.o.Tunnels != nil && n.wants(cfg, "vpn") {
		if tuns, err := n.o.Tunnels(ctx); err == nil {
			for _, t := range tuns {
				n.mu.Lock()
				prev, known := n.tunnel[t.Name]
				seen, wasSeen := n.tunnelSeen[t.Name]
				switch {
				case !known:
					n.tunnel[t.Name] = t.Up
				case prev == t.Up:
					delete(n.tunnelSeen, t.Name)
				case wasSeen && seen == t.Up:
					n.tunnel[t.Name] = t.Up
					delete(n.tunnelSeen, t.Name)
					if t.Up {
						events = append(events, fmt.Sprintf("RECOVERED  IPsec connection %q is up again", t.Name))
					} else {
						events = append(events, fmt.Sprintf("PROBLEM    IPsec connection %q is down", t.Name))
					}
				default:
					n.tunnelSeen[t.Name] = t.Up
				}
				n.mu.Unlock()
			}
		}
	}
	if n.o.Network != nil && n.wants(cfg, "network") {
		if states, err := n.o.Network(ctx); err == nil {
			present := map[string]bool{}
			for _, s := range states {
				present[s.Key] = true
				n.mu.Lock()
				prev, known := n.net[s.Key]
				seen, wasSeen := n.netSeen[s.Key]
				switch {
				case !known:
					n.net[s.Key] = s.Up
				case prev == s.Up:
					delete(n.netSeen, s.Key)
				case wasSeen && seen == s.Up:
					n.net[s.Key] = s.Up
					delete(n.netSeen, s.Key)
					if s.Up {
						events = append(events, fmt.Sprintf("RECOVERED  %s is up again", s.Name))
					} else if s.Detail != "" {
						events = append(events, fmt.Sprintf("PROBLEM    %s is down (%s)", s.Name, s.Detail))
					} else {
						events = append(events, fmt.Sprintf("PROBLEM    %s is down", s.Name))
					}
				default:
					n.netSeen[s.Key] = s.Up
				}
				n.mu.Unlock()
			}
			// Objects removed from the configuration are forgotten, not reported.
			n.mu.Lock()
			for k := range n.net {
				if !present[k] {
					delete(n.net, k)
					delete(n.netSeen, k)
				}
			}
			n.mu.Unlock()
		}
	}
	if n.o.License != nil && n.wants(cfg, "license") {
		if key, text := n.o.License(); key != "" {
			events = append(events, "LICENCE    "+text)
			if n.o.LicenseReminded != nil {
				n.o.LicenseReminded(key)
			}
		}
	}
	if n.o.Cases != nil && n.wants(cfg, "ipdr") {
		for _, text := range n.o.Cases(ctx) {
			events = append(events, "IPDR       "+text)
		}
	}
	n.mu.Lock()
	n.pending = append(n.pending, events...)
	n.mu.Unlock()
}

// Flush sends what is pending as one mail, within the hourly limit.
func (n *Notifier) Flush(ctx context.Context) {
	cfg, host := n.o.Config()
	n.mu.Lock()
	if n.idsCount > 0 {
		n.pending = append(n.pending, fmt.Sprintf("ALERT      %d critical IDS alert(s); latest: %s", n.idsCount, n.idsLast))
		n.idsCount, n.idsLast = 0, ""
	}
	if len(n.pending) == 0 || cfg.Email == nil {
		n.pending = nil
		n.mu.Unlock()
		return
	}
	now := n.o.Now()
	n.sent = slices.DeleteFunc(n.sent, func(t time.Time) bool { return now.Sub(t) > time.Hour })
	if len(n.sent) >= n.o.MaxPerHour {
		n.mu.Unlock()
		return // kept for the next allowed mail
	}
	lines, dropped := n.pending, n.dropped
	n.pending, n.dropped = nil, 0
	n.sent = append(n.sent, now)
	n.mu.Unlock()
	if len(lines) > 50 {
		dropped += len(lines) - 50
		lines = lines[len(lines)-50:]
	}
	if err := n.send(ctx, cfg, host, lines, dropped, now); err != nil {
		n.log.Warn("notification mail failed", "err", err)
		n.mu.Lock()
		n.pending = append(lines, n.pending...)
		n.mu.Unlock()
	}
}

func (n *Notifier) send(ctx context.Context, cfg appconfig.Notifications, host string, lines []string, dropped int, now time.Time) error {
	e := cfg.Email
	pw := ""
	if e.Password != "" {
		var err error
		if pw, err = n.o.Secret(e.Password); err != nil {
			return fmt.Errorf("smtp password: %w", err)
		}
	}
	problems := 0
	for _, l := range lines {
		if strings.HasPrefix(l, "PROBLEM") || strings.HasPrefix(l, "ALERT") {
			problems++
		}
	}
	subject := fmt.Sprintf("[%s] %d event(s)", host, len(lines))
	if problems > 0 {
		subject = fmt.Sprintf("[%s] %d problem(s) need attention", host, problems)
	}
	var body strings.Builder
	fmt.Fprintf(&body, "Events on the Gencore NGFW appliance %s (times in UTC):\n\n", host)
	rank := func(l string) int {
		switch {
		case strings.HasPrefix(l, "PROBLEM"):
			return 0
		case strings.HasPrefix(l, "ALERT"):
			return 1
		}
		return 2
	}
	sort.SliceStable(lines, func(i, j int) bool { return rank(lines[i]) < rank(lines[j]) })
	for _, l := range lines {
		fmt.Fprintf(&body, "  %s\n", l)
	}
	if dropped > 0 {
		fmt.Fprintf(&body, "\n  … and %d more (see System › Overview and the audit log)\n", dropped)
	}
	fmt.Fprintf(&body, "\nSent %s by gencore-agent.\n", now.UTC().Format(time.RFC3339))
	return n.o.Send(ctx, mailer.Config{Host: e.Host, Port: e.Port, From: e.From, To: e.To, Username: e.Username, TLS: e.TLS}, pw,
		mailer.Message{Subject: subject, Body: body.String(), Time: now})
}

// Test sends a test mail with the given settings (they need not be committed yet).
func (n *Notifier) Test(ctx context.Context, cfg appconfig.Notifications, host string) error {
	if cfg.Email == nil {
		return fmt.Errorf("no e-mail settings")
	}
	return n.send(ctx, cfg, host, []string{"TEST       notifications from this appliance reach you"}, 0, n.o.Now())
}

// Run polls and flushes until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	poll, flush := time.NewTicker(n.o.Poll), time.NewTicker(n.o.Flush)
	defer poll.Stop()
	defer flush.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			n.PollOnce(pctx)
			cancel()
		case <-flush.C:
			fctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			n.Flush(fctx)
			cancel()
		}
	}
}
