// Package linkwatch reports the carrier of the data-plane interfaces as events: a cable pulled
// from a LAN or WAN port, or the switch port behind it going down, and its return. Found missing
// by the QA-05 chaos test on the lab (2026-12-24): with the LAN link down for 10 s, VPP had the
// link down but the agent said nothing; only a monitored WAN link was reported (wan.link_down).
package linkwatch

import (
	"context"
	"log/slog"
	"time"
)

// Link is one interface's state as VPP reports it.
type Link struct {
	Name    string
	AdminUp bool
	LinkUp  bool
}

// Options configures a Watcher.
type Options struct {
	// Read returns the owned interfaces' states; an error (VPP not connected) resets the
	// watcher, whose next good read is a new baseline without events.
	Read func(ctx context.Context) ([]Link, error)
	// OnChange is called when an administratively up interface's carrier changes.
	OnChange func(name string, up bool)
	Interval time.Duration // default 2 s
	Logger   *slog.Logger
}

// Watcher polls the links and reports carrier changes.
type Watcher struct {
	opts Options
	prev map[string]bool // carrier of admin-up interfaces at the last good read; nil: no baseline
}

// New creates a watcher.
func New(o Options) *Watcher {
	if o.Interval <= 0 {
		o.Interval = 2 * time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Watcher{opts: o}
}

// Poll reads the links once and reports what changed since the last read.
func (w *Watcher) Poll(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second) // a stuck VPP must not stop the loop
	links, err := w.opts.Read(rctx)
	cancel()
	if err != nil {
		w.prev = nil
		return
	}
	cur := make(map[string]bool, len(links))
	for _, l := range links {
		if !l.AdminUp {
			continue // shut down on purpose: not a fault
		}
		cur[l.Name] = l.LinkUp
		if w.prev == nil {
			if !l.LinkUp {
				w.opts.Logger.Warn("data-plane interface has no link", "interface", l.Name)
			}
			continue
		}
		was, known := w.prev[l.Name]
		if !known {
			was = true // newly configured or brought up: report it only if it has no link
		}
		if was != l.LinkUp {
			if l.LinkUp {
				w.opts.Logger.Info("data-plane interface link up", "interface", l.Name)
			} else {
				w.opts.Logger.Warn("data-plane interface link down", "interface", l.Name)
			}
			if w.opts.OnChange != nil {
				w.opts.OnChange(l.Name, l.LinkUp)
			}
		}
	}
	w.prev = cur
}

// Run polls until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	t := time.NewTicker(w.opts.Interval)
	defer t.Stop()
	for {
		w.Poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
