package linkwatch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestLinkEvents reproduces the chaos test's LAN flap: the carrier of an admin-up interface goes
// down and up, and each change is reported once. A VPP restart (read error) starts a new
// baseline, so the interfaces VPP brings up again are not reported as link changes; an
// interface shut down on purpose is not reported.
func TestLinkEvents(t *testing.T) {
	var links []Link
	var readErr error
	var got []string
	w := New(Options{Logger: slog.New(slog.DiscardHandler),
		Read:     func(context.Context) ([]Link, error) { return links, readErr },
		OnChange: func(n string, up bool) { got = append(got, fmt.Sprintf("%s:%v", n, up)) }})
	poll := func() { w.Poll(context.Background()) }
	links = []Link{{"lan", true, true}, {"wan", true, true}, {"dmz", false, false}}
	poll() // baseline
	poll()
	links[0].LinkUp = false
	poll()
	poll()
	links[0].LinkUp = true
	poll()
	links[2] = Link{"dmz", false, true} // admin down: ignored
	poll()
	readErr = errors.New("VPP is not connected")
	poll()
	readErr = nil
	links[1].LinkUp = false // after the reconnect: baseline, no event
	poll()
	links[1].LinkUp = true
	poll()
	links = append(links, Link{"lan2", true, false}) // newly configured without a cable
	poll()
	if want := "lan:false lan:true wan:true lan2:false"; strings.Join(got, " ") != want {
		t.Fatalf("events = %q, want %q", strings.Join(got, " "), want)
	}
}
