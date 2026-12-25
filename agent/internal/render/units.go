package render

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
)

// The engines' units after the last apply, for the services health check (QA-05 chaos test on
// the lab, 2026-12-24: kea-dhcp4-server killed with SIGKILL stayed dead, its unit has no
// Restart=, and nothing reported it: the DHCP server was gone until the next commit).

// markUnit records whether an engine's unit should be running after an apply.
func (p *Pipeline) markUnit(unit string, running bool) {
	p.unitsMu.Lock()
	defer p.unitsMu.Unlock()
	if p.units == nil {
		p.units = map[string]bool{}
	}
	if running {
		p.units[unit] = true
	} else {
		delete(p.units, unit)
	}
}

// EnabledUnits returns the units of the engines the running configuration enables, sorted.
func (p *Pipeline) EnabledUnits() []string {
	p.unitsMu.Lock()
	defer p.unitsMu.Unlock()
	out := make([]string, 0, len(p.units))
	for u := range p.units {
		out = append(out, u)
	}
	slices.Sort(out)
	return out
}

// Health fails while an engine the running configuration enables is not running (failed,
// stopped, or waiting for systemd to restart it after a crash), plus the extra units given
// (services that always run, such as the capture writer). Units that are not installed are
// skipped.
func (p *Pipeline) Health(ctx context.Context, extra ...string) error {
	units := p.EnabledUnits()
	for _, u := range extra {
		if !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	return UnitsHealth(ctx, p.opts.Runner, units)
}

// UnitsHealth asks systemd for the units' states and names those not running.
func UnitsHealth(ctx context.Context, run Runner, units []string) error {
	if len(units) == 0 {
		return nil
	}
	for _, u := range units {
		if !reUnit.MatchString(u) {
			return fmt.Errorf("render: invalid unit name %q", u)
		}
	}
	args := append([]string{"show", "--property=Id,LoadState,ActiveState,SubState", "--"}, units...)
	out, err := run.Run(ctx, "systemctl", args...)
	if err != nil {
		return fmt.Errorf("systemctl show: %w: %s", err, bytes.TrimSpace(out))
	}
	var down []string
	for _, u := range parseUnitStates(out) {
		switch {
		case u["LoadState"] == "not-found":
		case u["SubState"] == "auto-restart":
			down = append(down, u["Id"]+" crashed, restarting")
		case u["ActiveState"] == "failed", u["ActiveState"] == "inactive":
			down = append(down, u["Id"]+" "+u["ActiveState"])
		}
	}
	if len(down) > 0 {
		return fmt.Errorf("services not running: %s", strings.Join(down, ", "))
	}
	return nil
}

// parseUnitStates reads systemctl show's output for several units: blocks of key=value lines
// separated by empty lines.
func parseUnitStates(out []byte) []map[string]string {
	var all []map[string]string
	cur := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" {
			if len(cur) > 0 {
				all = append(all, cur)
				cur = map[string]string{}
			}
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			cur[k] = v
		}
	}
	if len(cur) > 0 {
		all = append(all, cur)
	}
	return all
}
