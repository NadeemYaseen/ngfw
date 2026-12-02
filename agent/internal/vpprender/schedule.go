package vpprender

import (
	"slices"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Time-based rules (FW-01 schedules, ADR-0049). A rule whose schedule is not active is compiled
// as disabled; the agent re-applies the configuration when the set of active schedules changes
// (ActiveSchedules). The ACLs are replaced in place: a schedule that ends stops new
// connections, and connections already open stay until they close (as on most firewalls).

// localTime is now in the appliance's configured time zone (system.timezone; UTC by default or
// when the zone is unknown).
func localTime(cfg *appconfig.Config, now time.Time) time.Time {
	if cfg != nil && cfg.System.Timezone != "" {
		if loc, err := time.LoadLocation(cfg.System.Timezone); err == nil {
			return now.In(loc)
		}
	}
	return now.UTC()
}

// ActiveSchedules returns the names of the schedules used by enabled rules that are active at
// now, sorted: the agent re-applies when this changes.
func ActiveSchedules(cfg *appconfig.Config, now time.Time) string {
	if cfg == nil || cfg.Policy == nil {
		return ""
	}
	used := map[string]bool{}
	for _, r := range cfg.Policy.Rules {
		if r.Enabled && r.Schedule != "" {
			used[r.Schedule] = true
		}
	}
	t := localTime(cfg, now)
	var active []string
	for _, s := range cfg.Policy.Schedules {
		if used[s.Name] && s.ActiveAt(t) {
			active = append(active, s.Name)
		}
	}
	slices.Sort(active)
	return strings.Join(active, ",")
}

// withSchedules returns cfg with the rules whose schedule is inactive at now disabled; cfg
// itself when no enabled rule has a schedule.
func withSchedules(cfg *appconfig.Config, now time.Time) *appconfig.Config {
	if cfg == nil || cfg.Policy == nil || !slices.ContainsFunc(cfg.Policy.Rules, func(r policy.Rule) bool { return r.Enabled && r.Schedule != "" }) {
		return cfg
	}
	t := localTime(cfg, now)
	scheds := map[string]policy.Schedule{}
	for _, s := range cfg.Policy.Schedules {
		scheds[s.Name] = s
	}
	c := *cfg
	pol := *cfg.Policy
	pol.Rules = slices.Clone(cfg.Policy.Rules)
	for i, r := range pol.Rules {
		if !r.Enabled || r.Schedule == "" {
			continue
		}
		if s, ok := scheds[r.Schedule]; !ok || !s.ActiveAt(t) {
			pol.Rules[i].Enabled = false
		}
		pol.Rules[i].Schedule = "" // enforced here
	}
	c.Policy = &pol
	return &c
}
