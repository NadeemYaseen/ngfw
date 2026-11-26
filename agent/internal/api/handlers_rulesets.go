package api

import (
	"net/http"
	"time"
)

// RulesetSource is the ruleset manager (IDS-06, ADR-0037).
type RulesetSource interface {
	Rulesets() []Ruleset
}

// Ruleset is the state of one suricata-rules feed.
type Ruleset struct {
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Categories  int       `json:"categories" jsonschema:"description=Rule files (categories) in the last good download"`
	Rules       int       `json:"rules" jsonschema:"description=Rules of this feed in the installed ruleset (after the category filter)"`
	Drops       int       `json:"drops" jsonschema:"description=Rules of this feed turned from alert into drop by drop_on_severity"`
	Skipped     int       `json:"skipped" jsonschema:"description=Rules this Suricata cannot load (newer keywords\\, unknown variables)\\, left out"`
	Error       string    `json:"error,omitempty"`
}

// RulesetsInfo lists the feeds.
type RulesetsInfo struct {
	Feeds []Ruleset `json:"feeds"`
	Note  string    `json:"note,omitempty"`
}

func (s *Server) handleRulesets(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.Rulesets == nil {
		return RulesetsInfo{Feeds: []Ruleset{}, Note: "The engine renderers are off (renderers.enabled=false): no ruleset is managed."}, nil
	}
	return RulesetsInfo{Feeds: s.opts.Rulesets.Rulesets()}, nil
}
