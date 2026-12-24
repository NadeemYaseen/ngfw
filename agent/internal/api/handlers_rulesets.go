package api

import (
	"net/http"
	"time"
)

// RulesetSource is the ruleset manager (IDS-06, ADR-0037).
type RulesetSource interface {
	Rulesets() []Ruleset
	Custom() CustomRules
}

// CustomRules is the state of security.custom_rules in the installed ruleset.
type CustomRules struct {
	Rules   int `json:"rules" jsonschema:"description=Custom rules installed"`
	Skipped int `json:"skipped" jsonschema:"description=Custom rules this Suricata cannot load\\, left out (the agent log names them)"`
}

// Ruleset is the state of one suricata-rules feed.
type Ruleset struct {
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	Source      string    `json:"source" jsonschema:"enum=url,enum=update,description=url: fetched by the appliance; update: from the signed update repository (Gencore Central or the update server)"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Categories  int       `json:"categories" jsonschema:"description=Rule files (categories) in the last good download"`
	Rules       int       `json:"rules" jsonschema:"description=Rules of this feed in the installed ruleset (after the category filter)"`
	Drops       int       `json:"drops" jsonschema:"description=Rules of this feed turned from alert into drop by drop_on_severity"`
	Skipped     int       `json:"skipped" jsonschema:"description=Rules this Suricata cannot load (newer keywords\\, unknown variables)\\, left out"`
	GPLRules    int       `json:"gpl_rules" jsonschema:"description=Installed rules under GPL-2.0 (derived from the Snort GPL rules; IDS-07)"`
	Licenses    []string  `json:"licenses" jsonschema:"description=Licence files shipped with the feed\\, kept beside the installed rules"`
	Error       string    `json:"error,omitempty"`
}

// RulesetsInfo lists the feeds.
type RulesetsInfo struct {
	Feeds  []Ruleset   `json:"feeds"`
	Custom CustomRules `json:"custom"`
	Note   string      `json:"note,omitempty"`
}

func (s *Server) handleRulesets(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.Rulesets == nil {
		return RulesetsInfo{Feeds: []Ruleset{}, Note: "The engine renderers are off (renderers.enabled=false): no ruleset is managed."}, nil
	}
	return RulesetsInfo{Feeds: s.opts.Rulesets.Rulesets(), Custom: s.opts.Rulesets.Custom()}, nil
}

// ThreatFeed is the state of one IP feed (security.feeds of type ip, ADR-0088).
type ThreatFeed struct {
	Name     string    `json:"name"`
	URL      string    `json:"url,omitempty"`
	Source   string    `json:"source" jsonschema:"enum=url,enum=update,description=url: fetched by the appliance; update: from the signed update repository (Gencore Central or the update server)"`
	Networks int       `json:"networks" jsonschema:"description=Networks in the list in use (merged)"`
	Updated  time.Time `json:"updated,omitzero" jsonschema:"description=When the list last changed"`
	Checked  time.Time `json:"checked,omitzero" jsonschema:"description=Last successful fetch or installation"`
	Error    string    `json:"error,omitempty" jsonschema:"description=The last failure; the last good list stays in use"`
}

// ThreatFeedsInfo lists the IP feeds.
type ThreatFeedsInfo struct {
	Feeds []ThreatFeed `json:"feeds"`
	Note  string       `json:"note,omitempty"`
}

func (s *Server) handleThreatFeeds(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.ThreatFeeds == nil {
		return ThreatFeedsInfo{Feeds: []ThreatFeed{}, Note: "The data plane is off: IP feeds are not used."}, nil
	}
	return ThreatFeedsInfo{Feeds: s.opts.ThreatFeeds()}, nil
}
