package license

import (
	"fmt"
	"math"
	"time"
)

// State is where a licence is in its life.
type State string

// States (ADR-0132 §4).
const (
	// StateUnlicensed: no licence. Everything works; the product says so (ADR-0132 §6).
	StateUnlicensed State = "unlicensed"
	// StateNotYetValid: before not_before. Treated like expired for entitlements.
	StateNotYetValid State = "not_yet_valid"
	// StateValid: within the term, more than WarnDays before expiry.
	StateValid State = "valid"
	// StateExpiring: within the term, WarnDays or fewer before expiry. Everything works; warns.
	StateExpiring State = "expiring"
	// StateGrace: past expiry, within the grace period. Everything works; warns loudly.
	StateGrace State = "grace"
	// StateExpired: past the grace period. Traffic is still forwarded and inspected with what
	// is installed; subscription services (updates of rulesets, feeds, GeoIP; Central capacity)
	// stop.
	StateExpired State = "expired"
)

// StateAt is the licence's state at now; nil is StateUnlicensed.
func (l *License) StateAt(now time.Time) State {
	if l == nil {
		return StateUnlicensed
	}
	switch {
	case now.Before(l.NotBefore):
		return StateNotYetValid
	case now.Before(l.ExpiresAt.Add(-WarnDays * 24 * time.Hour)):
		return StateValid
	case now.Before(l.ExpiresAt):
		return StateExpiring
	case now.Before(l.GraceEnds()):
		return StateGrace
	default:
		return StateExpired
	}
}

// Active reports whether subscription services run in this state.
func (s State) Active() bool {
	return s == StateValid || s == StateExpiring || s == StateGrace || s == StateUnlicensed
}

// Status is a licence's state with the figures the UI shows.
type Status struct {
	State State `json:"state" jsonschema:"enum=unlicensed,enum=not_yet_valid,enum=valid,enum=expiring,enum=grace,enum=expired"`
	// DaysLeft counts whole days to expiry (negative after it); absent when unlicensed.
	DaysLeft *int `json:"days_left,omitempty"`
	// GraceDaysLeft counts whole days until services stop, while in grace.
	GraceDaysLeft *int       `json:"grace_days_left,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	GraceEndsAt   *time.Time `json:"grace_ends_at,omitempty"`
	// Warnings are sentences for the operator, most urgent first.
	Warnings []string `json:"warnings"`
}

func days(d time.Duration) int { return int(math.Floor(d.Hours() / 24)) }

// Evaluate reports the licence's status at now.
func Evaluate(l *License, now time.Time) Status {
	st := Status{State: l.StateAt(now), Warnings: []string{}}
	if l == nil {
		st.Warnings = append(st.Warnings, "No licence is installed. The appliance works fully; install the licence file Gencore issued to receive support and subscription updates under contract.")
		return st
	}
	exp, ge := l.ExpiresAt, l.GraceEnds()
	dl := days(exp.Sub(now))
	st.ExpiresAt, st.GraceEndsAt, st.DaysLeft = &exp, &ge, &dl
	switch st.State {
	case StateNotYetValid:
		st.Warnings = append(st.Warnings, fmt.Sprintf("Licence %s starts on %s; until then subscription updates are not entitled.", l.ID, l.NotBefore.Format(time.DateOnly)))
	case StateExpiring:
		st.Warnings = append(st.Warnings, fmt.Sprintf("Licence %s expires in %d days (%s). Ask Gencore for the renewal.", l.ID, dl, exp.Format(time.DateOnly)))
	case StateGrace:
		g := days(ge.Sub(now))
		st.GraceDaysLeft = &g
		st.Warnings = append(st.Warnings, fmt.Sprintf("Licence %s expired on %s. Subscription updates stop in %d days (%s) unless it is renewed; traffic is not affected.", l.ID, exp.Format(time.DateOnly), g, ge.Format(time.DateOnly)))
	case StateExpired:
		st.Warnings = append(st.Warnings, fmt.Sprintf("Licence %s expired on %s and its grace period ended on %s. Traffic is still forwarded and inspected with the rules installed, but ruleset, threat feed and GeoIP updates have stopped. Install a renewed licence.", l.ID, exp.Format(time.DateOnly), ge.Format(time.DateOnly)))
	}
	if l.Dev || l.DevKey {
		st.Warnings = append(st.Warnings, "This is a development licence, not for production use.")
	}
	return st
}

// Allows reports whether the feature's service runs under the licence at now, and why not.
// No licence allows everything (ADR-0132 §6: unlicensed appliances are not degraded until
// licences have been issued to every installation).
func Allows(l *License, now time.Time, feature string) (bool, string) {
	if l == nil {
		return true, "unlicensed: not enforced"
	}
	switch st := l.StateAt(now); st {
	case StateExpired:
		return false, fmt.Sprintf("licence %s expired on %s and its grace period ended on %s", l.ID, l.ExpiresAt.Format(time.DateOnly), l.GraceEnds().Format(time.DateOnly))
	case StateNotYetValid:
		return false, fmt.Sprintf("licence %s starts on %s", l.ID, l.NotBefore.Format(time.DateOnly))
	}
	if !l.Has(feature) {
		return false, fmt.Sprintf("licence %s does not include %s", l.ID, feature)
	}
	return true, ""
}

// ClassFeature maps an update-repository artefact class (pkg/tufrepo) to the feature that
// entitles it; "" = not a subscription class (GencoreOS updates are never withheld: security
// fixes reach every appliance, ADR-0132 §3).
func ClassFeature(class string) string {
	switch class {
	case "rulesets":
		return FeatureIPSUpdates
	case "feeds":
		return FeatureThreatIntel
	case "geoip":
		return FeatureGeoIPUpdates
	}
	return ""
}
