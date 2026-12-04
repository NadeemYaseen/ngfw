package vpprender

import (
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Per-rule inspection (ADR-0038). As in NGFWs generally, an IPS profile applies to the traffic
// of the rule it is attached to, not to its zones. gdpi, which tracks flows on every DPI
// interface, looks each new flow up in the interface's firewall ACL (the same entries the ACL
// plugin enforces) and gives it the IPS mode of the entry's rule; it marks the flow's packets,
// and gsteer follows the mark. Packets gdpi does not track keep the zone-level mode as fallback.

// IPSPolicy is the IPS mode of each entry of one interface ACL (0 none, 1 copy, 2 inline) and
// its IPS profile: the profile's position in security.ips_profiles, NoProfile for none
// (ADR-0054: alerts block flows of the profiles that ask for it).
type IPSPolicy struct {
	ACL      string // tag of the interface ACL (gc:in:<if>, gc:out:<if>)
	Modes    []uint8
	Profiles []uint8
}

// NoProfile marks an ACL entry without an IPS profile.
const NoProfile uint8 = 0xff

// compileIPSPolicy fills st.IPSPolicy for the DPI interfaces when some rule inspects, and makes
// the steered interfaces per-flow with their zone-level mode as fallback. It runs after the
// firewall (ACLOrigins), compileDPI and compileIDS.
func compileIPSPolicy(cfg *appconfig.Config, st *State) {
	if cfg.Policy == nil || !st.IPS.Enabled || len(st.DPI) == 0 {
		return
	}
	modeOf := map[string]SteerMode{}
	indexOf := map[string]uint8{}
	for i, p := range cfg.Security.IPSProfiles {
		switch p.Mode {
		case "ids":
			modeOf[p.Name] = SteerCopy
		case "ips":
			modeOf[p.Name] = SteerInline
		}
		if i < appconfig.MaxIPSProfiles {
			indexOf[p.Name] = uint8(i)
		}
	}
	rule := map[string]uint8{}
	profile := map[string]uint8{}
	for _, r := range cfg.Policy.Rules {
		if r.Enabled && r.Action == policy.ActionAllow {
			rule[r.ID] = uint8(modeOf[r.IPSProfile])
			if i, ok := indexOf[r.IPSProfile]; ok && r.IPSProfile != "" {
				profile[r.ID] = i
			}
		}
	}
	for _, n := range sortedKeys(st.DPI) {
		for _, out := range []bool{false, true} {
			tag := inTag(n)
			if out {
				tag = outTag(n)
			}
			origins, ok := st.ACLOrigins[tag]
			if !ok {
				continue
			}
			modes := make([]uint8, len(origins))
			profiles := make([]uint8, len(origins))
			for k, o := range origins {
				modes[k] = rule[o]
				profiles[k] = NoProfile
				if i, ok := profile[o]; ok {
					profiles[k] = i
				}
			}
			st.IPSPolicy[AppPolicyKey{Interface: n, Output: out}] = IPSPolicy{ACL: tag, Modes: modes, Profiles: profiles}
		}
	}
	for n, m := range st.IPS.Steer {
		if st.DPI[n] {
			st.IPS.Steer[n] = perFlow(m)
		}
	}
}

func perFlow(m SteerMode) SteerMode {
	switch m {
	case SteerCopy:
		return SteerFlowCopy
	case SteerInline:
		return SteerFlowInline
	}
	return m
}

func zoneLevel(m SteerMode) SteerMode {
	switch m {
	case SteerFlowCopy:
		return SteerCopy
	case SteerFlowInline:
		return SteerInline
	}
	return m
}

// lowerIPSPolicy drops per-rule inspection when VPP has no gdpi: inspection is zone-level then.
func lowerIPSPolicy(want *State, noDPI bool) {
	if !noDPI {
		return
	}
	want.IPSPolicy = map[AppPolicyKey]IPSPolicy{}
	for n, m := range want.IPS.Steer {
		want.IPS.Steer[n] = zoneLevel(m)
	}
}

func ipsPolicyEqual(a, b IPSPolicy) bool {
	return a.ACL == b.ACL && slices.Equal(a.Modes, b.Modes) && slices.Equal(a.Profiles, b.Profiles)
}
