package vpprender

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Application control, stage 1 (ADR-0034, DPI-04). The interface ACLs decide a flow's first
// packets with rules that name applications made pending (flatten). gdpi re-verdicts each flow
// once classified: for every gdpi interface and direction the policy is split into segments, runs
// of plain entries and one segment per app rule, each an ACL. gdpi walks them with the
// application known; that is first-match over the policy without the app rules that do not
// apply.

// dpiInterface reports whether gdpi inspects interface n (ADR-0032 §1): every data-plane
// interface except NAT outside interfaces, unless DPI is off.
func dpiInterface(cfg *appconfig.Config, st *State, n string) bool {
	return !cfg.Security.DPI.Disabled && !st.NAT.Outputs[n]
}

// appRules indexes the enabled rules with applications in policy order and resolves their app
// objects to the names gdpi takes.
func (c *fwCompiler) appRules() (index map[string]uint32, rules map[uint32]AppRule) {
	objs := map[string]policy.AppObject{}
	for _, a := range c.pol.AppObjects {
		objs[a.Name] = a
	}
	index, rules = map[string]uint32{}, map[uint32]AppRule{}
	for _, r := range c.pol.Rules {
		if !r.Enabled || len(r.Apps) == 0 {
			continue
		}
		var names []string
		for _, o := range r.Apps {
			a := objs[o]
			names = append(names, a.Apps...)
			for _, cat := range a.Categories {
				names = append(names, "cat:"+cat)
			}
			for _, w := range a.WebCategories {
				names = append(names, "web:"+w)
			}
		}
		for i := range names {
			names[i] = strings.TrimSpace(names[i])
		}
		names = slices.DeleteFunc(names, func(n string) bool { return n == "" })
		seen := map[string]bool{}
		names = slices.DeleteFunc(names, func(n string) bool { d := seen[n]; seen[n] = true; return d })
		k := uint32(len(index))
		index[r.ID] = k
		rules[k] = AppRule{Deny: r.Action != policy.ActionAllow, RuleID: r.ID, Apps: strings.Join(names, ",")}
	}
	return index, rules
}

// checkApps validates rules with applications (replaces the stage-1 refusal, ADR-0034 §5).
func (c *fwCompiler) checkApps(cfg *appconfig.Config) {
	for k, r := range c.pol.Rules {
		if !r.Enabled || len(r.Apps) == 0 {
			continue
		}
		path := fmt.Sprintf("/policy/rules/%d/apps", k)
		if cfg.Security.DPI.Disabled {
			c.probs = append(c.probs, problem(path, "dataplane.app_needs_dpi", "rule %q matches applications, but DPI is disabled (security.dpi.disabled)", r.Name))
			continue
		}
		for _, n := range r.Apps {
			if strings.ContainsAny(n, ",") {
				c.probs = append(c.probs, problem(path, "dataplane.bad_app", "rule %q: app object %q has a comma in its name", r.Name, n))
			}
		}
		c.probs = append(c.probs, warning(path, "dataplane.app_pending", "rule %q: the first packets of each flow pass until its application is known; then the flow is %s", r.Name,
			map[bool]string{true: "allowed or judged by the later rules", false: "blocked if it matches"}[r.Action == policy.ActionAllow]))
	}
	for _, a := range c.pol.AppObjects {
		for _, n := range append(slices.Clone(a.Apps), a.Categories...) {
			if strings.ContainsAny(n, ",") {
				c.probs = append(c.probs, problem("/policy/app_objects", "dataplane.bad_app", "app object %q: %q contains a comma", a.Name, n))
			}
		}
	}
}

// compileApps fills st.AppRules, st.AppPolicy and the segment ACLs (ADR-0034 §2).
func (c *fwCompiler) compileApps(cfg *appconfig.Config) {
	index, rules := c.appRules()
	if len(rules) == 0 || cfg.Security.DPI.Disabled {
		return
	}
	enforced := map[uint32]bool{}
	for _, n := range c.st.ordered() {
		if !dpiInterface(cfg, c.st, n) {
			continue
		}
		in, out := c.interfacePieces(c.st.Interfaces[n])
		for _, side := range []struct {
			output bool
			pieces []aclPiece
		}{{false, in}, {true, out}} {
			segs := c.segments(n, side.output, side.pieces, index)
			if segs == nil {
				continue
			}
			for _, sg := range segs {
				if sg.Rule != PlainSegment {
					enforced[sg.Rule] = true
				}
			}
			c.st.AppPolicy[AppPolicyKey{Interface: n, Output: side.output}] = segs
		}
	}
	for k, r := range c.pol.Rules {
		if i, ok := index[r.ID]; ok && !enforced[i] {
			c.probs = append(c.probs, warning(fmt.Sprintf("/policy/rules/%d/apps", k), "dataplane.app_unenforced",
				"rule %q: none of its zones' interfaces has DPI (NAT outside interfaces have none), so its applications are not matched", r.Name))
		}
	}
	for i, r := range rules {
		if enforced[i] {
			c.st.AppRules[i] = r
		}
	}
}

// segments splits one interface ACL into gdpi segments; nil when no app rule applies there.
func (c *fwCompiler) segments(name string, output bool, pieces []aclPiece, index map[string]uint32) []AppSegment {
	if !slices.ContainsFunc(pieces, func(p aclPiece) bool { return p.app != nil && len(p.rules) > 0 }) {
		return nil
	}
	var segs []AppSegment
	var plain []ACLRule
	var plainOrigins []string
	origins := func(p aclPiece) []string {
		o := make([]string, len(p.rules))
		for k := range o {
			o[k] = p.origin
		}
		return o
	}
	flush := func() {
		if len(plain) == 0 {
			return
		}
		tag := appTag(name, output, len(segs))
		c.st.ACLs[tag] = plain
		c.st.SegmentOrigins[tag] = plainOrigins
		segs = append(segs, AppSegment{ACL: tag, Rule: PlainSegment})
		plain, plainOrigins = nil, nil
	}
	for _, p := range pieces {
		if p.app == nil {
			plain = append(plain, p.rules...)
			plainOrigins = append(plainOrigins, origins(p)...)
			continue
		}
		if len(p.rules) == 0 {
			continue
		}
		flush()
		tag := appTag(name, output, len(segs))
		c.st.ACLs[tag] = slices.Clone(p.rules)
		c.st.SegmentOrigins[tag] = origins(p)
		segs = append(segs, AppSegment{ACL: tag, Rule: index[p.app.ID]})
	}
	flush()
	return segs
}
