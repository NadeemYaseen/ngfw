// Package policy defines the engine-agnostic Gencore NGFW security policy model
// (FW-01): zones, address/service/application objects, schedules, firewall rules
// and NAT rules, together with validation and a generated JSON Schema.
//
// The model is the single source of truth shared by the appliance agent, Gencore
// Central and the web UI. Data-plane renderers (the gfw compiler targeting VPP
// acl/nat44-ed in Phase 1 and the SFDP-based gfw engine in Phase 4) consume a
// validated *Policy and must not require any additional fields here.
//
// Validate returns every problem found (not just the first) so that UIs can show a
// complete list to the operator before a commit is attempted.
package policy
