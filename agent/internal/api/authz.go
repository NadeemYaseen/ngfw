package api

import "github.com/gencore/ngfw/pkg/appconfig"

// Permission is a capability required by a route. Every route declares exactly one.
type Permission string

const (
	// PermNone marks public routes (login, setup, OpenAPI document).
	PermNone Permission = ""
	// PermSelf is any authenticated principal acting on its own session/password.
	PermSelf          Permission = "self"
	PermSystemRead    Permission = "system:read"
	PermConfigRead    Permission = "config:read"
	PermConfigWrite   Permission = "config:write"
	PermConfigCommit  Permission = "config:commit"
	PermAuditRead     Permission = "audit:read"
	PermEventsRead    Permission = "events:read"
	PermAPIKeysManage Permission = "apikeys:manage"
	PermUsersManage   Permission = "users:manage"
	PermAnalyticsRead Permission = "analytics:read"
	PermSystemBackup  Permission = "system:backup"
	PermSystemReset   Permission = "system:reset"
	// PermCaptureRead lists and downloads captured packets (ADR-0060 §7): traffic contents, so
	// not for auditors.
	PermCaptureRead Permission = "capture:read"
	// PermIPDR looks up subscribers and works on cases: personal data, so only for the ipdr
	// role and administrators (ADR-0183 §2).
	PermIPDR Permission = "ipdr:use"
	// PermIPDRManage changes the portal's settings and customers.
	PermIPDRManage Permission = "ipdr:manage"
)

// grants is the role → permission matrix. Roles are cumulative: operator ⊇ auditor, admin ⊇
// operator; the ipdr role stands apart.
var grants = map[appconfig.Role][]Permission{
	appconfig.RoleAuditor:  {PermSelf, PermSystemRead, PermConfigRead, PermAuditRead, PermEventsRead, PermAnalyticsRead},
	appconfig.RoleOperator: {PermSelf, PermSystemRead, PermConfigRead, PermAuditRead, PermEventsRead, PermAnalyticsRead, PermConfigWrite, PermConfigCommit, PermCaptureRead},
	appconfig.RoleAdmin:    {PermSelf, PermSystemRead, PermConfigRead, PermAuditRead, PermEventsRead, PermAnalyticsRead, PermConfigWrite, PermConfigCommit, PermCaptureRead, PermAPIKeysManage, PermUsersManage, PermSystemBackup, PermSystemReset, PermIPDR, PermIPDRManage},
	appconfig.RoleIPDR:     {PermSelf, PermIPDR},
}

// AllPermissions lists every permission (documentation and tests).
var AllPermissions = []Permission{PermSelf, PermAnalyticsRead, PermSystemRead, PermConfigRead, PermConfigWrite, PermConfigCommit, PermAuditRead, PermEventsRead, PermAPIKeysManage, PermUsersManage, PermSystemBackup, PermSystemReset, PermCaptureRead, PermIPDR, PermIPDRManage}

// Allowed reports whether role holds permission p.
func Allowed(role appconfig.Role, p Permission) bool {
	if p == PermNone {
		return true
	}
	for _, g := range grants[role] {
		if g == p {
			return true
		}
	}
	return false
}

// Permissions returns the permissions of a role (nil for unknown roles).
func Permissions(role appconfig.Role) []Permission {
	g := grants[role]
	out := make([]Permission, len(g))
	copy(out, g)
	return out
}

// RoleRank orders roles for "may not grant more than you hold" checks.
func RoleRank(role appconfig.Role) int {
	switch role {
	case appconfig.RoleAdmin:
		return 3
	case appconfig.RoleOperator:
		return 2
	case appconfig.RoleAuditor, appconfig.RoleIPDR:
		return 1
	}
	return 0
}
