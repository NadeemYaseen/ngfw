package api

import (
	"net/http"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/backup"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/routestate"
	"github.com/gencore/ngfw/agent/internal/sysinfo"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// JSONPatch is an RFC 6902 patch document (documentation type for PATCH /config/candidate).
type JSONPatch []JSONPatchOp

// JSONPatchOp is one RFC 6902 operation.
type JSONPatchOp struct {
	Op    string `json:"op" jsonschema:"required,enum=add,enum=remove,enum=replace,enum=move,enum=copy,enum=test"`
	Path  string `json:"path" jsonschema:"required,description=JSON Pointer (RFC 6901)"`
	From  string `json:"from,omitempty" jsonschema:"description=Source pointer for move/copy"`
	Value any    `json:"value,omitempty"`
}

var (
	paramN      = Param{Name: "n", In: "path", Required: true, Description: "Configuration version number", Schema: map[string]any{"type": "integer", "minimum": 1}}
	paramName   = Param{Name: "name", In: "path", Required: true, Description: "Local user name", Schema: map[string]any{"type": "string"}}
	paramSnap   = Param{Name: "name", In: "path", Required: true, Description: "Snapshot name", Schema: map[string]any{"type": "string"}}
	paramKeyID  = Param{Name: "id", In: "path", Required: true, Description: "API key id", Schema: map[string]any{"type": "string"}}
	paramLimit  = Param{Name: "limit", In: "query", Description: "Page size (default 100, max 1000)", Schema: map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}}
	paramBefore = Param{Name: "before", In: "query", Description: "Return items with a number lower than this (paging)", Schema: map[string]any{"type": "integer", "minimum": 1}}
)

// routeTable declares every operation. Order determines the OpenAPI document order.
func (s *Server) routeTable() []Route {
	const (
		tagAuth   = "auth"
		tagConfig = "config"
		tagSystem = "system"
		tagAudit  = "audit"
		tagEvents = "events"
	)
	return []Route{
		// --- public -----------------------------------------------------------------------
		{Method: http.MethodGet, Path: "/api/v1/openapi.json", OperationID: "meta.openapi", Tag: tagSystem, Permission: PermNone,
			Summary: "OpenAPI 3.1 document of this API", Handler: s.handleOpenAPI},
		{Method: http.MethodGet, Path: "/api/v1/schemas/config", OperationID: "meta.config_schema", Tag: tagSystem, Permission: PermNone,
			Summary: "JSON Schema (draft 2020-12) of the appliance configuration document", Handler: s.handleConfigSchema},
		{Method: http.MethodGet, Path: "/api/v1/auth/setup", OperationID: "auth.setup_status", Tag: tagAuth, Permission: PermNone,
			Summary: "Whether first-boot credential setup is required", Response: SetupStatus{}, Handler: s.handleSetupStatus},
		{Method: http.MethodPost, Path: "/api/v1/auth/setup", OperationID: "auth.setup", Tag: tagAuth, Permission: PermNone,
			Summary:     "Set the first admin password (only while no admin has a credential)",
			Description: "Allowed without authentication only while setup is required. The user must be an enabled admin of the running configuration whose password_hash is a secret:// reference. Rate limited per source address.",
			Request:     SetupRequest{}, Handler: s.handleSetup},
		{Method: http.MethodPost, Path: "/api/v1/auth/login", OperationID: "auth.login", Tag: tagAuth, Permission: PermNone,
			Summary:     "Log in with a local user",
			Description: "Returns a bearer token and sets the gencore_session cookie (HttpOnly, SameSite=Strict). Cookie-authenticated mutating requests must send X-CSRF-Token. Five failures lock the account for 15 minutes; attempts are rate limited per source address.",
			Request:     LoginRequest{}, Response: LoginResponse{}, Handler: s.handleLogin},

		// --- session / self ---------------------------------------------------------------
		{Method: http.MethodGet, Path: "/api/v1/auth/session", OperationID: "auth.session", Tag: tagAuth, Permission: PermSelf,
			Summary: "Describe the calling principal and its permissions", Response: SessionInfo{}, Handler: s.handleSession},
		{Method: http.MethodPost, Path: "/api/v1/auth/logout", OperationID: "auth.logout", Tag: tagAuth, Permission: PermSelf, SessionOnly: true, Audit: true,
			Summary: "Revoke the current session", Handler: s.handleLogout},
		{Method: http.MethodPut, Path: "/api/v1/auth/password", OperationID: "auth.change_password", Tag: tagAuth, Permission: PermSelf, SessionOnly: true, Audit: true,
			Summary: "Change the caller's password (revokes the caller's other sessions)", Request: ChangePasswordRequest{}, Handler: s.handleChangePassword},

		{Method: http.MethodGet, Path: "/api/v1/auth/mfa", OperationID: "auth.mfa_status", Tag: tagAuth, Permission: PermSelf,
			Summary: "The caller's second-factor status", Response: MFAStatus{}, Handler: s.handleMFAStatus},
		{Method: http.MethodPost, Path: "/api/v1/auth/mfa/enroll", OperationID: "auth.mfa_enroll", Tag: tagAuth, Permission: PermSelf, SessionOnly: true, Audit: true,
			Summary: "Start TOTP enrolment (returns the secret once; confirm within 10 minutes)", Response: MFAEnrollResponse{}, Handler: s.handleMFAEnroll},
		{Method: http.MethodPost, Path: "/api/v1/auth/mfa/confirm", OperationID: "auth.mfa_confirm", Tag: tagAuth, Permission: PermSelf, SessionOnly: true, Audit: true,
			Summary: "Confirm enrolment with a code from the authenticator app", Request: MFAConfirmRequest{}, Response: MFAStatus{}, Handler: s.handleMFAConfirm},
		{Method: http.MethodDelete, Path: "/api/v1/auth/mfa", OperationID: "auth.mfa_disable", Tag: tagAuth, Permission: PermSelf, SessionOnly: true, Audit: true,
			Summary: "Disable the caller's second factor (password and current code required)", Request: MFADisableRequest{}, Handler: s.handleMFADisable},

		// --- user administration ------------------------------------------------------------
		{Method: http.MethodGet, Path: "/api/v1/auth/users", OperationID: "users.list", Tag: tagAuth, Permission: PermUsersManage,
			Summary: "List local users of the running configuration", Response: UserList{}, Handler: s.handleUsers},
		{Method: http.MethodPut, Path: "/api/v1/auth/users/{name}/password", OperationID: "users.reset_password", Tag: tagAuth, Permission: PermUsersManage, Audit: true,
			Summary: "Set a user's password (revokes that user's sessions)", Params: []Param{paramName}, Request: ResetPasswordRequest{}, Handler: s.handleResetPassword},
		{Method: http.MethodDelete, Path: "/api/v1/auth/users/{name}/mfa", OperationID: "users.reset_mfa", Tag: tagAuth, Permission: PermUsersManage, Audit: true,
			Summary: "Remove a user's second factor (lost device) and revoke their sessions", Params: []Param{paramName}, Handler: s.handleMFAReset},
		{Method: http.MethodDelete, Path: "/api/v1/auth/users/{name}/sessions", OperationID: "users.revoke_sessions", Tag: tagAuth, Permission: PermUsersManage, Audit: true,
			Summary: "Revoke all sessions of a user", Params: []Param{paramName}, Handler: s.handleRevokeUserSessions},
		{Method: http.MethodGet, Path: "/api/v1/auth/sessions", OperationID: "sessions.list", Tag: tagAuth, Permission: PermUsersManage,
			Summary: "List live sessions", Response: SessionList{}, Handler: s.handleSessions},
		{Method: http.MethodGet, Path: "/api/v1/auth/api-keys", OperationID: "apikeys.list", Tag: tagAuth, Permission: PermAPIKeysManage,
			Summary: "List API keys", Response: APIKeyList{}, Handler: s.handleAPIKeys},
		{Method: http.MethodPost, Path: "/api/v1/auth/api-keys", OperationID: "apikeys.create", Tag: tagAuth, Permission: PermAPIKeysManage, Audit: true, Status: http.StatusCreated,
			Summary: "Create an API key (the token is returned once)", Request: APIKeyCreateRequest{}, Response: APIKeyCreateResponse{}, Handler: s.handleAPIKeyCreate},
		{Method: http.MethodDelete, Path: "/api/v1/auth/api-keys/{id}", OperationID: "apikeys.delete", Tag: tagAuth, Permission: PermAPIKeysManage, Audit: true,
			Summary: "Revoke an API key", Params: []Param{paramKeyID}, Handler: s.handleAPIKeyDelete},

		// --- configuration --------------------------------------------------------------------
		{Method: http.MethodGet, Path: "/api/v1/config/status", OperationID: "config.status", Tag: tagConfig, Permission: PermConfigRead,
			Summary: "Running version, candidate presence, pending confirm and degraded state", Response: ConfigStatus{}, Handler: s.handleConfigStatus},
		{Method: http.MethodGet, Path: "/api/v1/config/running", OperationID: "config.running", Tag: tagConfig, Permission: PermConfigRead,
			Summary: "The running configuration", Response: ConfigDocument{}, Handler: s.handleConfigRunning},
		{Method: http.MethodGet, Path: "/api/v1/config/export", OperationID: "config.export", Tag: tagConfig, Permission: PermConfigRead, Audit: true,
			Summary: "Download the running configuration as a JSON file", Description: "Secrets are referenced (secret://), never included.", Response: appconfig.Config{}, Handler: s.handleConfigExport},
		{Method: http.MethodGet, Path: "/api/v1/config/candidate", OperationID: "config.candidate", Tag: tagConfig, Permission: PermConfigRead,
			Summary: "The candidate configuration with semantic validation findings", Response: CandidateResponse{}, Handler: s.handleCandidateGet},
		{Method: http.MethodPut, Path: "/api/v1/config/candidate", OperationID: "config.candidate_replace", Tag: tagConfig, Permission: PermConfigWrite, Audit: true,
			Summary: "Replace the candidate with a full document", Description: "The document is migrated to the current schema_version and decoded strictly (unknown fields are rejected). Semantic findings are returned but do not block storing the candidate.",
			Request: appconfig.Config{}, Response: CandidateResponse{}, Handler: s.handleCandidatePut},
		{Method: http.MethodPatch, Path: "/api/v1/config/candidate", OperationID: "config.candidate_patch", Tag: tagConfig, Permission: PermConfigWrite, Audit: true,
			Summary: "Apply an RFC 6902 JSON Patch to the candidate (or to the running document when none exists)",
			Request: JSONPatch{}, RequestMedia: "application/json-patch+json", Response: CandidateResponse{}, Handler: s.handleCandidatePatch},
		{Method: http.MethodDelete, Path: "/api/v1/config/candidate", OperationID: "config.candidate_discard", Tag: tagConfig, Permission: PermConfigWrite, Audit: true,
			Summary: "Discard the candidate", Handler: s.handleCandidateDelete},
		{Method: http.MethodPost, Path: "/api/v1/config/validate", OperationID: "config.validate", Tag: tagConfig, Permission: PermConfigWrite,
			Summary: "Validate the candidate (semantics + engine dry-runs)", Response: ValidateResponse{}, Handler: s.handleValidate},
		{Method: http.MethodPost, Path: "/api/v1/config/commit", OperationID: "config.commit", Tag: tagConfig, Permission: PermConfigCommit, Audit: true,
			Summary: "Commit the candidate", Description: "Validates, stores a new version and applies it. On apply failure the previous configuration is restored and the version is recorded with result failed (HTTP 500, code config.apply_failed). With confirm_timeout the commit reverts automatically unless confirmed.",
			Request: CommitRequest{}, Response: configstore.Version{}, Handler: s.handleCommit},
		{Method: http.MethodPost, Path: "/api/v1/config/confirm", OperationID: "config.confirm", Tag: tagConfig, Permission: PermConfigCommit, Audit: true,
			Summary: "Confirm a provisional commit", Response: configstore.Version{}, Handler: s.handleConfirm},
		{Method: http.MethodPost, Path: "/api/v1/config/rollback/{n}", OperationID: "config.rollback", Tag: tagConfig, Permission: PermConfigCommit, Audit: true,
			Summary: "Re-apply the document of version n as a new version", Params: []Param{paramN}, Request: CommitRequest{}, Response: configstore.Version{}, Handler: s.handleRollback},
		{Method: http.MethodGet, Path: "/api/v1/config/versions", OperationID: "config.versions", Tag: tagConfig, Permission: PermConfigRead,
			Summary: "List version metadata, newest first", Params: []Param{paramLimit, paramBefore}, Response: VersionList{}, Handler: s.handleVersions},
		{Method: http.MethodGet, Path: "/api/v1/config/versions/{n}", OperationID: "config.version", Tag: tagConfig, Permission: PermConfigRead,
			Summary: "A stored version with its document", Params: []Param{paramN}, Response: ConfigDocument{}, Handler: s.handleVersionGet},
		{Method: http.MethodGet, Path: "/api/v1/config/diff", OperationID: "config.diff", Tag: tagConfig, Permission: PermConfigRead,
			Summary: "Diff two documents (RFC 7386 merge patch + unified text)",
			Params: []Param{
				{Name: "from", In: "query", Description: "Base version (default: running)", Schema: map[string]any{"type": "integer", "minimum": 1}},
				{Name: "to", In: "query", Description: "Target version; 0 or absent = candidate", Schema: map[string]any{"type": "integer", "minimum": 0}},
			}, Response: configstore.Diff{}, Handler: s.handleDiff},

		// --- snapshots ---------------------------------------------------------------------------
		{Method: http.MethodGet, Path: "/api/v1/config/snapshots", OperationID: "snapshots.list", Tag: tagConfig, Permission: PermConfigRead,
			Summary: "Named snapshots (pointers to stored versions)", Response: SnapshotList{}, Handler: s.handleSnapshots},
		{Method: http.MethodPost, Path: "/api/v1/config/snapshots", OperationID: "snapshots.create", Tag: tagConfig, Permission: PermConfigWrite, Audit: true, Status: http.StatusCreated,
			Summary: "Name the running version", Request: SnapshotCreateRequest{}, Response: configstore.Snapshot{}, Handler: s.handleSnapshotCreate},
		{Method: http.MethodDelete, Path: "/api/v1/config/snapshots/{name}", OperationID: "snapshots.delete", Tag: tagConfig, Permission: PermConfigWrite, Audit: true,
			Summary: "Delete a snapshot (the version is kept)", Params: []Param{paramSnap}, Handler: s.handleSnapshotDelete},
		{Method: http.MethodPost, Path: "/api/v1/config/snapshots/{name}/restore", OperationID: "snapshots.restore", Tag: tagConfig, Permission: PermConfigWrite, Audit: true,
			Summary: "Load a snapshot's document as the candidate", Params: []Param{paramSnap}, Response: CandidateResponse{}, Handler: s.handleSnapshotRestore},

		// --- backup / restore / reset ------------------------------------------------------------
		{Method: http.MethodPost, Path: "/api/v1/system/backup", OperationID: "system.backup", Tag: tagSystem, Permission: PermSystemBackup, Audit: true,
			Summary: "Download a backup bundle", Description: "Returns a gencore-backup/1 JSON file. With include_secrets the bundle holds password hashes, secrets and API keys; it must then be encrypted (passphrase) and the caller must re-enter their password (sessions only).",
			Request: BackupRequest{}, Response: map[string]any{}, Handler: s.handleBackup},
		{Method: http.MethodPost, Path: "/api/v1/system/backup/inspect", OperationID: "system.backup_inspect", Tag: tagSystem, Permission: PermSystemBackup,
			Summary: "Read a bundle's manifest without restoring it", Request: map[string]any{}, Response: backup.Manifest{}, Handler: s.handleBackupInspect},
		{Method: http.MethodPost, Path: "/api/v1/system/restore", OperationID: "system.restore", Tag: tagSystem, Permission: PermSystemBackup, Audit: true,
			Summary:     "Restore a bundle as the candidate (default) or commit it",
			Description: "Body: the bundle. Encrypted bundles need the X-Backup-Passphrase header. ?mode=commit also requires config:commit; ?secrets=true and ?api_keys=true import credentials and require an interactive session.",
			Params: []Param{
				{Name: "mode", In: "query", Description: "candidate (default) or commit", Schema: map[string]any{"type": "string", "enum": []string{"candidate", "commit"}}},
				{Name: "secrets", In: "query", Description: "true to restore secrets from the bundle", Schema: map[string]any{"type": "boolean"}},
				{Name: "api_keys", In: "query", Description: "true to restore API keys from the bundle", Schema: map[string]any{"type": "boolean"}},
			}, Request: map[string]any{}, Response: RestoreResponse{}, Handler: s.handleRestore},
		{Method: http.MethodPost, Path: "/api/v1/system/factory-reset", OperationID: "system.factory_reset", Tag: tagSystem, Permission: PermSystemReset, SessionOnly: true, Audit: true,
			Summary:     "Factory reset: apply the factory document, wipe history, snapshots, secrets, API keys and sessions",
			Description: "Requires the caller's password and confirm=\"RESET\". The audit log is kept. After the reset first-boot setup is required again.",
			Request:     FactoryResetRequest{}, Response: FactoryResetResponse{}, Handler: s.handleFactoryReset},

		// --- system / audit / events ----------------------------------------------------------
		{Method: http.MethodGet, Path: "/api/v1/system/version", OperationID: "system.version", Tag: tagSystem, Permission: PermSystemRead,
			Summary: "Agent build information", Response: version.Info{}, Handler: s.handleVersion},
		{Method: http.MethodGet, Path: "/api/v1/system/health", OperationID: "system.health", Tag: tagSystem, Permission: PermSystemRead,
			Summary: "Readiness checks (vpp, config, ...)", Response: HealthResponse{}, Handler: s.handleHealth},
		{Method: http.MethodGet, Path: "/api/v1/system/dataplane", OperationID: "system.dataplane", Tag: tagSystem, Permission: PermSystemRead,
			Summary:     "VPP stats-segment snapshot: system rates, interfaces, non-zero error counters, buffer pools",
			Description: "Cached for 2 s and shared with the Prometheus exporter. 503 (dataplane.unavailable) while VPP is not running.",
			Response:    vppconn.Snapshot{}, Handler: s.handleDataplane},
		{Method: http.MethodGet, Path: "/api/v1/system/hardware", OperationID: "system.hardware", Tag: tagSystem, Permission: PermSystemRead,
			Summary: "Detected CPUs, memory and NICs with the product tier and the core/queue/hugepage plan (DP-02)", Response: HardwareInfo{}, Handler: s.handleHardware},
		{Method: http.MethodGet, Path: "/api/v1/system/central", OperationID: "system.central", Tag: tagSystem, Permission: PermSystemRead,
			Summary: "Link to Gencore Central: enrolment, last contact, Central configuration versions and the local override", Response: CentralInfo{}, Handler: s.handleCentral},
		{Method: http.MethodPut, Path: "/api/v1/system/central/override", OperationID: "system.central_override", Tag: tagSystem, Permission: PermSystemReset, Audit: true,
			Summary:     "Turn the local override on or off (refuse Central configuration and updates)",
			Description: "While on, configuration versions and update offers from Central are not applied and stay pending there; heartbeats, telemetry and certificate renewal continue (ADR-0023). Turning it off applies Central's desired configuration at the next heartbeat, replacing local changes. Admin only.",
			Request:     OverrideRequest{}, Response: CentralInfo{}, Handler: s.handleSetOverride},
		{Method: http.MethodGet, Path: "/api/v1/system/updates", OperationID: "system.updates", Tag: tagSystem, Permission: PermSystemRead,
			Summary:     "Software updates: installed versions, the update being applied, recent outcomes and a pending reboot",
			Description: "Updates arrive as offers from Gencore Central rollouts and are verified against the appliance's TUF root (ADR-0022). enabled=false with a reason when the appliance is not enrolled or has no trusted root.",
			Response:    UpdatesInfo{}, Handler: s.handleUpdates},
		{Method: http.MethodPost, Path: "/api/v1/system/updates/reboot", OperationID: "system.updates_reboot", Tag: tagSystem, Permission: PermSystemReset, SessionOnly: true, Audit: true,
			Summary:     "Reboot to finish an installed update",
			Description: "Only while an installed update waits for a reboot and no update is being applied (409 otherwise). Admin session only.",
			Status:      http.StatusAccepted, Handler: s.handleUpdatesReboot},
		{Method: http.MethodGet, Path: "/api/v1/firewall/rule-hits", OperationID: "firewall.rule_hits", Tag: "firewall", Permission: PermAnalyticsRead,
			Summary:     "Per-rule hit counters from the data plane",
			Description: "For allow rules: connections opened; for deny rules: packets dropped. Built-in parts (preamble, intra-zone, default) are listed after the policy rules. Counters restart with VPP (ADR-0030).",
			Response:    RuleHitsInfo{}, Handler: s.handleRuleHits},
		{Method: http.MethodGet, Path: "/api/v1/security/rulesets", OperationID: "security.rulesets", Tag: "firewall", Permission: PermAnalyticsRead,
			Summary:     "Managed Suricata rule feeds and their state",
			Description: "Per suricata-rules feed (security.feeds): last fetch attempt and success, categories, rules installed after the profiles' category filter, alerts turned into drops by drop_on_severity, and the last error (ADR-0037).",
			Response:    RulesetsInfo{}, Handler: s.handleRulesets},
		{Method: http.MethodGet, Path: "/api/v1/firewall/inspection", OperationID: "firewall.inspection", Tag: "firewall", Permission: PermAnalyticsRead,
			Summary:     "State of IDS/IPS inspection in the data plane (gsteer)",
			Description: "Whether Suricata is passing packets, which interfaces are inspected in copy (IDS) or inline (IPS) mode, and gsteer's counters since VPP started (ADR-0035). available=false when VPP has no gsteer plugin.",
			Response:    Inspection{}, Handler: s.handleInspection},
		{Method: http.MethodGet, Path: "/api/v1/firewall/deny-log", OperationID: "firewall.deny_log", Tag: "firewall", Permission: PermAnalyticsRead,
			Summary:     "State of denied-connection logging",
			Description: "Whether denied connections are logged (rules with a log mode, defaults.log), the limits, and since VPP started how many firewall drops were recorded, deduplicated, rate-limited or not inspected (ADR-0056). available=false when VPP has no gfw plugin.",
			Response:    DenyLogStatus{}, Handler: s.handleDenyLog},
		{Method: http.MethodGet, Path: "/api/v1/firewall/connections", OperationID: "firewall.connections", Tag: "firewall", Permission: PermAnalyticsRead,
			Summary:     "Live connections tracked by the data plane, with NAT translations",
			Description: "Stage 1 lists connections through NAT (nat44-ed sessions); see note (ADR-0030 §3).",
			Response:    ConnectionsInfo{}, Handler: s.handleConnections},
		{Method: http.MethodPost, Path: "/api/v1/firewall/connections/close", OperationID: "firewall.connection_close", Tag: "firewall", Permission: PermConfigCommit, Audit: true,
			Summary:     "End one live connection",
			Description: "Deletes the connection's NAT session; its replies can no longer be translated. 404 when no such connection exists.",
			Request:     ConnectionKey{}, Handler: s.handleCloseConnection},
		{Method: http.MethodGet, Path: "/api/v1/security/blocks", OperationID: "security.blocks", Tag: "firewall", Permission: PermAnalyticsRead,
			Summary:     "Addresses and flows blocked because of IDS alerts",
			Description: "Alert-driven blocking (ADR-0054): an alert that an IPS profile's block policy matches drops the rest of its flow in the data plane and, per the profile, blocks the source or destination address until a time. Flows: the latest 200, newest first. Counters restart with the agent.",
			Response:    BlocksInfo{}, Handler: s.handleBlocks},
		{Method: http.MethodPost, Path: "/api/v1/security/blocks/unblock", OperationID: "security.unblock", Tag: "firewall", Permission: PermConfigCommit, Audit: true,
			Summary:     "Remove an address block before it expires",
			Description: "Traffic to and from the address passes again, including flows its block cut; flows an alert blocked stay blocked until they end. 404 when the address is not blocked.",
			Request:     UnblockRequest{}, Handler: s.handleUnblock},
		{Method: http.MethodPost, Path: "/api/v1/system/support-bundle", OperationID: "system.support_bundle", Tag: tagSystem, Permission: PermSystemBackup, Audit: true,
			Summary:     "Download a redacted support bundle (tar.gz)",
			Description: "Versions, health, redacted configuration and history metadata, audit tail, hardware plan, data-plane counters, engine configs (passwords redacted, strongSwan secrets excluded), host facts, agent/engine logs and VPP show output. manifest.json lists files and collection errors.",
			Handler:     s.handleSupportBundle},
		{Method: http.MethodGet, Path: "/api/v1/analytics/dashboard", OperationID: "analytics.dashboard", Tag: "analytics", Permission: PermAnalyticsRead,
			Summary:     "Dashboard data: traffic by zone, top applications and clients, recent IDS alerts, 24 h totals",
			Description: "Fixed, parameterised read-only queries against ClickHouse. 503 (analytics.unavailable) while the store is unreachable.",
			Params:      []Param{{Name: "window", In: "query", Description: "Time window", Schema: map[string]any{"type": "string", "enum": []string{"15m", "1h", "6h", "24h", "7d"}, "default": "1h"}}},
			Response:    analytics.Dashboard{}, Handler: s.handleAnalyticsDashboard},
		{Method: http.MethodGet, Path: "/api/v1/analytics/sessions", OperationID: "analytics.sessions", Tag: "analytics", Permission: PermAnalyticsRead,
			Summary: "Correlated sessions, newest first (filters: window, ip, port, app, zone, verdict, user, q on SNI/host/user)",
			Params: append([]Param{
				{Name: "window", In: "query", Description: "15m, 1h, 6h, 24h (default) or 7d", Schema: map[string]any{"type": "string"}},
				{Name: "ip", In: "query", Description: "Source or destination address", Schema: map[string]any{"type": "string"}},
				{Name: "port", In: "query", Description: "Source or destination port", Schema: map[string]any{"type": "integer"}},
				{Name: "q", In: "query", Description: "Case-insensitive substring", Schema: map[string]any{"type": "string"}},
				{Name: "limit", In: "query", Description: "Page size (default 100, max 1000)", Schema: map[string]any{"type": "integer"}},
				{Name: "before", In: "query", Description: "Unix ms cursor from next_before", Schema: map[string]any{"type": "integer"}},
			},
				Param{Name: "app", In: "query", Description: "Application name", Schema: map[string]any{"type": "string"}},
				Param{Name: "zone", In: "query", Description: "In or out zone", Schema: map[string]any{"type": "string"}},
				Param{Name: "verdict", In: "query", Description: "allow, deny, reject or bypass", Schema: map[string]any{"type": "string"}},
				Param{Name: "user", In: "query", Description: "User name stamped on the traffic (exact)", Schema: map[string]any{"type": "string"}}),
			Response: SessionPage{}, Handler: s.handleSessionsExplorer},
		{Method: http.MethodGet, Path: "/api/v1/system/resources", OperationID: "system.resources", Tag: tagSystem, Permission: PermSystemRead,
			Summary:  "Host resources: uptime, load, memory, hugepages and the filesystems the appliance writes to",
			Response: sysinfo.Resources{}, Handler: s.handleResources},
		{Method: http.MethodPost, Path: "/api/v1/diagnostics/ping", OperationID: "diagnostics.ping", Tag: "diagnostics", Permission: PermConfigRead,
			Summary: "Ping a host from the data plane (the networks behind the data ports, not the management port)",
			Request: PingRequest{}, Response: ToolOutput{}, Handler: s.handlePing},
		{Method: http.MethodPost, Path: "/api/v1/diagnostics/traceroute", OperationID: "diagnostics.traceroute", Tag: "diagnostics", Permission: PermConfigRead,
			Summary: "Trace the route to a host from the data plane",
			Request: TracerouteRequest{}, Response: ToolOutput{}, Handler: s.handleTraceroute},
		{Method: http.MethodPost, Path: "/api/v1/diagnostics/capture", OperationID: "diagnostics.capture", Tag: "diagnostics", Permission: PermConfigWrite, Audit: true,
			Summary:     "Capture packets on a data-plane interface (both directions) and download them as a pcap file",
			Description: "Runs for the given seconds or until max_packets; one capture at a time (409 diagnostics.busy). The capture holds traffic contents: it is audited.",
			Request:     CaptureRequest{}, Handler: s.handleCapture},
		{Method: http.MethodPost, Path: "/api/v1/system/notifications/test", OperationID: "notifications.test", Tag: "system", Permission: PermConfigWrite, Audit: true,
			Summary:     "Send a test notification mail with the given settings (system.notifications; need not be committed)",
			Description: "502 notify.failed with the server's answer when the mail is not accepted.",
			Request:     appconfig.Notifications{}, Response: NotificationTestResult{}, Handler: s.handleNotificationTest},
		{Method: http.MethodGet, Path: "/api/v1/secrets", OperationID: "secrets.list", Tag: "secrets", Permission: PermConfigRead,
			Summary: "Configuration secrets (ids and where they are referenced; never values)", Response: SecretList{}, Handler: s.handleSecretsList},
		{Method: http.MethodPut, Path: "/api/v1/secrets/{id}", OperationID: "secrets.set", Tag: "secrets", Permission: PermConfigWrite, Audit: true,
			Summary:     "Store a secret value (VPN key, PSK, routing password); referenced from the configuration as secret://<id>",
			Description: "Write-only. Authentication secrets (password hashes, TOTP seeds) are refused (403 secrets.protected).",
			Params:      []Param{{Name: "id", In: "path", Description: "Secret id", Schema: map[string]any{"type": "string"}}},
			Request:     SecretSetRequest{}, Response: SecretInfo{}, Handler: s.handleSecretSet},
		{Method: http.MethodDelete, Path: "/api/v1/secrets/{id}", OperationID: "secrets.delete", Tag: "secrets", Permission: PermConfigWrite, Audit: true,
			Summary: "Delete a secret no configuration references (409 secrets.in_use otherwise)",
			Params:  []Param{{Name: "id", In: "path", Description: "Secret id", Schema: map[string]any{"type": "string"}}}, Handler: s.handleSecretDelete},
		{Method: http.MethodPost, Path: "/api/v1/secrets/{id}/wireguard-key", OperationID: "secrets.wireguard_generate", Tag: "secrets", Permission: PermConfigWrite, Audit: true,
			Summary: "Generate a WireGuard private key into the secret and return its public key (ADR-0040)",
			Params:  []Param{{Name: "id", In: "path", Description: "Secret id", Schema: map[string]any{"type": "string"}}},
			Request: WireGuardKeyRequest{}, Response: WireGuardPublic{}, Handler: s.handleWireGuardKeyGenerate},
		{Method: http.MethodGet, Path: "/api/v1/secrets/{id}/wireguard-key", OperationID: "secrets.wireguard_public", Tag: "secrets", Permission: PermConfigRead,
			Summary:  "The public key of a stored WireGuard private key",
			Params:   []Param{{Name: "id", In: "path", Description: "Secret id", Schema: map[string]any{"type": "string"}}},
			Response: WireGuardPublic{}, Handler: s.handleWireGuardPublic},
		{Method: http.MethodGet, Path: "/api/v1/identity/logins", OperationID: "identity.logins", Tag: "network", Permission: PermConfigRead,
			Summary:  "Who is logged in at which address, from RADIUS accounting (user-based rules)",
			Response: IdentityLogins{}, Handler: s.handleLogins},
		{Method: http.MethodGet, Path: "/api/v1/dhcp/leases", OperationID: "network.dhcp_leases", Tag: "network", Permission: PermConfigRead,
			Summary:  "Active leases of the DHCP server: address, MAC, host name, interface, expiry",
			Response: DHCPLeases{}, Handler: s.handleDHCPLeases},
		{Method: http.MethodGet, Path: "/api/v1/network/links", OperationID: "network.links", Tag: "network", Permission: PermConfigRead,
			Summary:  "Live state of the data-plane interfaces: administratively up, link (carrier) up, speed",
			Response: LinksStatus{}, Handler: s.handleLinks},
		{Method: http.MethodGet, Path: "/api/v1/network/bonds", OperationID: "network.bonds", Tag: "network", Permission: PermConfigRead,
			Summary:  "Live state of the bonds: link of each port, LACP partner and whether the port carries traffic",
			Response: BondsStatus{}, Handler: s.handleBonds},
		{Method: http.MethodGet, Path: "/api/v1/network/pppoe", OperationID: "network.pppoe", Tag: "network", Permission: PermConfigRead,
			Summary:  "Live state of the PPPoE WAN client: session, assigned address and the ISP's DNS servers",
			Response: PPPoEStatus{}, Handler: s.handlePPPoE},
		{Method: http.MethodGet, Path: "/api/v1/routing/status", OperationID: "routing.status", Tag: "network", Permission: PermConfigRead,
			Summary:  "Live state of BGP sessions and OSPF adjacencies",
			Response: routestate.Status{}, Handler: s.handleRoutingStatus},
		{Method: http.MethodGet, Path: "/api/v1/vpn/status", OperationID: "vpn.status", Tag: "vpn", Permission: PermConfigRead,
			Summary:  "Live state of IPsec connections (IKE SA up) and WireGuard peers (handshake done, endpoint)",
			Response: VPNStatus{}, Handler: s.handleVPNStatus},
		{Method: http.MethodPost, Path: "/api/v1/vpn/wireguard/keypair", OperationID: "vpn.wireguard_keypair", Tag: "vpn", Permission: PermConfigWrite, Audit: true,
			Summary:  "A fresh WireGuard key pair and pre-shared key for a client; nothing is stored",
			Response: WireGuardKeyPair{}, Handler: s.handleWireGuardKeyPair},
		{Method: http.MethodGet, Path: "/api/v1/analytics/applications", OperationID: "analytics.applications", Tag: "analytics", Permission: PermAnalyticsRead,
			Summary:  "Applications in a window: traffic, connections and distinct clients, with the throughput of the five largest over time",
			Params:   []Param{{Name: "window", In: "query", Description: "15m, 1h, 6h, 24h (default) or 7d", Schema: map[string]any{"type": "string"}}},
			Response: analytics.Applications{}, Handler: s.handleApplications},
		{Method: http.MethodGet, Path: "/api/v1/analytics/nat-log", OperationID: "analytics.nat_log", Tag: "analytics", Permission: PermAnalyticsRead, Audit: true,
			Summary: "NAT translations active in a time range: which inside client used a public address and port (ADR-0039)",
			Description: "Pairs NAT session create and delete events and adds the destination and client identity of the matching session. " +
				"Give at (one moment, searched two minutes either side) or from/to (at most 31 days; default the last 24 hours). Every search is audited.",
			Params: []Param{
				{Name: "at", In: "query", Description: "A moment: unix ms or RFC 3339", Schema: map[string]any{"type": "string"}},
				{Name: "from", In: "query", Description: "Range start: unix ms or RFC 3339", Schema: map[string]any{"type": "string"}},
				{Name: "to", In: "query", Description: "Range end: unix ms or RFC 3339", Schema: map[string]any{"type": "string"}},
				{Name: "public", In: "query", Description: "Translated (public) address", Schema: map[string]any{"type": "string"}},
				{Name: "public_port", In: "query", Description: "Translated (public) port", Schema: map[string]any{"type": "integer"}},
				{Name: "inside", In: "query", Description: "Inside (client) address", Schema: map[string]any{"type": "string"}},
				{Name: "port", In: "query", Description: "Inside (client) port", Schema: map[string]any{"type": "integer"}},
				{Name: "limit", In: "query", Description: "Maximum rows (default 100, max 1000)", Schema: map[string]any{"type": "integer"}},
			},
			Response: NATLogPage{}, Handler: s.handleNATLog},
		{Method: http.MethodGet, Path: "/api/v1/analytics/alerts", OperationID: "analytics.alerts", Tag: "analytics", Permission: PermAnalyticsRead,
			Summary: "IDS alerts, newest first (filters: window, ip, port, severity, q on signature/category)",
			Params: append([]Param{
				{Name: "window", In: "query", Description: "15m, 1h, 6h, 24h (default) or 7d", Schema: map[string]any{"type": "string"}},
				{Name: "ip", In: "query", Description: "Source or destination address", Schema: map[string]any{"type": "string"}},
				{Name: "port", In: "query", Description: "Source or destination port", Schema: map[string]any{"type": "integer"}},
				{Name: "q", In: "query", Description: "Case-insensitive substring", Schema: map[string]any{"type": "string"}},
				{Name: "limit", In: "query", Description: "Page size (default 100, max 1000)", Schema: map[string]any{"type": "integer"}},
				{Name: "before", In: "query", Description: "Unix ms cursor from next_before", Schema: map[string]any{"type": "integer"}},
			},
				Param{Name: "severity", In: "query", Description: "At least this severe (1 = most severe)", Schema: map[string]any{"type": "integer"}}),
			Response: AlertPage{}, Handler: s.handleAlertsExplorer},
		{Method: http.MethodGet, Path: "/api/v1/analytics/clients", OperationID: "analytics.clients", Tag: "analytics", Permission: PermAnalyticsRead,
			Summary:     "Clients by traffic with their latest identity (filters: window, ip, user, q on host name/MAC/user)",
			Description: "The user is the one stamped on the window's traffic (ADR-0055), else the identity table's.",
			Params: []Param{
				{Name: "window", In: "query", Description: "15m, 1h, 6h, 24h (default) or 7d", Schema: map[string]any{"type": "string"}},
				{Name: "ip", In: "query", Description: "Source or destination address", Schema: map[string]any{"type": "string"}},
				{Name: "port", In: "query", Description: "Source or destination port", Schema: map[string]any{"type": "integer"}},
				{Name: "user", In: "query", Description: "User name (exact)", Schema: map[string]any{"type": "string"}},
				{Name: "q", In: "query", Description: "Case-insensitive substring", Schema: map[string]any{"type": "string"}},
				{Name: "limit", In: "query", Description: "Page size (default 100, max 1000)", Schema: map[string]any{"type": "integer"}},
				{Name: "before", In: "query", Description: "Unix ms cursor from next_before", Schema: map[string]any{"type": "integer"}},
			}, Response: ClientPage{}, Handler: s.handleClientsExplorer},
		{Method: http.MethodGet, Path: "/api/v1/analytics/users", OperationID: "analytics.users", Tag: "analytics", Permission: PermAnalyticsRead,
			Summary:     "Users by traffic in a window: volume, connections, client addresses, top application, last seen",
			Description: "Users come from the identity sources (RADIUS accounting, ADR-0050) and are stamped on flows as they are collected (ADR-0055). Traffic without a logged-in user is not listed.",
			Params: []Param{
				{Name: "window", In: "query", Description: "15m, 1h, 6h, 24h (default) or 7d", Schema: map[string]any{"type": "string"}},
				{Name: "user", In: "query", Description: "User name (exact)", Schema: map[string]any{"type": "string"}},
				{Name: "q", In: "query", Description: "Case-insensitive substring of the user name", Schema: map[string]any{"type": "string"}},
				{Name: "limit", In: "query", Description: "Page size (default 100, max 1000)", Schema: map[string]any{"type": "integer"}},
			}, Response: UserPage{}, Handler: s.handleUsersExplorer},
		{Method: http.MethodGet, Path: "/api/v1/analytics/clients/{ip}", OperationID: "analytics.client", Tag: "analytics", Permission: PermAnalyticsRead,
			Summary: "One client: identity, upload/download timeline, top applications and destinations (with country/ASN), DPI risks, fingerprints, recent alerts",
			Params: []Param{
				{Name: "ip", In: "path", Description: "Client address (IPv4 or IPv6)", Schema: map[string]any{"type": "string"}},
				{Name: "window", In: "query", Description: "15m, 1h, 6h, 24h (default) or 7d", Schema: map[string]any{"type": "string"}},
			}, Response: analytics.ClientDetail{}, Handler: s.handleClientDetail},
		{Method: http.MethodGet, Path: "/api/v1/audit", OperationID: "audit.list", Tag: tagAudit, Permission: PermAuditRead,
			Summary: "Audit log entries, newest first", Params: []Param{paramLimit, paramBefore}, Response: AuditPage{}, Handler: s.handleAudit},
		{Method: http.MethodGet, Path: "/api/v1/audit/verify", OperationID: "audit.verify", Tag: tagAudit, Permission: PermAuditRead,
			Summary: "Re-hash the audit chain and report its integrity", Response: AuditVerifyResponse{}, Handler: s.handleAuditVerify},
		{Method: http.MethodGet, Path: "/api/v1/events", OperationID: "events.stream", Tag: tagEvents, Permission: PermEventsRead, WebSocket: true,
			Summary:     "WebSocket stream of configuration, health and data-plane events",
			Description: "Upgrade to WebSocket. The first message is type \"hello\"; subsequent messages are Event objects (config.* carry a configstore Event, vpp.state carries {state}). Slow consumers are disconnected with close code 1013.",
			Response:    EventMessage{}, Handler: s.handleEvents},
	}
}

// RouteTable returns the declared routes of a zero Server (for the OpenAPI CLI); handlers are
// bound to the receiver but never invoked.
func (s *Server) RouteTable() []Route { return s.routeTable() }
