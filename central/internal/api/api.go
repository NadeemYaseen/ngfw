// Package api is the Gencore Central HTTP API gateway (CEN-01). One route table drives routing,
// role checks, auditing and the OpenAPI document. Errors are RFC 9457 problem details.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/central/internal/alerting"
	"github.com/gencore/ngfw/central/internal/ca"
	"github.com/gencore/ngfw/central/internal/ingest"
	"github.com/gencore/ngfw/central/internal/release"
	"github.com/gencore/ngfw/central/internal/reporting"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/central/internal/wake"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/license"
	"github.com/gencore/ngfw/pkg/openapi"
	"github.com/gencore/ngfw/pkg/syslogfwd"
)

// APIVersion is the contract version of the Central API.
const APIVersion = "0.1.0"

// Role levels; a route requires at least MinRole.
const (
	RolePublic   = ""
	RoleAuditor  = "auditor"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

// RoleSelf routes need any authenticated principal (account self-service).
const RoleSelf = "self"

var roleLevel = map[string]int{RoleAuditor: 1, RoleOperator: 2, RoleAdmin: 3}

// Error is a problem-details body.
type Error struct {
	Type   string `json:"type" jsonschema:"required"`
	Title  string `json:"title" jsonschema:"required"`
	Status int    `json:"status" jsonschema:"required"`
	Code   string `json:"code" jsonschema:"required,description=Stable machine-readable error code"`
	Detail string `json:"detail,omitempty"`
	// Problems lists configuration validation findings (code config.invalid).
	Problems appconfig.Problems `json:"problems,omitempty"`
	// MFAMethods lists the second factors to offer (code auth.mfa_required): totp, webauthn.
	MFAMethods []string `json:"mfa_methods,omitempty"`
	// ReauthMethods lists how to re-authenticate (code auth.reauth_required): password, totp,
	// webauthn for a local user; sso for one who signs in through an identity provider.
	ReauthMethods []string `json:"reauth_methods,omitempty"`
}

type httpError struct {
	status int
	code   string
	detail string
}

func (e *httpError) Error() string { return e.code + ": " + e.detail }

func errf(status int, code, format string, a ...any) error {
	return &httpError{status: status, code: code, detail: fmt.Sprintf(format, a...)}
}

// Principal kinds.
const (
	KindToken  = "token"
	KindUser   = "user"
	KindDevice = "device"
)

// Principal is the authenticated caller.
type Principal struct {
	Kind string
	// TokenID is the API token id, the user id or the device id, by Kind.
	TokenID, Name string
	// Role is the global role ("" when the user has only group bindings).
	Role string
	// Groups maps device group id → role for group-scoped bindings (users only).
	Groups    map[string]string
	SessionID string
	MFA       bool
	// AuthAt is when a session's user last proved a credential (step-up, ADR-0159).
	AuthAt time.Time
	// Restricted sessions (admin without MFA while require_admin_mfa is on) may only use
	// self-service routes.
	Restricted bool
	// Tenant is the tenant a tenant principal or device belongs to; empty for provider
	// principals (CEN-09, ADR-0136).
	Tenant string
	// Scope is the tenant scope the request runs in (selectTenant).
	Scope  tenancy.Scope
	scoped bool
	// detail is what the handler adds to the audit entry.
	detail map[string]any
}

// level is the caller's role level for a device group (nil = ungrouped / fleet-wide).
func (p Principal) level(groupID *string) int {
	l := roleLevel[p.Role]
	if groupID != nil {
		l = max(l, roleLevel[p.Groups[*groupID]])
	}
	return l
}

// maxLevel is the caller's highest level in any scope.
func (p Principal) maxLevel() int {
	l := roleLevel[p.Role]
	for _, r := range p.Groups {
		l = max(l, roleLevel[r])
	}
	return l
}

// can reports whether the caller holds at least min for a group.
func (p Principal) can(min string, groupID *string) bool { return p.level(groupID) >= roleLevel[min] }

// global reports whether the caller holds at least min fleet-wide.
func (p Principal) global(min string) bool { return roleLevel[p.Role] >= roleLevel[min] }

type ctxKey struct{}

func principal(ctx context.Context) Principal {
	if p, ok := ctx.Value(ctxKey{}).(*Principal); ok {
		return *p
	}
	return Principal{}
}

// setActor names the actor of a public route (login) for the audit entry.
func setActor(r *http.Request, name string) {
	if p, ok := r.Context().Value(ctxKey{}).(*Principal); ok {
		p.Name = name
	}
}

func forbidden(p Principal, op string) error {
	return errf(http.StatusForbidden, "auth.forbidden", "%s may not %s in this scope", p.Name, op)
}

// Route is one API operation.
type Route struct {
	Method, Path, ID, Tag, Summary string
	MinRole                        string
	// Description is the longer explanation in the OpenAPI document.
	Description string
	// Scoped routes accept callers holding MinRole on any device group; the handler checks the
	// specific group. Other routes need MinRole globally.
	Scoped bool
	// SelfService routes stay available to restricted sessions.
	SelfService bool
	// StepUp routes need a recent sign-in (ADR-0159): a session that proved a credential within
	// ReauthWindow; API tokens are not asked.
	StepUp bool
	// SessionOnly routes need a user session (not an API token).
	SessionOnly       bool
	Audit             bool
	Request, Response any
	Status            int
	Params            []openapi.Param
	Handler           func(w http.ResponseWriter, r *http.Request) (any, error)
	RawSuccess        map[string]any
	// MaxBody overrides the default request body limit.
	MaxBody int64
	// Provider routes are installation-wide and only for provider principals; they run in the
	// all-tenant scope (ADR-0136 §5).
	Provider bool
}

// LicenseBackend stores licences and their assignments (ADR-0132).
type LicenseBackend interface {
	AddLicense(ctx context.Context, l *license.License, by string) (store.StoredLicense, error)
	ListLicenses(ctx context.Context) ([]store.StoredLicense, error)
	DeleteLicense(ctx context.Context, id string) error
	AssignLicense(ctx context.Context, deviceID, licenseID, by string, now time.Time) (store.LicenseAssignment, error)
	UnassignLicense(ctx context.Context, deviceID string) error
	LicenseAssignments(ctx context.Context) ([]store.LicenseAssignment, error)
	DeviceLicenseFile(ctx context.Context, deviceID string) (raw, sha string, err error)
	ManagedDevices(ctx context.Context) (int, error)
	DeviceManaged(ctx context.Context, deviceID string) (bool, error)
}

// Backend is what the API needs from the store.
type Backend interface {
	FlowSourceBackend
	RouterBackend
	LicenseBackend
	TenantBackend
	Ping(ctx context.Context) error
	Authenticate(ctx context.Context, secret string) (store.Token, error)
	ListGroups(ctx context.Context) ([]store.Group, error)
	CreateGroup(ctx context.Context, name, description string) (store.Group, error)
	DeleteGroup(ctx context.Context, id string) error
	ListDevices(ctx context.Context, f store.DeviceFilter) ([]store.Device, error)
	GetDevice(ctx context.Context, id string) (store.Device, error)
	CreateDevice(ctx context.Context, in store.DeviceInput) (store.Device, error)
	UpdateDevice(ctx context.Context, id string, p store.DevicePatch) (store.Device, error)
	DeleteDevice(ctx context.Context, id string) error
	CreateToken(ctx context.Context, name, role, createdBy string, ttl time.Duration) (store.Token, string, error)
	ListTokens(ctx context.Context) ([]store.Token, error)
	RevokeToken(ctx context.Context, id string) error
	CreateEnrollToken(ctx context.Context, name string, groupID *string, maxUses int, ttl time.Duration, autoApprove bool, createdBy string) (store.EnrollToken, string, error)
	ListEnrollTokens(ctx context.Context) ([]store.EnrollToken, error)
	RevokeEnrollToken(ctx context.Context, id string) error
	Enroll(ctx context.Context, req enroll.Request, sign store.Signer) (store.EnrollResult, error)
	ApproveDevice(ctx context.Context, id string, sign store.Signer) (store.Device, error)
	ResetEnrollment(ctx context.Context, id string) (store.Device, error)
	DeviceByCertificate(ctx context.Context, id, serial string) (store.Device, error)
	RenewCertificate(ctx context.Context, id, presented, csr string, sign store.Signer) (string, error)
	RecordHeartbeat(ctx context.Context, id string, hb enroll.Heartbeat) error
	GetEnrollToken(ctx context.Context, id string) (store.EnrollToken, error)
	CreateUser(ctx context.Context, username, displayName, email, passwordHash, createdBy string, bs []store.Binding) (store.User, error)
	GetUser(ctx context.Context, id string) (store.User, error)
	UserByName(ctx context.Context, username string) (store.User, store.Credentials, error)
	Credentials(ctx context.Context, id string) (store.Credentials, error)
	ListUsers(ctx context.Context) ([]store.User, error)
	UpdateUser(ctx context.Context, id string, p store.UserPatch) (store.User, error)
	SetBindings(ctx context.Context, id string, bs []store.Binding) (store.User, error)
	DeleteUser(ctx context.Context, id string) error
	CountGlobalAdmins(ctx context.Context, exceptUser string) (int, error)
	SetPassword(ctx context.Context, id, hash, keepSession string) error
	RecordLoginFailure(ctx context.Context, id string) error
	RecordLoginSuccess(ctx context.Context, id string) error
	UseTOTPStep(ctx context.Context, id string, step uint64) (bool, error)
	SetPendingTOTP(ctx context.Context, id, sealed string) error
	ActivateTOTP(ctx context.Context, id string) error
	ClearTOTP(ctx context.Context, id string) error
	SaveWebAuthnChallenge(ctx context.Context, userID, purpose string, session json.RawMessage) (string, error)
	TakeWebAuthnChallenge(ctx context.Context, id, purpose string) (string, json.RawMessage, error)
	AddWebAuthnCredential(ctx context.Context, userID, name string, credentialID []byte, record json.RawMessage, passkey bool, att store.WebAuthnAttestation) (store.WebAuthnKey, error)
	FIDOMetadataNumber(ctx context.Context) (int, error)
	AttestedModels(ctx context.Context) (map[string]int, error)
	GetFIDOMetadata(ctx context.Context, withBlob bool) (store.FIDOMetadata, error)
	SaveFIDOMetadata(ctx context.Context, m store.FIDOMetadata) (bool, error)
	WebAuthnCredentials(ctx context.Context, userID string) ([]store.WebAuthnCredential, error)
	TouchWebAuthnCredential(ctx context.Context, userID string, credentialID []byte, record json.RawMessage) error
	DeleteWebAuthnCredential(ctx context.Context, userID, id string) error
	ClearWebAuthn(ctx context.Context, userID string) error
	Setting(ctx context.Context, key string) (bool, error)
	SetSetting(ctx context.Context, key string, v bool) error
	CreateSession(ctx context.Context, userID string, mfa bool, srcIP, userAgent string, authAt time.Time) (store.Session, string, string, error)
	MarkAuthenticated(ctx context.Context, sessionID string) error
	UserProvider(ctx context.Context, userID string) (string, string, error)
	SessionByToken(ctx context.Context, secret string) (store.Session, store.User, error)
	ListSessions(ctx context.Context, userID string) ([]store.Session, error)
	DeleteSession(ctx context.Context, userID, id string) error
	GetProvider(ctx context.Context, id string) (store.OIDCProvider, error)
	ListProviders(ctx context.Context) ([]store.OIDCProvider, error)
	CreateProvider(ctx context.Context, in store.ProviderInput, seal func(id, secret string) (string, error)) (store.OIDCProvider, error)
	UpdateProvider(ctx context.Context, id string, in store.ProviderInput, seal func(id, secret string) (string, error)) (store.OIDCProvider, error)
	DeleteProvider(ctx context.Context, id string) error
	SaveOIDCState(ctx context.Context, state string, st store.OIDCState) error
	TakeOIDCState(ctx context.Context, state string) (store.OIDCState, error)
	CreateSAMLProvider(ctx context.Context, in store.SAMLProviderInput, entityID string) (store.SAMLProvider, error)
	UpdateSAMLProvider(ctx context.Context, id string, in store.SAMLProviderInput, entityID string) (store.SAMLProvider, error)
	GetSAMLProvider(ctx context.Context, id string) (store.SAMLProvider, error)
	ListSAMLProviders(ctx context.Context) ([]store.SAMLProvider, error)
	DeleteSAMLProvider(ctx context.Context, id string) error
	SaveSAMLRequest(ctx context.Context, relayState string, rq store.SAMLRequest) error
	TakeSAMLRequest(ctx context.Context, relayState string) (store.SAMLRequest, error)
	SAMLServiceKeys(ctx context.Context, gen func() (sealedKey, certPEM string, err error)) (store.SAMLKeys, error)
	PrepareSAMLKey(ctx context.Context, sealedKey, certPEM string) (store.SAMLKeys, error)
	ActivateSAMLKey(ctx context.Context) (store.SAMLKeys, error)
	CancelSAMLKey(ctx context.Context) (store.SAMLKeys, error)
	RetireSAMLKey(ctx context.Context) (store.SAMLKeys, error)
	UpsertFederatedUser(ctx context.Context, id store.FederatedIdentity) (store.User, error)
	ListTemplates(ctx context.Context) ([]store.Template, error)
	GetTemplate(ctx context.Context, id string) (store.Template, error)
	CreateTemplate(ctx context.Context, in store.TemplateInput, by string) (store.Template, error)
	UpdateTemplate(ctx context.Context, id string, in store.TemplateInput, by string) (store.Template, error)
	DeleteTemplate(ctx context.Context, id string) error
	ListPackages(ctx context.Context) ([]store.PolicyPackage, error)
	GetPackage(ctx context.Context, id string) (store.PolicyPackage, error)
	CreatePackage(ctx context.Context, in store.PackageInput, by string) (store.PolicyPackage, error)
	UpdatePackage(ctx context.Context, id string, in store.PackageInput, by string) (store.PolicyPackage, error)
	DeletePackage(ctx context.Context, id string) error
	GroupConfig(ctx context.Context, groupID string) (store.ConfigAssignment, error)
	SetGroupConfig(ctx context.Context, groupID string, a store.ConfigAssignment) (store.ConfigAssignment, error)
	DeviceConfig(ctx context.Context, deviceID string) (store.ConfigAssignment, error)
	SetDeviceConfig(ctx context.Context, deviceID string, a store.ConfigAssignment) (store.ConfigAssignment, error)
	CompileLayers(ctx context.Context, deviceID string) (store.Layers, error)
	CreateConfigVersion(ctx context.Context, deviceID string, v store.NewConfigVersion) (store.ConfigVersion, error)
	GetConfigVersion(ctx context.Context, deviceID string, n int, withDoc bool) (store.ConfigVersion, error)
	ListConfigVersions(ctx context.Context, deviceID string) ([]store.ConfigVersion, error)
	DesiredConfig(ctx context.Context, deviceID string, withDoc bool) (store.ConfigVersion, error)
	ListSecrets(ctx context.Context) ([]store.Secret, error)
	PutSecret(ctx context.Context, name, sealed, description, by string) (store.Secret, error)
	SecretUsers(ctx context.Context, name string) ([]string, error)
	DeleteSecret(ctx context.Context, name string) error
	DeviceSecrets(ctx context.Context, deviceID string) ([]store.SealedSecret, error)
	RecordApply(ctx context.Context, deviceID string, r store.ApplyReport) error
	TouchTelemetry(ctx context.Context, deviceID string) error
	AppendAudit(ctx context.Context, e store.AuditEntry) (store.AuditEntry, error)
	ListAudit(ctx context.Context, before int64, limit int) ([]store.AuditEntry, error)
	QueryAudit(ctx context.Context, f store.AuditFilter) ([]store.AuditEntry, error)
	EachAudit(ctx context.Context, f store.AuditFilter, fn func(store.AuditEntry) error) error
	ComplianceSummary(ctx context.Context) (store.Compliance, error)
	SettingJSON(ctx context.Context, key string, v any) (bool, error)
	SetSettingJSON(ctx context.Context, key string, v any) error
	ListChannels(ctx context.Context) ([]store.AlertChannel, error)
	GetChannel(ctx context.Context, id string) (store.AlertChannel, error)
	ListReportTemplates(ctx context.Context) ([]store.ReportTemplate, error)
	GetReportTemplate(ctx context.Context, id string) (store.ReportTemplate, error)
	CreateReportTemplate(ctx context.Context, in store.ReportTemplateInput, lastPeriod, by string) (store.ReportTemplate, error)
	UpdateReportTemplate(ctx context.Context, id string, in store.ReportTemplateInput, lastPeriod string) (store.ReportTemplate, error)
	DeleteReportTemplate(ctx context.Context, id string) error
	SaveChannel(ctx context.Context, id string, c store.AlertChannel, sealedSecret *string) (store.AlertChannel, error)
	DeleteChannel(ctx context.Context, id string) error
	ListRules(ctx context.Context) ([]store.AlertRule, error)
	SaveRule(ctx context.Context, id string, a store.AlertRule) (store.AlertRule, error)
	DeleteRule(ctx context.Context, id string) error
	ActiveAlerts(ctx context.Context) ([]store.Firing, error)
	ListAlertEvents(ctx context.Context, limit int) ([]store.AlertEvent, error)
	VerifyAudit(ctx context.Context) (int64, error)
	LinkSAMLSession(ctx context.Context, sessionID string, l store.SAMLSessionLink) error
	SAMLSession(ctx context.Context, sessionID string) (store.SAMLSessionLink, error)
	EndSAMLSessions(ctx context.Context, providerID, nameID string, sessionIndexes []string) (int, error)
	SaveSAMLLogoutRequest(ctx context.Context, requestID, providerID string) error
	TakeSAMLLogoutRequest(ctx context.Context, requestID string) (string, error)
}

// providerOnly are the installation-wide routes of other files that only provider principals
// may use (ADR-0136 §5): sign-in configuration, security-key policy and release publishing.
// Tenant management, provider users, tokens and audit, and the security and audit-forwarding
// settings set Provider in their own route tables.
var providerOnly = map[string]bool{
	"oidc_providers.list": true, "oidc_providers.create": true, "oidc_providers.update": true, "oidc_providers.delete": true,
	"saml_providers.list": true, "saml_providers.create": true, "saml_providers.update": true, "saml_providers.delete": true,
	"saml_sp_keys.get": true, "saml_sp_keys.prepare": true, "saml_sp_keys.activate": true, "saml_sp_keys.cancel": true, "saml_sp_keys.retire": true,
	"settings.webauthn_attestation_get": true, "settings.webauthn_attestation_put": true,
	"settings.fido_metadata_get": true, "settings.fido_metadata_put": true, "settings.fido_metadata_refresh": true,
	"releases.online_key": true, "releases.install_root": true, "releases.upload_metadata": true, "releases.upload_blob": true,
}

// Options configures the server.
type Options struct {
	Backend Backend
	// CA enables enrolment and the device listener (nil: those routes answer 503).
	CA *ca.CA
	// Seal protects TOTP secrets (nil: MFA enrolment answers 503).
	Seal    *seal.Box
	Logger  *slog.Logger
	Version string
	// PublicURL is Central's external base URL (OIDC redirect URI, WebAuthn relying party, SAML
	// entity ID); empty disables OIDC, WebAuthn and SAML sign-in.
	PublicURL string
	// HTTPClient is used for identity-provider calls (default http.DefaultClient).
	HTTPClient *http.Client
	// UI is the web build (web/dist); when it holds central.html the UI is served at /.
	UI fs.FS
	// Ingest forwards device telemetry to ClickHouse (nil: the telemetry route answers 503).
	Ingest *ingest.Gateway
	// Forwarder sends audit entries to SIEM targets (nil: forwarding disabled).
	Forwarder *syslogfwd.Forwarder
	// Alerts delivers channel test notifications (nil: the test route answers 503).
	Alerts *alerting.Engine
	// Reports generates and delivers fleet reports (nil: report routes answer 503).
	Reports *reporting.Service
	// Release is the release service (nil: release routes answer 503).
	Release *release.Service
	// HeartbeatInterval is the interval devices are asked to use (default 60 s; 10 s to 1 h).
	HeartbeatInterval time.Duration
	// Flows enables the third-party flow collector routes (TEL-09, ADR-0125).
	Flows FlowsOptions
	// FIDOMetadataURL serves the FIDO MDS3 blob (default DefaultFIDOMetadataURL, ADR-0115).
	FIDOMetadataURL string
	// FIDOMetadataRoot replaces FIDO's MDS trust anchor (base64 DER; tests only).
	FIDOMetadataRoot string
	// LicenseKeys verify uploaded licence files (license.TrustedKeys; DOC-04, ADR-0132).
	LicenseKeys license.Keyring
	// Wake serves the devices' wait long-poll (nil: it answers 503; ADR-0157).
	Wake *wake.Hub
	// IPDR serves subscriber lookups and cases (nil: its routes answer 503; ADR-0183).
	IPDR *ipdr.Service
	// Routers receives what routers send for it.
	Routers RoutersOptions
}

// Server serves the operator API and the device listener.
type Server struct {
	b          Backend
	box        *seal.Box
	limiter    *ipLimiter
	publicURL  string
	httpClient *http.Client
	ingest     *ingest.Gateway
	fwd        *syslogfwd.Forwarder
	alerts     *alerting.Engine
	release    *release.Service
	reports    *reporting.Service
	fb         FlowSourceBackend
	flows      FlowsOptions
	heartbeat  time.Duration
	touched    sync.Map // device id → time.Time of the last TouchTelemetry
	oidc       oidcCache
	samlKey    samlKeyCache
	mds        mdsState
	ca         *ca.CA
	log        *slog.Logger
	routes     []Route // operator API
	devRoutes  []Route // device listener
	mux        *http.ServeMux
	deviceMux  *http.ServeMux
	maxBody    int64
	version    string
	// licenseKeys verify licence files (ADR-0132).
	licenseKeys license.Keyring
	wake        *wake.Hub
	ipdr        *ipdr.Service
	rb          RouterBackend
	routersOpt  RoutersOptions
}

// New builds the server.
func New(o Options) *Server {
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	s := &Server{b: o.Backend, box: o.Seal, limiter: newIPLimiter(), ca: o.CA, log: log.With("component", "api"),
		mux: http.NewServeMux(), deviceMux: http.NewServeMux(), maxBody: 1 << 20, version: o.Version,
		publicURL: strings.TrimRight(o.PublicURL, "/"), httpClient: o.HTTPClient, ingest: o.Ingest, fwd: o.Forwarder, alerts: o.Alerts, release: o.Release, reports: o.Reports, oidc: oidcCache{m: map[string]cachedProvider{}}}
	s.mds.url, s.mds.root = o.FIDOMetadataURL, o.FIDOMetadataRoot
	s.fb, s.flows = o.Backend, o.Flows
	s.licenseKeys = o.LicenseKeys
	s.wake = o.Wake
	s.ipdr, s.rb, s.routersOpt = o.IPDR, o.Backend, o.Routers
	s.heartbeat = o.HeartbeatInterval
	if s.heartbeat < 10*time.Second || s.heartbeat > time.Hour {
		s.heartbeat = HeartbeatInterval
	}
	s.routes = append(append(append(append(s.routeTable(), s.enrollmentRoutes()...), s.iamRoutes()...), s.oidcRoutes()...), append(append(s.configRoutes(), append(s.auditRoutes(), s.secretRoutes()...)...), s.alertRoutes()...)...)
	s.routes = append(append(append(s.routes, s.releaseRoutes()...), s.rolloutRoutes()...), append(append(append(append(append(s.webauthnRoutes(), s.reauthRoutes()...), s.configRolloutRoutes()...), s.libraryRoutes()...), s.samlRoutes()...), s.samlKeyRoutes()...)...)
	s.routes = append(append(append(s.routes, s.attestationRoutes()...), s.reportRoutes()...), s.flowRoutes()...)
	s.routes = append(append(s.routes, s.licenseRoutes()...), s.tenantRoutes()...)
	for _, k := range []accountKind{tenantAccounts, providerAccounts} {
		s.routes = append(append(s.routes, s.userRoutes(k)...), s.tokenRoutes(k)...)
	}
	s.routes = append(append(s.routes, s.providerAuditRoutes()...), s.ipdrRoutes()...)
	s.routes = append(s.routes, s.routerRoutes()...)
	for i := range s.routes {
		if providerOnly[s.routes[i].ID] {
			s.routes[i].Provider = true
		}
	}
	s.devRoutes = append(append(append(s.deviceRoutes(), s.deviceConfigRoutes()...), s.telemetryRoutes()...), append(s.deviceReleaseRoutes(), s.deviceSecretRoutes()...)...)
	s.devRoutes = append(s.devRoutes, s.deviceLicenseRoutes()...)
	notFound := func(w http.ResponseWriter, r *http.Request) {
		writeError(w, errf(http.StatusNotFound, "request.not_found", "no route for %s %s", r.Method, r.URL.Path))
	}
	for _, rt := range s.routes {
		s.mux.Handle(rt.Method+" "+rt.Path, s.wrap(rt))
	}
	s.mux.HandleFunc("/api/", notFound)
	if HasCentralUI(o.UI) {
		s.mux.Handle("/", uiHandler(o.UI))
	} else {
		s.mux.HandleFunc("/", notFound)
	}
	for _, rt := range s.devRoutes {
		s.deviceMux.Handle(rt.Method+" "+rt.Path, s.wrap(rt))
	}
	s.deviceMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, Health{Status: "ok", Version: s.version})
	})
	s.deviceMux.HandleFunc("/", notFound)
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	s.mux.ServeHTTP(w, r)
}

// statusWriter records whether a handler wrote its own response.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func written(w http.ResponseWriter) bool {
	sw, ok := w.(*statusWriter)
	return ok && sw.status != 0
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) wrap(rt Route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		w = &statusWriter{ResponseWriter: w}
		limit := s.maxBody
		if rt.ID == "device.telemetry" {
			limit = ingest.MaxCompressed
		}
		if rt.MaxBody > 0 {
			limit = rt.MaxBody
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		p, err := s.authenticate(r, rt)
		var out any
		if err == nil {
			pp := &p
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, pp))
			if r, err = s.selectTenant(r, rt, pp); err == nil {
				out, err = rt.Handler(w, r)
			}
			p = *pp
		} else if p.Kind != "" && p.Kind != KindDevice {
			// Refused after authentication: audit the refusal in the tenant it was aimed at.
			_, _ = s.selectTenant(r, rt, &p)
		}
		status := rt.Status
		if status == 0 {
			status = http.StatusOK
			if out == nil {
				status = http.StatusNoContent
			}
		}
		if rw, ok := w.(*statusWriter); ok && rw.status != 0 && err == nil && out == nil {
			status = rw.status
		}
		if err != nil {
			status = writeError(w, err)
		} else if out != nil {
			writeJSON(w, status, out)
		} else if rt.RawSuccess == nil && !written(w) {
			w.WriteHeader(status)
		}
		// Anonymous 401s are not audited (scanners would flood the log); a presented but invalid
		// token and every 403 are.
		denied := status == http.StatusForbidden || (status == http.StatusUnauthorized && r.Header.Get("Authorization") != "")
		// Malformed bodies on public routes (the enrolment endpoint) are scanner noise, not events.
		junk := rt.MinRole == RolePublic && (status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge)
		if (rt.Audit || denied) && !junk {
			s.audit(r, rt, p, status)
		}
		s.log.Debug("request", "op", rt.ID, "status", status, "dur", time.Since(start))
	})
}

func (s *Server) authenticate(r *http.Request, rt Route) (Principal, error) {
	if rt.MinRole == RolePublic {
		return Principal{}, nil
	}
	if rt.MinRole == RoleDevice {
		p, _, err := s.deviceFromTLS(r)
		return p, err
	}
	p, err := s.credential(r)
	if err != nil {
		return p, err
	}
	switch {
	case rt.SessionOnly && p.Kind != KindUser:
		return p, errf(http.StatusForbidden, "auth.session_only", "%s needs a user session, not an API token", rt.ID)
	case rt.MinRole == RoleIPDR && !ipdrAllowed(p):
		return p, errf(http.StatusForbidden, "auth.forbidden", "%s may not %s (needs the ipdr or admin role)", p.Name, rt.ID)
	case p.Restricted && !rt.SelfService:
		return p, errf(http.StatusForbidden, "auth.mfa_enrollment_required", "administrators must enrol a second factor before using Central (POST /api/v1/auth/mfa/totp)")
	case rt.MinRole == RoleSelf, rt.MinRole == RoleIPDR:
		return p, nil
	case rt.Scoped && p.maxLevel() < roleLevel[rt.MinRole], !rt.Scoped && !p.global(rt.MinRole):
		return p, errf(http.StatusForbidden, "auth.forbidden", "%s may not %s (needs %s%s)", p.Name, rt.ID, rt.MinRole, map[bool]string{true: " on a device group", false: " globally"}[rt.Scoped])
	}
	if rt.StepUp {
		return p, s.stepUpFor(r, p, rt.ID)
	}
	return p, nil
}

// credential resolves the bearer token (API token or session) or the session cookie.
func (s *Server) credential(r *http.Request) (Principal, error) {
	secret, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !bearer || secret == "" {
		c, err := r.Cookie(SessionCookie)
		if err != nil || c.Value == "" {
			return Principal{}, errf(http.StatusUnauthorized, "auth.missing", "sign in or send an API token (Authorization: Bearer gct_…)")
		}
		secret = c.Value
	}
	if strings.HasPrefix(secret, store.SessionPrefix) {
		sess, u, err := s.b.SessionByToken(r.Context(), secret)
		if errors.Is(err, store.ErrNotFound) {
			return Principal{}, errf(http.StatusUnauthorized, "auth.session_expired", "the session is unknown, expired or revoked; sign in again")
		}
		if err != nil {
			return Principal{}, err
		}
		if !bearer && r.Method != http.MethodGet && r.Method != http.MethodHead && !sess.CSRFMatches(r.Header.Get(CSRFHeader)) {
			return Principal{}, errf(http.StatusForbidden, "auth.csrf", "cookie-authenticated changes must send %s", CSRFHeader)
		}
		p := Principal{Kind: KindUser, TokenID: u.ID, Name: u.Username, Groups: map[string]string{}, SessionID: sess.ID, MFA: sess.MFA, AuthAt: sess.AuthenticatedAt}
		if u.TenantID != nil {
			p.Tenant = *u.TenantID
		}
		admin := false
		for _, b := range u.Bindings {
			if b.GroupID == nil {
				p.Role = b.Role
			} else {
				p.Groups[*b.GroupID] = b.Role
			}
			admin = admin || b.Role == RoleAdmin
		}
		// A session is second-factor verified by a local TOTP at login or by a trusted IdP (ADR-0017 §6).
		if admin && !u.MFAEnabled && !sess.MFA {
			if req, err := s.b.Setting(r.Context(), "require_admin_mfa"); err == nil && req {
				p.Restricted = true
			}
		}
		return p, nil
	}
	tok, err := s.b.Authenticate(r.Context(), secret)
	if errors.Is(err, store.ErrNotFound) {
		return Principal{}, errf(http.StatusUnauthorized, "auth.invalid", "the token is unknown, expired or revoked")
	}
	if err != nil {
		return Principal{}, err
	}
	p := Principal{Kind: KindToken, TokenID: tok.ID, Name: tok.Name, Role: tok.Role}
	if tok.TenantID != nil {
		p.Tenant = *tok.TenantID
	}
	return p, nil
}

func (s *Server) audit(r *http.Request, rt Route, p Principal, status int) {
	if s.b == nil {
		return // document generation and database-free tests
	}
	result := "success"
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		result = "denied"
	case status >= 400:
		result = "failure"
	}
	actor := p.Name
	if actor == "" {
		actor = "anonymous"
	}
	target := r.PathValue("id")
	method := p.Kind
	if method == "" {
		method = "anonymous"
	}
	if rt.ID == "auth.login" {
		method = "password"
	}
	if rt.MinRole == RoleDevice || strings.HasPrefix(rt.Path, "/enroll/") {
		method = "device"
		if target == "" && p.TokenID != "" {
			target = p.TokenID
		}
	}
	ctx, cancel := context.WithTimeout(auditScope(context.WithoutCancel(r.Context()), p), 5*time.Second)
	defer cancel()
	var detail json.RawMessage
	if len(p.detail) > 0 {
		detail, _ = json.Marshal(p.detail)
	}
	e, err := s.b.AppendAudit(ctx, store.AuditEntry{Detail: detail, Actor: actor, Method: method, Action: rt.ID, Target: target, Result: result, Status: status, SourceIP: clientIP(r)})
	if err != nil {
		s.log.Error("audit append failed", "op", rt.ID, "err", err)
		return
	}
	s.forwardAudit(e)
}

func writeError(w http.ResponseWriter, err error) int {
	var pe *problemsError
	if errors.As(err, &pe) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(pe.status)
		_ = json.NewEncoder(w).Encode(Error{Type: "about:blank", Title: http.StatusText(pe.status), Status: pe.status, Code: pe.code, Detail: pe.detail, Problems: pe.Problems})
		return pe.status
	}
	var re *reauthRequiredError
	if errors.As(err, &re) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(re.status)
		_ = json.NewEncoder(w).Encode(Error{Type: "about:blank", Title: http.StatusText(re.status), Status: re.status, Code: re.code, Detail: re.detail, ReauthMethods: re.Methods})
		return re.status
	}
	var me *mfaRequiredError
	if errors.As(err, &me) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(me.status)
		_ = json.NewEncoder(w).Encode(Error{Type: "about:blank", Title: http.StatusText(me.status), Status: me.status, Code: me.code, Detail: me.detail, MFAMethods: me.Methods})
		return me.status
	}
	var he *httpError
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &he):
	case errors.As(err, &mbe):
		he = &httpError{http.StatusRequestEntityTooLarge, "request.too_large", "the request body exceeds the size limit"}
	case errors.Is(err, store.ErrNotFound):
		he = &httpError{http.StatusNotFound, "resource.not_found", "no such resource"}
	case errors.Is(err, store.ErrConflict):
		he = &httpError{http.StatusConflict, "resource.conflict", err.Error()}
	case errors.Is(err, store.ErrInvalid):
		he = &httpError{http.StatusUnprocessableEntity, "resource.invalid", err.Error()}
	default:
		slog.Default().Error("internal error", "err", err)
		he = &httpError{http.StatusInternalServerError, "internal", "an unexpected error occurred"}
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(he.status)
	_ = json.NewEncoder(w).Encode(Error{Type: "about:blank", Title: http.StatusText(he.status), Status: he.status, Code: he.code, Detail: he.detail})
	return he.status
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return errf(http.StatusBadRequest, "request.bad_json", "invalid JSON body: %v", err)
	}
	return nil
}

func queryInt(r *http.Request, name string) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, errf(http.StatusBadRequest, "request.bad_query", "%s must be a non-negative integer", name)
	}
	return n, nil
}

var tenantParam = openapi.Param{Name: TenantHeader, In: "header",
	Description: "Tenant to work in, for provider principals (default: the default tenant); tenant principals may only name their own (CEN-09)",
	Schema:      map[string]any{"type": "string", "format": "uuid"}}

// OpenAPI renders the document for this server's routes.
func (s *Server) OpenAPI() ([]byte, error) {
	return GenerateOpenAPI(append(append([]Route{}, s.routes...), s.devRoutes...))
}

// GenerateOpenAPI renders the document for a route table.
func GenerateOpenAPI(routes []Route) ([]byte, error) {
	ops := make([]openapi.Operation, 0, len(routes))
	for _, rt := range routes {
		op := openapi.Operation{
			Method: rt.Method, Path: rt.Path, ID: rt.ID, Summary: rt.Summary, Tag: rt.Tag,
			Public: rt.MinRole == RolePublic, Permission: rt.MinRole, Audited: rt.Audit,
			Request: rt.Request, Response: rt.Response, Status: rt.Status, Params: rt.Params, RawSuccess: rt.RawSuccess,
		}
		if rt.MinRole == RoleDevice {
			op.Security = deviceSecurity
		}
		op.SessionOnly = rt.SessionOnly
		op.Description = rt.Description
		if rt.Scoped {
			op.Description = "Group-scoped: callers holding the role on a device group see and change only that group's resources."
		}
		if rt.Provider {
			op.Description = "Provider only: installation-wide, for principals of the provider operating Central (not tenant users or tokens); runs across every tenant."
		} else if rt.MinRole != RolePublic && rt.MinRole != RoleDevice {
			// Tenant-scoped (ADR-0136 §4): provider principals choose the tenant.
			op.Params = append(append([]openapi.Param{}, op.Params...), tenantParam)
			op.NotFound = true
		}
		if rt.StepUp {
			op.Description = strings.TrimSpace(op.Description + " Needs a recent sign-in: a session that authenticated more than five minutes ago gets 403 auth.reauth_required (POST /api/v1/auth/reauth, ADR-0159).")
		}
		if rt.ID == "auth.login" {
			op.Errors = append(op.Errors, "TooManyRequests", "ServiceUnavailable")
		}
		if rt.ID == "alert_channels.test" {
			op.Errors = append(op.Errors, "ServiceUnavailable", "BadGateway")
		}
		if rt.ID == "alert_channels.test" {
			op.Errors = append(op.Errors, "ServiceUnavailable", "BadGateway")
		}
		if rt.ID == "device.telemetry" {
			op.Errors = append(op.Errors, "TooManyRequests", "ServiceUnavailable", "UnprocessableEntity", "RequestEntityTooLarge", "NotFound")
			op.RequestMedia = "application/x-ndjson"
		}
		if rt.ID == "auth.oidc_start" || rt.ID == "auth.oidc_callback" {
			op.Errors = append(op.Errors, "ServiceUnavailable", "BadGateway")
		}
		if rt.ID == "auth.totp_setup" || rt.ID == "auth.totp_confirm" {
			op.Errors = append(op.Errors, "ServiceUnavailable")
		}
		if rt.Tag == "ipdr" {
			op.Errors = append(op.Errors, "ServiceUnavailable")
		}
		if rt.Tag == "device-channel" {
			op.Description = "Served on the device listener (default :8443, TLS 1.3, CA-issued server certificate), not on the operator API."
		}
		if rt.Tag == "device-channel" || rt.ID == "ca.get" || rt.ID == "enrollment_tokens.create" || rt.ID == "devices.approve" {
			op.Errors = append(op.Errors, "ServiceUnavailable")
		}
		if rt.ID == "meta.ready" {
			op.Errors = []string{"ServiceUnavailable"}
		}
		ops = append(ops, op)
	}
	return openapi.Generate(openapi.Document{
		Title:       "Gencore Central API",
		Version:     APIVersion,
		Description: "Fleet management API of Gencore Central: users and sign-in, device inventory and groups, enrolment, API tokens and the audit log; plus the device channel served on the separate device listener. Authenticate with an API token or session token (Authorization: Bearer …) or the browser session cookie. `x-gencore-permission` is the minimum role (auditor < operator < admin; `ipdr` = that role or admin; `self` = any signed-in caller); group-scoped operations accept that role on the resource's device group. Errors use RFC 9457 problem details with a stable `code`.",
		Servers:     []map[string]any{{"url": "/", "description": "This Central instance"}},
		SecuritySchemes: map[string]any{
			"bearerAuth":    map[string]any{"type": "http", "scheme": "bearer", "description": "API token (gct_…) from `gencore-central create-token` or POST /api/v1/tokens, or a session token (gcs_…) from POST /api/v1/auth/login"},
			"sessionCookie": map[string]any{"type": "apiKey", "in": "cookie", "name": SessionCookie, "description": "Browser session from POST /api/v1/auth/login; changes must also send " + CSRFHeader},
			"deviceCert":    map[string]any{"type": "mutualTLS", "description": "Device certificate issued at enrolment (URI SAN urn:gencore:device:<uuid>); the device must be active and the certificate current"},
		},
		PackagePrefixes: map[string]string{"ipdr": "IPDR"},
		Security:        []map[string][]string{{"bearerAuth": {}}, {"sessionCookie": {}}},
		ErrorType:       Error{},
		ErrorResponses: map[string]string{
			"BadRequest":            "Malformed request (code request.*)",
			"TooManyRequests":       "Too many login attempts or account locked (Retry-After)",
			"Unauthorized":          "Missing or invalid credential (auth.missing, auth.invalid, auth.session_expired, auth.invalid_credentials, auth.mfa_required, auth.invalid_otp)",
			"Forbidden":             "Role below the operation's minimum or outside the caller's group scope (auth.forbidden), CSRF failure (auth.csrf), or MFA enrolment required (auth.mfa_enrollment_required)",
			"NotFound":              "No such resource",
			"Conflict":              "Duplicate name or id (resource.conflict) or a state conflict such as removing the last administrator (iam.last_admin)",
			"UnprocessableEntity":   "A field failed validation (code resource.invalid)",
			"RequestEntityTooLarge": "Body exceeds 1 MiB",
			"InternalServerError":   "Unexpected failure",
			"ServiceUnavailable":    "The database is not reachable, or the device CA, secrets key or public URL is not configured",
			"BadGateway":            "The identity provider is unreachable or misconfigured (oidc.discovery_failed)",
		},
	}, ops)
}
