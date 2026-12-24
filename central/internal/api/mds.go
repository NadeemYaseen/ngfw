package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/go-webauthn/webauthn/metadata/providers/memory"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/go-webauthn/x/revoke"
	"github.com/google/uuid"

	"github.com/gencore/ngfw/central/internal/store"
)

// Authenticator attestation policy and the FIDO Metadata Service (ADR-0115).

const (
	attestationPolicyKey = "webauthn_attestation"
	// DefaultFIDOMetadataURL serves the MDS3 blob.
	DefaultFIDOMetadataURL = "https://mds3.fidoalliance.org/"
	// fidoMetadataGrace is how long past its next update a blob still counts as current.
	fidoMetadataGrace = 30 * 24 * time.Hour
	// maxFIDOMetadata bounds a downloaded or uploaded blob (about 8 MB today).
	maxFIDOMetadata = 64 << 20
	// mdsRecheck is how often a replica looks for a newer stored blob.
	mdsRecheck = time.Minute
)

func init() {
	// Revocation lookups for the blob's and attestations' certificates use this client; the
	// library's default has no timeout, which would hang an air-gapped Central.
	revoke.HTTPClient = &http.Client{Timeout: 10 * time.Second}
}

// AttestationPolicy decides which authenticators may be registered (ADR-0115).
type AttestationPolicy struct {
	// RequireAttestation admits only keys that prove their model against the FIDO metadata
	// (synced passkeys cannot).
	RequireAttestation bool `json:"require_attestation"`
	// AllowedAAGUIDs, when not empty, admits only these models (needs RequireAttestation).
	AllowedAAGUIDs []string `json:"allowed_aaguids" jsonschema:"maxItems=100"`
	// DownloadMetadata lets Central fetch the FIDO metadata daily while attestation is
	// required; off for sites that upload it.
	DownloadMetadata bool `json:"download_metadata"`
}

var reAAGUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (p *AttestationPolicy) normalise() error {
	seen := map[string]bool{}
	out := []string{}
	for _, a := range p.AllowedAAGUIDs {
		a = strings.ToLower(strings.TrimSpace(a))
		if !reAAGUID.MatchString(a) || a == "00000000-0000-0000-0000-000000000000" {
			return errf(http.StatusUnprocessableEntity, "resource.invalid", "allowed_aaguids: %q is not an authenticator model id (AAGUID)", a)
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if len(out) > 100 {
		return errf(http.StatusUnprocessableEntity, "resource.invalid", "allowed_aaguids: at most 100")
	}
	if len(out) > 0 && !p.RequireAttestation {
		return errf(http.StatusUnprocessableEntity, "resource.invalid", "allowed_aaguids needs require_attestation: without attestation a model id is only the browser's claim")
	}
	p.AllowedAAGUIDs = out
	return nil
}

func (s *Server) attestationPolicy(ctx context.Context) (AttestationPolicy, error) {
	p := AttestationPolicy{DownloadMetadata: true, AllowedAAGUIDs: []string{}}
	_, err := s.b.SettingJSON(ctx, attestationPolicyKey, &p)
	if p.AllowedAAGUIDs == nil {
		p.AllowedAAGUIDs = []string{}
	}
	return p, err
}

// mdsSnapshot is one parsed blob; it is never changed after it is built.
type mdsSnapshot struct {
	number   int
	next     time.Time
	entries  map[uuid.UUID]*metadata.Entry
	provider metadata.Provider
}

// mdsState is a replica's parsed copy of the stored blob.
type mdsState struct {
	mu        sync.Mutex
	checked   time.Time
	snap      *mdsSnapshot
	root      string // test hook: the MDS trust anchor (base64 DER); "" is FIDO's
	url       string
	fetchMu   sync.Mutex
	lastFetch time.Time
}

// decodeFIDOMetadata verifies a blob's signature chain and parses it.
func (s *Server) decodeFIDOMetadata(raw []byte) (*metadata.Metadata, error) {
	opts := []metadata.DecoderOption{metadata.WithIgnoreEntryParsingErrors()}
	if s.mds.root != "" {
		opts = append(opts, metadata.WithRootCertificate(s.mds.root))
	}
	d, err := metadata.NewDecoder(opts...)
	if err != nil {
		return nil, err
	}
	payload, err := d.DecodeBytes(bytes.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("the FIDO metadata did not verify: %w", err)
	}
	md, err := d.Parse(payload)
	if err != nil {
		return nil, fmt.Errorf("the FIDO metadata could not be read: %w", err)
	}
	if md.Parsed.Number <= 0 {
		return nil, errors.New("the FIDO metadata has no serial number")
	}
	return md, nil
}

// storeFIDOMetadata verifies and stores a blob; stored is false when it is not newer.
func (s *Server) storeFIDOMetadata(ctx context.Context, raw []byte, source string) (store.FIDOMetadata, bool, error) {
	md, err := s.decodeFIDOMetadata(raw)
	if err != nil {
		return store.FIDOMetadata{}, false, errf(http.StatusUnprocessableEntity, "fido_metadata.invalid", "%v", err)
	}
	m := store.FIDOMetadata{Blob: bytes.TrimSpace(raw), Number: md.Parsed.Number, NextUpdate: md.Parsed.NextUpdate, Source: source}
	ok, err := s.b.SaveFIDOMetadata(ctx, m)
	if ok {
		s.mds.mu.Lock()
		s.mds.checked = time.Time{} // reload now
		s.mds.mu.Unlock()
	}
	return m, ok, err
}

// fidoMetadata returns this replica's parsed blob, reloading it when another replica stored a
// newer one. A nil provider means none is stored.
func (s *Server) fidoMetadata(ctx context.Context) (*mdsSnapshot, error) {
	m := &s.mds
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snap == nil {
		m.snap = &mdsSnapshot{}
	}
	if time.Since(m.checked) < mdsRecheck {
		return m.snap, nil
	}
	n, err := s.b.FIDOMetadataNumber(ctx)
	if err != nil {
		return m.snap, err
	}
	m.checked = time.Now()
	if n == m.snap.number {
		return m.snap, nil
	}
	stored, err := s.b.GetFIDOMetadata(ctx, true)
	if err != nil {
		return m.snap, err
	}
	md, err := s.decodeFIDOMetadata(stored.Blob)
	if err != nil {
		return m.snap, err
	}
	entries := md.ToMap()
	p, err := memory.New(memory.WithMetadata(entries), memory.WithValidateEntry(true), memory.WithValidateTrustAnchor(true),
		memory.WithValidateStatus(true), memory.WithValidateAttestationTypes(true))
	if err != nil {
		return m.snap, err
	}
	m.snap = &mdsSnapshot{number: stored.Number, next: md.Parsed.NextUpdate, entries: entries, provider: p}
	return m.snap, nil
}

// current reports whether the blob may be relied on for registration.
func (m *mdsSnapshot) current(now time.Time) bool {
	return m.provider != nil && now.Before(m.next.Add(fidoMetadataGrace))
}

// entry returns the model's metadata, or nil.
func (m *mdsSnapshot) entry(aaguid string) *metadata.Entry {
	id, err := uuid.Parse(aaguid)
	if err != nil || m.entries == nil {
		return nil
	}
	return m.entries[id]
}

// compromised reports whether the model's latest status is a compromise or revocation.
func compromised(e *metadata.Entry) (bool, string) {
	if e == nil || len(e.StatusReports) == 0 {
		return false, ""
	}
	latest := e.StatusReports[0]
	for _, r := range e.StatusReports[1:] {
		if r.EffectiveDate != nil && (latest.EffectiveDate == nil || r.EffectiveDate.After(*latest.EffectiveDate)) {
			latest = r
		}
	}
	for _, u := range metadata.DefaultUndesiredAuthenticatorStatuses() {
		if latest.Status == u {
			return true, string(u)
		}
	}
	return false, ""
}

// attestedType reports whether an attestation type proves the model.
func attestedType(t string) bool {
	return t != "" && t != string(metadata.None) && t != "self"
}

// FetchFIDOMetadata downloads the blob and stores it when newer (ADR-0115 §5).
func (s *Server) FetchFIDOMetadata(ctx context.Context) (store.FIDOMetadata, bool, error) {
	s.mds.fetchMu.Lock()
	defer s.mds.fetchMu.Unlock()
	url := s.mds.url
	if url == "" {
		url = DefaultFIDOMetadataURL
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return store.FIDOMetadata{}, false, err
	}
	resp, err := (&http.Client{Timeout: time.Minute}).Do(req)
	if err != nil {
		return store.FIDOMetadata{}, false, fmt.Errorf("download the FIDO metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return store.FIDOMetadata{}, false, fmt.Errorf("download the FIDO metadata: %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFIDOMetadata+1))
	if err != nil {
		return store.FIDOMetadata{}, false, err
	}
	if len(raw) > maxFIDOMetadata {
		return store.FIDOMetadata{}, false, errors.New("the FIDO metadata is larger than 64 MB")
	}
	s.mds.lastFetch = time.Now()
	return s.storeFIDOMetadata(ctx, raw, "download")
}

// RefreshFIDOMetadata downloads the blob when the policy asks for it; called daily by every
// replica (the store keeps the newest).
func (s *Server) RefreshFIDOMetadata(ctx context.Context) error {
	p, err := s.attestationPolicy(ctx)
	if err != nil || !p.RequireAttestation || !p.DownloadMetadata {
		return err
	}
	m, stored, err := s.FetchFIDOMetadata(ctx)
	if err == nil && stored {
		s.log.Info("FIDO metadata updated", "number", m.Number, "next_update", m.NextUpdate.Format(time.DateOnly))
	}
	return err
}

// registrationOptions returns what a registration asks for under the policy.
func (s *Server) registrationOptions(ctx context.Context) (webauthn.RegistrationOption, error) {
	p, err := s.attestationPolicy(ctx)
	if err != nil {
		return nil, err
	}
	if !p.RequireAttestation {
		return webauthn.WithConveyancePreference(protocol.PreferNoAttestation), nil
	}
	m, err := s.fidoMetadata(ctx)
	if err != nil {
		return nil, err
	}
	if !m.current(time.Now()) {
		return nil, errMetadataStale
	}
	return webauthn.WithConveyancePreference(protocol.PreferDirectAttestation), nil
}

var errMetadataStale = errf(http.StatusServiceUnavailable, "webauthn.metadata_stale",
	"new security keys must prove their model, and Central's FIDO metadata is missing or out of date: an administrator refreshes or uploads it under Sign-in providers")

// checkAttestation verifies a new credential against the policy and returns what it proved.
func (s *Server) checkAttestation(ctx context.Context, cred *webauthn.Credential) (store.WebAuthnAttestation, error) {
	att := store.WebAuthnAttestation{Type: cred.AttestationType}
	if a, err := uuid.FromBytes(cred.Authenticator.AAGUID); err == nil && a != uuid.Nil {
		att.AAGUID = a.String()
	}
	p, err := s.attestationPolicy(ctx)
	if err != nil {
		return att, err
	}
	m, err := s.fidoMetadata(ctx)
	if err != nil && p.RequireAttestation {
		return att, err
	}
	if !p.RequireAttestation {
		// Not asked for: the browser sends none. Unproven model ids are not recorded.
		if !attestedType(att.Type) {
			att.AAGUID = ""
		}
		return att, nil
	}
	refuse := func(format string, a ...any) (store.WebAuthnAttestation, error) {
		return att, errf(http.StatusUnprocessableEntity, "webauthn.attestation_refused", format, a...)
	}
	if !m.current(time.Now()) {
		return att, errMetadataStale
	}
	if !attestedType(att.Type) {
		return refuse("this key or passkey did not prove its model (attestation %q); the sign-in policy admits only keys that do, so synced passkeys cannot be used", att.Type)
	}
	e := m.entry(att.AAGUID)
	if e == nil {
		return refuse("this key's model is not in the FIDO metadata")
	}
	if bad, status := compromised(e); bad {
		return refuse("this key's model is reported %s in the FIDO metadata", status)
	}
	if len(p.AllowedAAGUIDs) > 0 && !containsFold(p.AllowedAAGUIDs, att.AAGUID) {
		return refuse("this key's model (%s, %s) is not one the sign-in policy allows", e.MetadataStatement.Description, att.AAGUID)
	}
	att.Authenticator = truncate(e.MetadataStatement.Description, 200)
	return att, nil
}

// relyingPartyFor is the relying party for a registration finish: with the FIDO metadata when
// the policy requires attestation (the library then checks chain, model and status).
func (s *Server) relyingPartyFor(ctx context.Context) (*webauthn.WebAuthn, error) {
	rp, err := s.relyingParty()
	if err != nil {
		return nil, err
	}
	p, err := s.attestationPolicy(ctx)
	if err != nil || !p.RequireAttestation {
		return rp, err
	}
	m, err := s.fidoMetadata(ctx)
	if err != nil {
		return nil, err
	}
	if !m.current(time.Now()) {
		return nil, errMetadataStale
	}
	cfg := *rp.Config
	cfg.MDS = m.provider
	return webauthn.New(&cfg)
}

// keyRevoked refuses a sign-in with a key whose proven model is now reported compromised.
func (s *Server) keyRevoked(ctx context.Context, rows []store.WebAuthnCredential, credentialID []byte) error {
	for _, row := range rows {
		if !bytes.Equal(row.CredentialID, credentialID) || !attestedType(row.Attestation) || row.AAGUID == "" {
			continue
		}
		m, err := s.fidoMetadata(ctx)
		if err != nil {
			s.log.Warn("FIDO metadata unavailable for the sign-in check", "err", err)
			return nil
		}
		if bad, status := compromised(m.entry(row.AAGUID)); bad {
			return errf(http.StatusUnauthorized, "webauthn.authenticator_revoked",
				"this key's model is reported %s in the FIDO metadata and can no longer sign in; use another factor and register a new key", status)
		}
	}
	return nil
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// FIDOMetadataView describes the stored blob.
type FIDOMetadataView struct {
	Loaded     bool       `json:"loaded"`
	Number     int        `json:"number,omitempty"`
	NextUpdate *time.Time `json:"next_update,omitempty"`
	LoadedAt   *time.Time `json:"loaded_at,omitempty"`
	Source     string     `json:"source,omitempty" jsonschema:"enum=download,enum=upload"`
	Entries    int        `json:"entries"`
	// Current is false when the blob is more than 30 days past its next update.
	Current bool   `json:"current"`
	URL     string `json:"url" jsonschema:"description=Where Central downloads the blob"`
}

// FIDOMetadataUpload carries a blob downloaded elsewhere.
type FIDOMetadataUpload struct {
	Blob string `json:"blob" jsonschema:"required,description=The MDS3 blob (a signed JWT) as downloaded from the FIDO Alliance"`
}

func (s *Server) fidoMetadataView(ctx context.Context) (FIDOMetadataView, error) {
	v := FIDOMetadataView{URL: s.mds.url}
	if v.URL == "" {
		v.URL = DefaultFIDOMetadataURL
	}
	stored, err := s.b.GetFIDOMetadata(ctx, false)
	if errors.Is(err, store.ErrNotFound) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	m, err := s.fidoMetadata(ctx)
	if err != nil {
		return v, err
	}
	v.Loaded, v.Number, v.NextUpdate, v.LoadedAt, v.Source = true, stored.Number, &stored.NextUpdate, &stored.LoadedAt, stored.Source
	v.Entries, v.Current = len(m.entries), m.current(time.Now())
	return v, nil
}

func (s *Server) attestationRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/v1/settings/webauthn-attestation", ID: "settings.webauthn_attestation_get", Tag: "iam", Summary: "Which security keys and passkeys may be registered", MinRole: RoleAdmin, Response: AttestationPolicy{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.attestationPolicy(r.Context()) }},
		{Method: "PUT", Path: "/api/v1/settings/webauthn-attestation", ID: "settings.webauthn_attestation_put", Tag: "iam", Summary: "Change the authenticator attestation policy", MinRole: RoleAdmin, Audit: true,
			Request: AttestationPolicy{}, Response: AttestationPolicy{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in AttestationPolicy
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := in.normalise(); err != nil {
					return nil, err
				}
				if in.RequireAttestation {
					// Requiring attestation without current metadata would refuse every new key.
					m, err := s.fidoMetadata(r.Context())
					if err != nil {
						return nil, err
					}
					if !m.current(time.Now()) && in.DownloadMetadata {
						if _, _, err := s.FetchFIDOMetadata(r.Context()); err != nil {
							return nil, errf(http.StatusConflict, "webauthn.metadata_stale", "Central could not download the FIDO metadata (%v); upload it first", err)
						}
						if m, err = s.fidoMetadata(r.Context()); err != nil {
							return nil, err
						}
					}
					if !m.current(time.Now()) {
						return nil, errf(http.StatusConflict, "webauthn.metadata_stale", "upload current FIDO metadata before requiring attestation")
					}
				}
				return in, s.b.SetSettingJSON(r.Context(), attestationPolicyKey, in)
			}},
		{Method: "GET", Path: "/api/v1/settings/fido-metadata", ID: "settings.fido_metadata_get", Tag: "iam", Summary: "The FIDO Metadata Service blob Central holds", MinRole: RoleAdmin, Response: FIDOMetadataView{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.fidoMetadataView(r.Context()) }},
		{Method: "PUT", Path: "/api/v1/settings/fido-metadata", ID: "settings.fido_metadata_put", Tag: "iam", Summary: "Upload a FIDO Metadata Service blob (verified; older than the stored one is refused)", MinRole: RoleAdmin, Audit: true,
			Request: FIDOMetadataUpload{}, Response: FIDOMetadataView{}, MaxBody: maxFIDOMetadata + 1<<10,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in FIDOMetadataUpload
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				m, stored, err := s.storeFIDOMetadata(r.Context(), []byte(in.Blob), "upload")
				if err != nil {
					return nil, err
				}
				if !stored {
					return nil, errf(http.StatusConflict, "fido_metadata.not_newer", "Central already holds this or a newer blob (number %d is not newer)", m.Number)
				}
				return s.fidoMetadataView(r.Context())
			}},
		{Method: "POST", Path: "/api/v1/settings/fido-metadata/refresh", ID: "settings.fido_metadata_refresh", Tag: "iam", Summary: "Download the FIDO Metadata Service blob now", MinRole: RoleAdmin, Audit: true, Response: FIDOMetadataView{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if _, _, err := s.FetchFIDOMetadata(r.Context()); err != nil {
					var he *httpError
					if errors.As(err, &he) {
						return nil, err
					}
					return nil, errf(http.StatusBadGateway, "fido_metadata.download", "%v", err)
				}
				return s.fidoMetadataView(r.Context())
			}},
	}
}

// compliance adds what the store cannot compute: models reported compromised, the metadata's
// age and the SAML certificate's expiry (ADR-0114, ADR-0115).
func (s *Server) compliance(ctx context.Context) (store.Compliance, error) {
	c, err := s.b.ComplianceSummary(ctx)
	if err != nil {
		return c, err
	}
	if models, err := s.b.AttestedModels(ctx); err == nil && len(models) > 0 {
		if m, err := s.fidoMetadata(ctx); err == nil {
			for a, n := range models {
				if bad, _ := compromised(m.entry(a)); bad {
					c.SecurityKeysCompromised += n
				}
			}
		}
	}
	if c.RequireAttestation {
		m, err := s.fidoMetadata(ctx)
		c.FIDOMetadataStale = err != nil || !m.current(time.Now())
	}
	if s.samlAvailable() == nil {
		if row, err := s.b.SAMLServiceKeys(ctx, nil); err == nil && row.Certificate != "" {
			if set, err := s.spKeys(ctx); err == nil {
				c.SAMLCertExpiring = time.Until(set.current.cert.NotAfter) < samlCertWarning
			}
		}
	}
	return c, nil
}
