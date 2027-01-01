package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// SAMLRequestTTL bounds how long a started SAML sign-in may take (ADR-0025 §5).
const SAMLRequestTTL = 10 * time.Minute

// SAMLProvider is a configured SAML identity provider (ADR-0025 §4).
type SAMLProvider struct {
	ID                   string    `json:"id"`
	Name                 string    `json:"name"`
	MetadataXML          string    `json:"metadata_xml"`
	EntityID             string    `json:"entity_id" jsonschema:"description=The IdP entity ID, read from the metadata"`
	UsernameAttribute    string    `json:"username_attribute" jsonschema:"description=Attribute holding the user name; empty = the NameID"`
	EmailAttribute       string    `json:"email_attribute"`
	DisplayNameAttribute string    `json:"display_name_attribute"`
	GroupsAttribute      string    `json:"groups_attribute"`
	Mappings             []Mapping `json:"mappings"`
	TrustIdPMFA          bool      `json:"trust_idp_mfa"`
	Enabled              bool      `json:"enabled"`
	CreatedAt            time.Time `json:"created_at"`
}

// SAMLProviderInput is the writable part of a SAML provider.
type SAMLProviderInput struct {
	Name                 string    `json:"name" jsonschema:"required"`
	MetadataXML          string    `json:"metadata_xml" jsonschema:"required,description=The IdP's SAML metadata (EntityDescriptor) as XML"`
	UsernameAttribute    string    `json:"username_attribute,omitempty" jsonschema:"description=Attribute holding the user name (Name or FriendlyName); empty = the NameID"`
	EmailAttribute       *string   `json:"email_attribute,omitempty" jsonschema:"description=Default email"`
	DisplayNameAttribute *string   `json:"display_name_attribute,omitempty" jsonschema:"description=Default displayName"`
	GroupsAttribute      *string   `json:"groups_attribute,omitempty" jsonschema:"description=Default groups"`
	Mappings             []Mapping `json:"mappings,omitempty"`
	TrustIdPMFA          bool      `json:"trust_idp_mfa,omitempty"`
	Enabled              *bool     `json:"enabled,omitempty"`
}

func orDefault(p *string, def string) string {
	if p == nil {
		return def
	}
	return *p
}

func (in *SAMLProviderInput) normalise() (email, display, groups string, mappings []byte, err error) {
	if in.Mappings == nil {
		in.Mappings = []Mapping{}
	}
	for _, m := range in.Mappings {
		if m.Claim == "" || roleLevelOf(m.Role) == 0 && m.Role != RoleIPDR {
			return "", "", "", nil, fmt.Errorf("%w: mapping %+v", ErrInvalid, m)
		}
	}
	mappings, _ = json.Marshal(in.Mappings)
	return orDefault(in.EmailAttribute, "email"), orDefault(in.DisplayNameAttribute, "displayName"), orDefault(in.GroupsAttribute, "groups"), mappings, nil
}

const samlProviderCols = `id::text, name, metadata_xml, entity_id, username_attribute, email_attribute, display_name_attribute, groups_attribute, mappings, trust_idp_mfa, enabled, created_at`

func scanSAMLProvider(r pgx.Row) (SAMLProvider, error) {
	var p SAMLProvider
	var mappings []byte
	if err := r.Scan(&p.ID, &p.Name, &p.MetadataXML, &p.EntityID, &p.UsernameAttribute, &p.EmailAttribute, &p.DisplayNameAttribute,
		&p.GroupsAttribute, &mappings, &p.TrustIdPMFA, &p.Enabled, &p.CreatedAt); err != nil {
		return p, mapErr(err)
	}
	p.Mappings = []Mapping{}
	return p, json.Unmarshal(mappings, &p.Mappings)
}

// CreateSAMLProvider stores a provider; entityID is what the caller read from the metadata.
func (s *Store) CreateSAMLProvider(ctx context.Context, in SAMLProviderInput, entityID string) (SAMLProvider, error) {
	email, display, groups, mappings, err := in.normalise()
	if err != nil {
		return SAMLProvider{}, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	return scanSAMLProvider(s.pool.QueryRow(ctx, `INSERT INTO saml_providers (name, metadata_xml, entity_id, username_attribute, email_attribute,
		display_name_attribute, groups_attribute, mappings, trust_idp_mfa, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10) RETURNING `+samlProviderCols,
		in.Name, in.MetadataXML, entityID, in.UsernameAttribute, email, display, groups, string(mappings), in.TrustIdPMFA, enabled))
}

// UpdateSAMLProvider replaces a provider's settings.
func (s *Store) UpdateSAMLProvider(ctx context.Context, id string, in SAMLProviderInput, entityID string) (SAMLProvider, error) {
	email, display, groups, mappings, err := in.normalise()
	if err != nil {
		return SAMLProvider{}, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	return scanSAMLProvider(s.pool.QueryRow(ctx, `UPDATE saml_providers SET name = $2, metadata_xml = $3, entity_id = $4, username_attribute = $5,
		email_attribute = $6, display_name_attribute = $7, groups_attribute = $8, mappings = $9::jsonb, trust_idp_mfa = $10, enabled = $11
		WHERE id = $1 RETURNING `+samlProviderCols,
		id, in.Name, in.MetadataXML, entityID, in.UsernameAttribute, email, display, groups, string(mappings), in.TrustIdPMFA, enabled))
}

// GetSAMLProvider returns one provider.
func (s *Store) GetSAMLProvider(ctx context.Context, id string) (SAMLProvider, error) {
	return scanSAMLProvider(s.pool.QueryRow(ctx, `SELECT `+samlProviderCols+` FROM saml_providers WHERE id = $1`, id))
}

// ListSAMLProviders returns all providers by name.
func (s *Store) ListSAMLProviders(ctx context.Context) ([]SAMLProvider, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+samlProviderCols+` FROM saml_providers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SAMLProvider{}
	for rows.Next() {
		p, err := scanSAMLProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteSAMLProvider removes a provider; its users stay but can no longer sign in through it.
func (s *Store) DeleteSAMLProvider(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM saml_providers WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SAMLRequest is a started SP-initiated sign-in.
type SAMLRequest struct {
	RequestID, ProviderID, ReturnTo string
	// BindingHash is the hash of the browser-binding nonce (cookie).
	BindingHash []byte
}

// SaveSAMLRequest records a started sign-in under its RelayState.
func (s *Store) SaveSAMLRequest(ctx context.Context, relayState string, rq SAMLRequest) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO saml_requests (relay_hash, request_id, provider_id, binding_hash, return_to, expires_at)
		VALUES ($1, $2, $3, $4, $5, now() + $6::interval)`, hashToken(relayState), rq.RequestID, rq.ProviderID, rq.BindingHash, rq.ReturnTo,
		fmt.Sprintf("%d seconds", int(SAMLRequestTTL/time.Second)))
	return mapErr(err)
}

// TakeSAMLRequest consumes a started sign-in once; unknown, used or expired → ErrNotFound.
func (s *Store) TakeSAMLRequest(ctx context.Context, relayState string) (SAMLRequest, error) {
	var rq SAMLRequest
	err := s.pool.QueryRow(ctx, `DELETE FROM saml_requests WHERE relay_hash = $1 AND expires_at > now()
		RETURNING request_id, provider_id::text, binding_hash, return_to`, hashToken(relayState)).Scan(&rq.RequestID, &rq.ProviderID, &rq.BindingHash, &rq.ReturnTo)
	return rq, mapErr(err)
}

// SAMLServiceKey returns the SP key pair (sealed private key, PEM certificate), creating it with
// gen on first use. Concurrent first calls on several replicas agree on one row.
func (s *Store) SAMLServiceKey(ctx context.Context, gen func() (sealedKey, certPEM string, err error)) (string, string, error) {
	k, err := s.SAMLServiceKeys(ctx, gen)
	return k.KeySealed, k.Certificate, err
}

// SAMLPreviousKeyRetention is how long the previous SP key still decrypts after activation
// (ADR-0114).
const SAMLPreviousKeyRetention = 30 * 24 * time.Hour

// SAMLKeys is the SP key row (ADR-0114): the current pair, and the next and previous pairs when
// a rotation is under way (empty strings otherwise).
type SAMLKeys struct {
	KeySealed, Certificate                 string
	CreatedAt                              time.Time
	NextKeySealed, NextCertificate         string
	NextCreatedAt                          *time.Time
	PreviousKeySealed, PreviousCertificate string
	PreviousCreatedAt, RotatedAt           *time.Time
	Generation                             int64
}

const samlKeyColumns = `key_sealed, certificate, created_at, COALESCE(next_key_sealed, ''), COALESCE(next_certificate, ''), next_created_at,
	COALESCE(previous_key_sealed, ''), COALESCE(previous_certificate, ''), previous_created_at, rotated_at, generation`

func scanSAMLKeys(r pgx.Row) (SAMLKeys, error) {
	var k SAMLKeys
	err := r.Scan(&k.KeySealed, &k.Certificate, &k.CreatedAt, &k.NextKeySealed, &k.NextCertificate, &k.NextCreatedAt,
		&k.PreviousKeySealed, &k.PreviousCertificate, &k.PreviousCreatedAt, &k.RotatedAt, &k.Generation)
	return k, err
}

// SAMLServiceKeys returns the SP key row, creating the first pair with gen on first use. A
// previous key older than the retention is dropped on the way.
func (s *Store) SAMLServiceKeys(ctx context.Context, gen func() (sealedKey, certPEM string, err error)) (SAMLKeys, error) {
	_, _ = s.pool.Exec(ctx, `UPDATE saml_sp SET previous_key_sealed = NULL, previous_certificate = NULL, generation = generation + 1
		WHERE id = 1 AND previous_key_sealed IS NOT NULL AND rotated_at < now() - $1::interval`,
		fmt.Sprintf("%d seconds", int(SAMLPreviousKeyRetention/time.Second)))
	k, err := scanSAMLKeys(s.pool.QueryRow(ctx, `SELECT `+samlKeyColumns+` FROM saml_sp WHERE id = 1`))
	if err == nil || !errors.Is(err, pgx.ErrNoRows) || gen == nil {
		return k, mapErr(err)
	}
	nk, nc, err := gen()
	if err != nil {
		return k, err
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO saml_sp (id, key_sealed, certificate) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING`, nk, nc); err != nil {
		return k, err
	}
	k, err = scanSAMLKeys(s.pool.QueryRow(ctx, `SELECT `+samlKeyColumns+` FROM saml_sp WHERE id = 1`))
	return k, mapErr(err)
}

// PrepareSAMLKey stores the next key pair. ErrConflict: one is already prepared (or there is no
// current key yet).
func (s *Store) PrepareSAMLKey(ctx context.Context, sealedKey, certPEM string) (SAMLKeys, error) {
	k, err := scanSAMLKeys(s.pool.QueryRow(ctx, `UPDATE saml_sp SET next_key_sealed = $1, next_certificate = $2, next_created_at = now(), generation = generation + 1
		WHERE id = 1 AND next_key_sealed IS NULL RETURNING `+samlKeyColumns, sealedKey, certPEM))
	if errors.Is(err, pgx.ErrNoRows) {
		return k, ErrConflict
	}
	return k, mapErr(err)
}

// ActivateSAMLKey makes the next pair current and keeps the current one as the previous pair.
// ErrConflict: nothing is prepared.
func (s *Store) ActivateSAMLKey(ctx context.Context) (SAMLKeys, error) {
	k, err := scanSAMLKeys(s.pool.QueryRow(ctx, `UPDATE saml_sp SET
		previous_key_sealed = key_sealed, previous_certificate = certificate, previous_created_at = created_at, rotated_at = now(),
		key_sealed = next_key_sealed, certificate = next_certificate, created_at = next_created_at,
		next_key_sealed = NULL, next_certificate = NULL, next_created_at = NULL, generation = generation + 1
		WHERE id = 1 AND next_key_sealed IS NOT NULL RETURNING `+samlKeyColumns))
	if errors.Is(err, pgx.ErrNoRows) {
		return k, ErrConflict
	}
	return k, mapErr(err)
}

// CancelSAMLKey drops the prepared pair. ErrConflict: nothing is prepared.
func (s *Store) CancelSAMLKey(ctx context.Context) (SAMLKeys, error) {
	k, err := scanSAMLKeys(s.pool.QueryRow(ctx, `UPDATE saml_sp SET next_key_sealed = NULL, next_certificate = NULL, next_created_at = NULL, generation = generation + 1
		WHERE id = 1 AND next_key_sealed IS NOT NULL RETURNING `+samlKeyColumns))
	if errors.Is(err, pgx.ErrNoRows) {
		return k, ErrConflict
	}
	return k, mapErr(err)
}

// RetireSAMLKey deletes the previous pair. ErrConflict: there is none.
func (s *Store) RetireSAMLKey(ctx context.Context) (SAMLKeys, error) {
	k, err := scanSAMLKeys(s.pool.QueryRow(ctx, `UPDATE saml_sp SET previous_key_sealed = NULL, previous_certificate = NULL, generation = generation + 1
		WHERE id = 1 AND previous_key_sealed IS NOT NULL RETURNING `+samlKeyColumns))
	if errors.Is(err, pgx.ErrNoRows) {
		return k, ErrConflict
	}
	return k, mapErr(err)
}

// SAMLSessionLink ties a session to the IdP session that started it (ADR-0109).
type SAMLSessionLink struct {
	ProviderID, NameID, NameIDFormat, SessionIndex string
}

// LinkSAMLSession records the IdP session behind a Central session.
func (s *Store) LinkSAMLSession(ctx context.Context, sessionID string, l SAMLSessionLink) error {
	_, err := s.pool.Exec(ctx, `UPDATE sessions SET saml_provider_id = $2, saml_name_id = $3, saml_name_id_format = $4, saml_session_index = NULLIF($5, '')
		WHERE id = $1`, sessionID, l.ProviderID, l.NameID, l.NameIDFormat, l.SessionIndex)
	return mapErr(err)
}

// SAMLSession returns the IdP session behind a Central session (ErrNotFound: not a SAML one).
func (s *Store) SAMLSession(ctx context.Context, sessionID string) (SAMLSessionLink, error) {
	var l SAMLSessionLink
	err := s.pool.QueryRow(ctx, `SELECT saml_provider_id::text, saml_name_id, COALESCE(saml_name_id_format, ''), COALESCE(saml_session_index, '')
		FROM sessions WHERE id = $1 AND saml_provider_id IS NOT NULL`, sessionID).Scan(&l.ProviderID, &l.NameID, &l.NameIDFormat, &l.SessionIndex)
	return l, mapErr(err)
}

// EndSAMLSessions deletes the sessions an IdP LogoutRequest names: the provider's NameID and,
// when given, only those SessionIndexes. It returns how many ended.
func (s *Store) EndSAMLSessions(ctx context.Context, providerID, nameID string, sessionIndexes []string) (int, error) {
	if sessionIndexes == nil {
		sessionIndexes = []string{}
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE saml_provider_id = $1 AND saml_name_id = $2
		AND (cardinality($3::text[]) = 0 OR saml_session_index = ANY($3))`, providerID, nameID, sessionIndexes)
	if err != nil {
		return 0, mapErr(err)
	}
	return int(tag.RowsAffected()), nil
}

// SaveSAMLLogoutRequest remembers a LogoutRequest Central sent, for SAMLRequestTTL.
func (s *Store) SaveSAMLLogoutRequest(ctx context.Context, requestID, providerID string) error {
	_, _ = s.pool.Exec(ctx, `DELETE FROM saml_logout_requests WHERE expires_at < now()`)
	_, err := s.pool.Exec(ctx, `INSERT INTO saml_logout_requests (request_id, provider_id, expires_at) VALUES ($1, $2, now() + $3::interval)`,
		requestID, providerID, fmt.Sprintf("%d seconds", int(SAMLRequestTTL/time.Second)))
	return mapErr(err)
}

// TakeSAMLLogoutRequest consumes a live LogoutRequest record and returns its provider.
func (s *Store) TakeSAMLLogoutRequest(ctx context.Context, requestID string) (string, error) {
	var providerID string
	err := s.pool.QueryRow(ctx, `DELETE FROM saml_logout_requests WHERE request_id = $1 AND expires_at > now() RETURNING provider_id::text`, requestID).Scan(&providerID)
	return providerID, mapErr(err)
}
