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
		if m.Claim == "" || roleLevelOf(m.Role) == 0 {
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
	var key, cert string
	err := s.pool.QueryRow(ctx, `SELECT key_sealed, certificate FROM saml_sp WHERE id = 1`).Scan(&key, &cert)
	if err == nil {
		return key, cert, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", "", err
	}
	nk, nc, err := gen()
	if err != nil {
		return "", "", err
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO saml_sp (id, key_sealed, certificate) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING`, nk, nc); err != nil {
		return "", "", err
	}
	err = s.pool.QueryRow(ctx, `SELECT key_sealed, certificate FROM saml_sp WHERE id = 1`).Scan(&key, &cert)
	return key, cert, err
}
