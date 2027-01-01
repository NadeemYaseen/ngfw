package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OIDCStateTTL bounds how long a started login may take.
const OIDCStateTTL = 10 * time.Minute

// Mapping grants a role (optionally on a device group) to members of an IdP group.
type Mapping struct {
	Claim   string  `json:"claim" jsonschema:"required,description=Value of the provider's groups claim"`
	Role    string  `json:"role" jsonschema:"required,enum=ipdr,enum=auditor,enum=operator,enum=admin"`
	GroupID *string `json:"group_id" jsonschema:"description=Device group; null = global"`
}

// OIDCProvider is a configured identity provider (the client secret is write-only).
type OIDCProvider struct {
	ID            string    `json:"id"`
	Name          string    `json:"name" jsonschema:"required"`
	Issuer        string    `json:"issuer" jsonschema:"required"`
	ClientID      string    `json:"client_id" jsonschema:"required"`
	HasSecret     bool      `json:"has_client_secret"`
	Scopes        []string  `json:"scopes"`
	UsernameClaim string    `json:"username_claim"`
	GroupsClaim   string    `json:"groups_claim"`
	Mappings      []Mapping `json:"mappings"`
	TrustIdPMFA   bool      `json:"trust_idp_mfa"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	sealedSecret  string
}

// SealedSecret is the sealed client secret (empty for public clients).
func (p OIDCProvider) SealedSecret() string { return p.sealedSecret }

const providerCols = `id::text, name, issuer, client_id, client_secret_sealed, scopes, username_claim, groups_claim, mappings, trust_idp_mfa, enabled, created_at`

func scanProvider(r pgx.Row) (OIDCProvider, error) {
	var p OIDCProvider
	var sealed *string
	var mappings []byte
	err := r.Scan(&p.ID, &p.Name, &p.Issuer, &p.ClientID, &sealed, &p.Scopes, &p.UsernameClaim, &p.GroupsClaim, &mappings, &p.TrustIdPMFA, &p.Enabled, &p.CreatedAt)
	if err != nil {
		return p, mapErr(err)
	}
	if sealed != nil {
		p.sealedSecret, p.HasSecret = *sealed, true
	}
	p.Mappings = []Mapping{}
	return p, json.Unmarshal(mappings, &p.Mappings)
}

// ProviderInput is the writable part of a provider.
type ProviderInput struct {
	Name          string    `json:"name" jsonschema:"required"`
	Issuer        string    `json:"issuer" jsonschema:"required,description=Issuer URL; discovery is fetched from <issuer>/.well-known/openid-configuration"`
	ClientID      string    `json:"client_id" jsonschema:"required"`
	ClientSecret  *string   `json:"client_secret,omitempty" jsonschema:"description=Write-only; empty string removes it"`
	Scopes        []string  `json:"scopes,omitempty"`
	UsernameClaim string    `json:"username_claim,omitempty"`
	GroupsClaim   string    `json:"groups_claim,omitempty"`
	Mappings      []Mapping `json:"mappings,omitempty"`
	TrustIdPMFA   bool      `json:"trust_idp_mfa,omitempty"`
	Enabled       *bool     `json:"enabled,omitempty"`
}

func (in *ProviderInput) normalise() error {
	if in.UsernameClaim == "" {
		in.UsernameClaim = "preferred_username"
	}
	if in.GroupsClaim == "" {
		in.GroupsClaim = "groups"
	}
	if len(in.Scopes) == 0 {
		in.Scopes = []string{"openid", "profile", "email"}
	}
	hasOpenID := false
	for _, sc := range in.Scopes {
		hasOpenID = hasOpenID || sc == "openid"
		if sc == "" || len(sc) > 64 || strings.ContainsAny(sc, " \t") {
			return fmt.Errorf("%w: scope %q", ErrInvalid, sc)
		}
	}
	if !hasOpenID {
		return fmt.Errorf("%w: scopes must include openid", ErrInvalid)
	}
	if in.Mappings == nil {
		in.Mappings = []Mapping{}
	}
	for _, m := range in.Mappings {
		if m.Claim == "" || roleLevelOf(m.Role) == 0 && m.Role != RoleIPDR {
			return fmt.Errorf("%w: mapping %+v", ErrInvalid, m)
		}
	}
	return nil
}

// CreateProvider stores a provider; sealedSecret may be empty.
func (s *Store) CreateProvider(ctx context.Context, in ProviderInput, seal func(id, secret string) (string, error)) (OIDCProvider, error) {
	if err := in.normalise(); err != nil {
		return OIDCProvider{}, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	mappings, _ := json.Marshal(in.Mappings)
	var id string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO oidc_providers (name, issuer, client_id, scopes, username_claim, groups_claim, mappings, trust_idp_mfa, enabled)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9) RETURNING id::text`,
			in.Name, strings.TrimRight(in.Issuer, "/"), in.ClientID, in.Scopes, in.UsernameClaim, in.GroupsClaim, string(mappings), in.TrustIdPMFA, enabled).Scan(&id); err != nil {
			return err
		}
		return setProviderSecret(ctx, tx, id, in.ClientSecret, seal)
	})
	if err != nil {
		return OIDCProvider{}, mapErr(err)
	}
	return s.GetProvider(ctx, id)
}

func setProviderSecret(ctx context.Context, tx pgx.Tx, id string, secret *string, seal func(id, secret string) (string, error)) error {
	if secret == nil {
		return nil
	}
	if *secret == "" {
		_, err := tx.Exec(ctx, `UPDATE oidc_providers SET client_secret_sealed = NULL WHERE id = $1`, id)
		return err
	}
	if seal == nil {
		return fmt.Errorf("%w: the secrets key is not configured; client secrets cannot be stored", ErrInvalid)
	}
	sealed, err := seal(id, *secret)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE oidc_providers SET client_secret_sealed = $2 WHERE id = $1`, id, sealed)
	return err
}

// UpdateProvider replaces a provider's settings (the secret only when given).
func (s *Store) UpdateProvider(ctx context.Context, id string, in ProviderInput, seal func(id, secret string) (string, error)) (OIDCProvider, error) {
	if err := in.normalise(); err != nil {
		return OIDCProvider{}, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	mappings, _ := json.Marshal(in.Mappings)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE oidc_providers SET name = $2, issuer = $3, client_id = $4, scopes = $5, username_claim = $6, groups_claim = $7,
			mappings = $8::jsonb, trust_idp_mfa = $9, enabled = $10 WHERE id = $1`,
			id, in.Name, strings.TrimRight(in.Issuer, "/"), in.ClientID, in.Scopes, in.UsernameClaim, in.GroupsClaim, string(mappings), in.TrustIdPMFA, enabled)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return setProviderSecret(ctx, tx, id, in.ClientSecret, seal)
	})
	if err != nil {
		return OIDCProvider{}, mapErr(err)
	}
	return s.GetProvider(ctx, id)
}

// GetProvider returns one provider.
func (s *Store) GetProvider(ctx context.Context, id string) (OIDCProvider, error) {
	return scanProvider(s.pool.QueryRow(ctx, `SELECT `+providerCols+` FROM oidc_providers WHERE id = $1`, id))
}

// ListProviders returns all providers.
func (s *Store) ListProviders(ctx context.Context) ([]OIDCProvider, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+providerCols+` FROM oidc_providers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OIDCProvider{}
	for rows.Next() {
		p, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteProvider removes a provider; its users stay (disabled from federated login).
func (s *Store) DeleteProvider(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM oidc_providers WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// OIDCState is an in-flight login.
type OIDCState struct {
	ProviderID, Nonce, Verifier, ReturnTo string
}

// SaveOIDCState records a started login under the state secret.
func (s *Store) SaveOIDCState(ctx context.Context, state string, st OIDCState) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO oidc_states (state_hash, provider_id, nonce, verifier, return_to, expires_at)
		VALUES ($1, $2, $3, $4, $5, now() + $6::interval)`, hashToken(state), st.ProviderID, st.Nonce, st.Verifier, st.ReturnTo,
		fmt.Sprintf("%d seconds", int(OIDCStateTTL/time.Second)))
	return mapErr(err)
}

// TakeOIDCState consumes a login state once.
func (s *Store) TakeOIDCState(ctx context.Context, state string) (OIDCState, error) {
	var st OIDCState
	err := s.pool.QueryRow(ctx, `DELETE FROM oidc_states WHERE state_hash = $1 AND expires_at > now()
		RETURNING provider_id::text, nonce, verifier, return_to`, hashToken(state)).Scan(&st.ProviderID, &st.Nonce, &st.Verifier, &st.ReturnTo)
	return st, mapErr(err)
}

// FederatedIdentity is what an IdP asserted about a user.
type FederatedIdentity struct {
	ProviderID, Issuer, Subject, Username, DisplayName, Email string
	// Source is "oidc" (default) or "saml"; it picks the provider column (ADR-0025 §7).
	Source string
	// Bindings replaces the user's bindings when non-nil (provider has mappings).
	Bindings []Binding
	Managed  bool
}

// ErrIdentityConflict means the user name is taken by a local user or another provider's user.
var ErrIdentityConflict = errors.New("store: user name belongs to another identity")

// UpsertFederatedUser provisions or refreshes a federated user (ADR-0017 §4–5). Identity
// providers are the provider's (ADR-0136), so new federated users are provider users; mapped
// group bindings may still give them groups of any tenant. No scope: sign-in determines it.
func (s *Store) UpsertFederatedUser(ctx context.Context, id FederatedIdentity) (User, error) {
	if !ValidUsername(id.Username) {
		return User{}, fmt.Errorf("%w: the IdP user name %q is not a valid Central user name", ErrInvalid, id.Username)
	}
	if err := validBindings(id.Bindings); err != nil {
		return User{}, err
	}
	source, col := "oidc", "provider_id"
	if id.Source == "saml" {
		source, col = "saml", "saml_provider_id"
	}
	var userID string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE external_issuer = $1 AND external_subject = $2 FOR UPDATE`, id.Issuer, id.Subject).Scan(&userID)
		switch {
		case err == nil:
			if _, err := tx.Exec(ctx, `UPDATE users SET display_name = $2, email = $3, `+col+` = $4 WHERE id = $1`, userID, trunc(id.DisplayName, 128), trunc(id.Email, 254), id.ProviderID); err != nil {
				return err
			}
		case errors.Is(err, pgx.ErrNoRows):
			var taken bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)`, id.Username).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return ErrIdentityConflict
			}
			if err := tx.QueryRow(ctx, `INSERT INTO users (username, display_name, email, source, external_issuer, external_subject, `+col+`, created_by)
				VALUES ($1, $2, $3, $7, $4, $5, $6, $7) RETURNING id::text`,
				id.Username, trunc(id.DisplayName, 128), trunc(id.Email, 254), id.Issuer, id.Subject, id.ProviderID, source).Scan(&userID); err != nil {
				return err
			}
		default:
			return err
		}
		if id.Managed {
			return setBindings(ctx, tx, userID, id.Bindings)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrIdentityConflict) {
			return User{}, err
		}
		return User{}, mapErr(err)
	}
	return s.getUser(ctx, `id = $1`, userID)
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
