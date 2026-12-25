package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// WebAuthnKey is a registered security key as shown to its owner (ADR-0024).
type WebAuthnKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	// Passkey keys may sign in without a password (ADR-0108).
	Passkey bool `json:"passkey"`
	// AAGUID, Attestation and Authenticator describe the model the key proved at registration
	// (ADR-0115); empty for keys registered without attestation.
	AAGUID        string `json:"aaguid,omitempty"`
	Attestation   string `json:"attestation,omitempty" jsonschema:"description=Attestation type: basic_full\\, attca\\, anonca\\, self or none"`
	Authenticator string `json:"authenticator,omitempty" jsonschema:"description=Model name from the FIDO metadata"`
}

// WebAuthnAttestation is what a registration proved about the authenticator (ADR-0115).
type WebAuthnAttestation struct {
	AAGUID, Type, Authenticator string
}

const webauthnKeyColumns = `id::text, name, created_at, last_used_at, passkey, COALESCE(aaguid::text, ''), COALESCE(attestation_type, ''), COALESCE(authenticator, '')`

func (k *WebAuthnKey) dest() []any {
	return []any{&k.ID, &k.Name, &k.CreatedAt, &k.LastUsedAt, &k.Passkey, &k.AAGUID, &k.Attestation, &k.Authenticator}
}

// WebAuthnCredential is a stored key with the library's credential record (opaque JSON here).
type WebAuthnCredential struct {
	WebAuthnKey
	CredentialID []byte
	Record       json.RawMessage
}

// WebAuthnChallengeTTL bounds a ceremony.
const WebAuthnChallengeTTL = 5 * time.Minute

// SaveWebAuthnChallenge stores a begun ceremony and returns its id ("" userID: a passkey
// sign-in, whose user is not known yet). Expired rows are pruned.
func (s *Store) SaveWebAuthnChallenge(ctx context.Context, userID, purpose string, session json.RawMessage) (string, error) {
	_, _ = s.pool.Exec(ctx, `DELETE FROM webauthn_challenges WHERE expires_at < now()`)
	var id string
	err := s.pool.QueryRow(ctx, `INSERT INTO webauthn_challenges (user_id, purpose, session, expires_at) VALUES (NULLIF($1, '')::uuid, $2, $3, now() + $4::interval) RETURNING id::text`,
		userID, purpose, session, fmt.Sprintf("%d seconds", int(WebAuthnChallengeTTL/time.Second))).Scan(&id)
	return id, mapErr(err)
}

// TakeWebAuthnChallenge consumes a live ceremony of the given purpose: it can be used once. The
// user id is returned for login ceremonies; for registration the caller must match it.
func (s *Store) TakeWebAuthnChallenge(ctx context.Context, id, purpose string) (userID string, session json.RawMessage, err error) {
	var live bool
	err = s.pool.QueryRow(ctx, `DELETE FROM webauthn_challenges WHERE id = $1 AND purpose = $2 RETURNING COALESCE(user_id::text, ''), session, expires_at > now()`, id, purpose).
		Scan(&userID, &session, &live)
	if err != nil {
		return "", nil, mapErr(err)
	}
	if !live {
		return "", nil, ErrNotFound // consumed either way: an expired ceremony cannot be retried
	}
	return userID, session, nil
}

// ClearWebAuthn removes all keys of a user visible in the scope (admin MFA reset).
func (s *Store) ClearWebAuthn(ctx context.Context, userID string) error {
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM webauthn_credentials WHERE user_id = $1
		AND user_id IN (SELECT id FROM users WHERE `+visibleCond("tenant_id", 2, 3)+`)`, userID, ta, prov)
	return mapErr(err)
}

// AddWebAuthnCredential stores a newly registered key.
func (s *Store) AddWebAuthnCredential(ctx context.Context, userID, name string, credentialID []byte, record json.RawMessage, passkey bool, att WebAuthnAttestation) (WebAuthnKey, error) {
	var k WebAuthnKey
	err := s.pool.QueryRow(ctx, `INSERT INTO webauthn_credentials (user_id, name, credential_id, credential, passkey, aaguid, attestation_type, authenticator)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::uuid, NULLIF($7, ''), NULLIF($8, ''))
		RETURNING `+webauthnKeyColumns, userID, name, credentialID, record, passkey, att.AAGUID, att.Type, att.Authenticator).Scan(k.dest()...)
	return k, mapErr(err)
}

// WebAuthnCredentials lists a user's keys with their records, oldest first.
func (s *Store) WebAuthnCredentials(ctx context.Context, userID string) ([]WebAuthnCredential, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+webauthnKeyColumns+`, credential_id, credential FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []WebAuthnCredential{}
	for rows.Next() {
		var c WebAuthnCredential
		if err := rows.Scan(append(c.dest(), &c.CredentialID, &c.Record)...); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// TouchWebAuthnCredential records a successful assertion: the updated record (sign counter) and
// the time.
func (s *Store) TouchWebAuthnCredential(ctx context.Context, userID string, credentialID []byte, record json.RawMessage) error {
	tag, err := s.pool.Exec(ctx, `UPDATE webauthn_credentials SET credential = $3, last_used_at = now() WHERE user_id = $1 AND credential_id = $2`, userID, credentialID, record)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return mapErr(err)
}

// DeleteWebAuthnCredential removes one of a user's keys.
func (s *Store) DeleteWebAuthnCredential(ctx context.Context, userID, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM webauthn_credentials WHERE user_id = $1 AND id = $2`, userID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return mapErr(err)
}

// FIDOMetadata is the stored FIDO Metadata Service blob (ADR-0115).
type FIDOMetadata struct {
	Number     int       `json:"number"`
	NextUpdate time.Time `json:"next_update"`
	Source     string    `json:"source" jsonschema:"enum=download,enum=upload"`
	LoadedAt   time.Time `json:"loaded_at"`
	Blob       []byte    `json:"-"`
}

// FIDOMetadataNumber returns the stored blob's number (0: none).
func (s *Store) FIDOMetadataNumber(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT COALESCE((SELECT number FROM fido_metadata WHERE id = 1), 0)`).Scan(&n)
	return n, mapErr(err)
}

// GetFIDOMetadata returns the stored blob (with its bytes when withBlob). ErrNotFound: none.
func (s *Store) GetFIDOMetadata(ctx context.Context, withBlob bool) (FIDOMetadata, error) {
	var m FIDOMetadata
	err := s.pool.QueryRow(ctx, `SELECT number, next_update, source, loaded_at, CASE WHEN $1 THEN blob ELSE ''::bytea END FROM fido_metadata WHERE id = 1`, withBlob).
		Scan(&m.Number, &m.NextUpdate, &m.Source, &m.LoadedAt, &m.Blob)
	return m, mapErr(err)
}

// SaveFIDOMetadata stores a verified blob if its number is greater than the stored one's, and
// reports whether it did.
func (s *Store) SaveFIDOMetadata(ctx context.Context, m FIDOMetadata) (bool, error) {
	tag, err := s.pool.Exec(ctx, `INSERT INTO fido_metadata (id, blob, number, next_update, source) VALUES (1, $1, $2, $3, $4)
		ON CONFLICT (id) DO UPDATE SET blob = excluded.blob, number = excluded.number, next_update = excluded.next_update,
			source = excluded.source, loaded_at = now()
		WHERE fido_metadata.number < excluded.number`, m.Blob, m.Number, m.NextUpdate, m.Source)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

// AttestedModels counts the keys with proven attestation per model (AAGUID).
func (s *Store) AttestedModels(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT aaguid::text, count(*) FROM webauthn_credentials
		WHERE aaguid IS NOT NULL AND attestation_type IS NOT NULL AND attestation_type NOT IN ('none', 'self') GROUP BY aaguid`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var a string
		var n int
		if err := rows.Scan(&a, &n); err != nil {
			return nil, err
		}
		out[a] = n
	}
	return out, rows.Err()
}
