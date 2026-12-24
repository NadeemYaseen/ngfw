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

// ClearWebAuthn removes all of a user's keys (admin MFA reset).
func (s *Store) ClearWebAuthn(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM webauthn_credentials WHERE user_id = $1`, userID)
	return mapErr(err)
}

// AddWebAuthnCredential stores a newly registered key.
func (s *Store) AddWebAuthnCredential(ctx context.Context, userID, name string, credentialID []byte, record json.RawMessage, passkey bool) (WebAuthnKey, error) {
	var k WebAuthnKey
	err := s.pool.QueryRow(ctx, `INSERT INTO webauthn_credentials (user_id, name, credential_id, credential, passkey) VALUES ($1, $2, $3, $4, $5)
		RETURNING id::text, name, created_at, last_used_at, passkey`, userID, name, credentialID, record, passkey).Scan(&k.ID, &k.Name, &k.CreatedAt, &k.LastUsedAt, &k.Passkey)
	return k, mapErr(err)
}

// WebAuthnCredentials lists a user's keys with their records, oldest first.
func (s *Store) WebAuthnCredentials(ctx context.Context, userID string) ([]WebAuthnCredential, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text, name, created_at, last_used_at, passkey, credential_id, credential FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []WebAuthnCredential{}
	for rows.Next() {
		var c WebAuthnCredential
		if err := rows.Scan(&c.ID, &c.Name, &c.CreatedAt, &c.LastUsedAt, &c.Passkey, &c.CredentialID, &c.Record); err != nil {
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
