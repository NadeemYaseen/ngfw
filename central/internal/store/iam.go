package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Login hardening (ADR-0016 §4).
const (
	MaxFailedLogins = 5
	LockoutDuration = 15 * time.Minute
	SessionIdle     = 30 * time.Minute
	SessionLifetime = 12 * time.Hour
	SessionPrefix   = "gcs_"
)

var reUsername = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

// ValidUsername reports whether name is an acceptable (lower-case) user name.
func ValidUsername(name string) bool { return reUsername.MatchString(name) }

// Binding grants a role globally (GroupID nil) or on one device group.
type Binding struct {
	Role    string  `json:"role" jsonschema:"required,enum=ipdr,enum=auditor,enum=operator,enum=admin"`
	GroupID *string `json:"group_id" jsonschema:"description=Device group; null = all groups (global)"`
}

// User is a Central user (secrets never leave the store).
type User struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Source      string `json:"source" jsonschema:"enum=local,enum=oidc,enum=saml"`
	Disabled    bool   `json:"disabled"`
	MFAEnabled  bool   `json:"mfa_enabled" jsonschema:"description=TOTP or at least one security key"`
	TOTPEnabled bool   `json:"totp_enabled"`
	// SecurityKeys counts registered WebAuthn credentials (ADR-0024).
	SecurityKeys int        `json:"security_keys"`
	LockedUntil  *time.Time `json:"locked_until"`
	LastLogin    *time.Time `json:"last_login"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	Bindings     []Binding  `json:"bindings"`
	// TenantID is the user's tenant; null for provider users (CEN-09, ADR-0136).
	TenantID *string `json:"tenant_id"`
}

// Credentials are the secret parts used during login.
type Credentials struct {
	PasswordHash string
	TOTPSealed   string
	TOTPPending  string
	TOTPLastStep uint64
	FailedLogins int
	// TenantDisabled is set when the user's tenant is disabled: sign-in is refused.
	TenantDisabled bool
}

const userCols = `id::text, username, display_name, email, source, disabled,
	(totp_sealed IS NOT NULL OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = users.id)), totp_sealed IS NOT NULL,
	(SELECT count(*) FROM webauthn_credentials w WHERE w.user_id = users.id), locked_until, last_login, created_by, created_at, tenant_id::text`

func scanUser(r pgx.Row) (User, error) {
	var u User
	err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Source, &u.Disabled, &u.MFAEnabled, &u.TOTPEnabled, &u.SecurityKeys, &u.LockedUntil, &u.LastLogin, &u.CreatedBy, &u.CreatedAt, &u.TenantID)
	return u, mapErr(err)
}

func validBindings(bs []Binding) error {
	seen := map[string]bool{}
	for _, b := range bs {
		if b.Role == RoleIPDR && b.GroupID != nil {
			return fmt.Errorf("%w: the ipdr role is for the whole fleet, not one device group", ErrInvalid)
		}
		if roleLevelOf(b.Role) == 0 && b.Role != RoleIPDR {
			return fmt.Errorf("%w: role %q", ErrInvalid, b.Role)
		}
		k := "global"
		if b.GroupID != nil {
			k = *b.GroupID
		}
		if seen[k] {
			return fmt.Errorf("%w: more than one binding for scope %s", ErrInvalid, k)
		}
		seen[k] = true
	}
	return nil
}

func roleLevelOf(role string) int {
	for i, r := range Roles {
		if r == role {
			return i + 1
		}
	}
	return 0
}

func (s *Store) bindings(ctx context.Context, q pgx.Tx, ids []string) (map[string][]Binding, error) {
	out := map[string][]Binding{}
	var rows pgx.Rows
	var err error
	query := `SELECT user_id::text, role, group_id::text FROM role_bindings WHERE user_id = ANY($1::uuid[]) ORDER BY group_id NULLS FIRST`
	if q != nil {
		rows, err = q.Query(ctx, query, ids)
	} else {
		rows, err = s.pool.Query(ctx, query, ids)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var b Binding
		if err := rows.Scan(&id, &b.Role, &b.GroupID); err != nil {
			return nil, err
		}
		out[id] = append(out[id], b)
	}
	return out, rows.Err()
}

func (s *Store) withBindings(ctx context.Context, us []User) ([]User, error) {
	ids := make([]string, len(us))
	for i, u := range us {
		ids[i] = u.ID
	}
	bs, err := s.bindings(ctx, nil, ids)
	if err != nil {
		return nil, err
	}
	for i := range us {
		us[i].Bindings = bs[us[i].ID]
		if us[i].Bindings == nil {
			us[i].Bindings = []Binding{}
		}
	}
	return us, nil
}

// CreateUser creates a local user with bindings: a tenant user in a tenant scope, a provider
// user in the all-tenant scope. User names are unique across the installation.
func (s *Store) CreateUser(ctx context.Context, username, displayName, email, passwordHash, createdBy string, bs []Binding) (User, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return User{}, err
	}
	if !ValidUsername(username) {
		return User{}, fmt.Errorf("%w: user names are 1-64 lower-case letters, digits and . _ @ -", ErrInvalid)
	}
	if err := validBindings(bs); err != nil {
		return User{}, err
	}
	var id string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO users (username, display_name, email, password_hash, password_changed_at, created_by, tenant_id)
			VALUES ($1, $2, $3, $4, now(), $5, $6) RETURNING id::text`, username, displayName, email, passwordHash, createdBy, owner).Scan(&id); err != nil {
			return err
		}
		return setBindings(ctx, tx, id, bs)
	})
	if err != nil {
		return User{}, mapErr(err)
	}
	return s.GetUser(ctx, id)
}

// setBindings replaces the bindings of user id. A tenant user's group bindings must name groups
// of its own tenant; a provider user may hold groups of any tenant.
func setBindings(ctx context.Context, tx pgx.Tx, id string, bs []Binding) error {
	var groups []string
	for _, b := range bs {
		if b.GroupID != nil {
			groups = append(groups, *b.GroupID)
		}
	}
	if len(groups) > 0 {
		var foreign int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM unnest($2::uuid[]) g(id) WHERE NOT EXISTS (SELECT 1 FROM device_groups d, users u
			WHERE d.id = g.id AND u.id = $1 AND (u.tenant_id IS NULL OR u.tenant_id = d.tenant_id))`, id, groups).Scan(&foreign); err != nil {
			return err
		}
		if foreign > 0 {
			return fmt.Errorf("%w: a binding names a group outside the user's tenant", ErrInvalid)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM role_bindings WHERE user_id = $1`, id); err != nil {
		return err
	}
	for _, b := range bs {
		if _, err := tx.Exec(ctx, `INSERT INTO role_bindings (user_id, role, group_id) VALUES ($1, $2, $3)`, id, b.Role, b.GroupID); err != nil {
			return err
		}
	}
	return nil
}

// SetBindings replaces a user's bindings.
func (s *Store) SetBindings(ctx context.Context, id string, bs []Binding) (User, error) {
	if err := validBindings(bs); err != nil {
		return User{}, err
	}
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return User{}, err
	}
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND `+visibleCond("tenant_id", 2, 3)+`)`, id, ta, prov).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		return setBindings(ctx, tx, id, bs)
	}); err != nil {
		return User{}, mapErr(err)
	}
	return s.GetUser(ctx, id)
}

// GetUser returns a user visible in the scope, with bindings: the tenant's users, and for
// provider scopes provider users too (callers check TenantID for the route's kind).
func (s *Store) GetUser(ctx context.Context, id string) (User, error) {
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return User{}, err
	}
	return s.getUser(ctx, `id = $1 AND `+visibleCond("tenant_id", 2, 3), id, ta, prov)
}

func (s *Store) getUser(ctx context.Context, cond string, args ...any) (User, error) {
	u, err := scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE `+cond, args...))
	if err != nil {
		return u, err
	}
	us, err := s.withBindings(ctx, []User{u})
	if err != nil {
		return User{}, err
	}
	return us[0], nil
}

// UserByName returns a user of any tenant and its credentials for login (no scope: sign-in
// determines it).
func (s *Store) UserByName(ctx context.Context, username string) (User, Credentials, error) {
	var c Credentials
	var hash, sealed, pending *string
	var last int64
	var u User
	err := s.pool.QueryRow(ctx, `SELECT `+userCols+`, password_hash, totp_sealed, totp_pending_sealed, totp_last_step, failed_logins,
		coalesce((SELECT t.disabled FROM tenants t WHERE t.id = users.tenant_id), false) FROM users WHERE username = $1`, username).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Source, &u.Disabled, &u.MFAEnabled, &u.TOTPEnabled, &u.SecurityKeys, &u.LockedUntil, &u.LastLogin, &u.CreatedBy, &u.CreatedAt, &u.TenantID, &hash, &sealed, &pending, &last, &c.FailedLogins, &c.TenantDisabled)
	if err != nil {
		return User{}, c, mapErr(err)
	}
	if hash != nil {
		c.PasswordHash = *hash
	}
	if sealed != nil {
		c.TOTPSealed = *sealed
	}
	if pending != nil {
		c.TOTPPending = *pending
	}
	c.TOTPLastStep = uint64(last)
	us, err := s.withBindings(ctx, []User{u})
	if err != nil {
		return User{}, c, err
	}
	return us[0], c, nil
}

// Credentials returns the credentials of a user visible in the scope.
func (s *Store) Credentials(ctx context.Context, id string) (Credentials, error) {
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return Credentials{}, err
	}
	var name string
	if err := s.pool.QueryRow(ctx, `SELECT username FROM users WHERE id = $1 AND `+visibleCond("tenant_id", 2, 3), id, ta, prov).Scan(&name); err != nil {
		return Credentials{}, mapErr(err)
	}
	_, c, err := s.UserByName(ctx, name)
	return c, err
}

// ListUsers returns the users of the scope's owner: the tenant's users, or the provider's for
// the all-tenant scope.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+userCols+` FROM users WHERE `+ownerCond("tenant_id", 1)+` ORDER BY username`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.withBindings(ctx, out)
}

// UserPatch changes selected fields.
type UserPatch struct {
	DisplayName *string `json:"display_name,omitempty" jsonschema:"maxLength=128"`
	Email       *string `json:"email,omitempty" jsonschema:"maxLength=254"`
	Disabled    *bool   `json:"disabled,omitempty" jsonschema:"description=Disabling also revokes the user's sessions"`
	Unlock      bool    `json:"unlock,omitempty" jsonschema:"description=Clear a failed-login lockout"`
}

// UpdateUser applies p; disabling revokes the user's sessions.
func (s *Store) UpdateUser(ctx context.Context, id string, p UserPatch) (User, error) {
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return User{}, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE users SET display_name = coalesce($2, display_name), email = coalesce($3, email),
			disabled = coalesce($4, disabled),
			failed_logins = CASE WHEN $5 THEN 0 ELSE failed_logins END,
			locked_until = CASE WHEN $5 THEN NULL ELSE locked_until END WHERE id = $1 AND `+visibleCond("tenant_id", 6, 7),
			id, p.DisplayName, p.Email, p.Disabled, p.Unlock, ta, prov)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if p.Disabled != nil && *p.Disabled {
			_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id)
		}
		return err
	})
	if err != nil {
		return User{}, mapErr(err)
	}
	return s.GetUser(ctx, id)
}

// DeleteUser removes a user visible in the scope (sessions and bindings cascade).
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM users WHERE id = $1 AND `+visibleCond("tenant_id", 2, 3), id, ta, prov)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CountGlobalAdmins counts the enabled users of the scope's owner (ListUsers) with a global
// admin binding (last-admin protection).
func (s *Store) CountGlobalAdmins(ctx context.Context, exceptUser string) (int, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return 0, err
	}
	var n int
	err = s.pool.QueryRow(ctx, `SELECT count(*) FROM users u JOIN role_bindings b ON b.user_id = u.id
		WHERE b.role = 'admin' AND b.group_id IS NULL AND NOT u.disabled AND u.id::text <> $1 AND `+ownerCond("u.tenant_id", 2), exceptUser, owner).Scan(&n)
	return n, err
}

// SetPassword stores a new hash for a user visible in the scope and revokes every session of
// the user except keepSession.
func (s *Store) SetPassword(ctx context.Context, id, hash, keepSession string) error {
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return err
	}
	return mapErr(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, password_changed_at = now(), failed_logins = 0, locked_until = NULL
			WHERE id = $1 AND `+visibleCond("tenant_id", 3, 4), id, hash, ta, prov)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND id::text <> $2`, id, keepSession)
		return err
	}))
}

// RecordLoginFailure counts a failure and locks the account after MaxFailedLogins (sign-in; the
// user id comes from UserByName, so no scope).
func (s *Store) RecordLoginFailure(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE users SET failed_logins = failed_logins + 1,
		locked_until = CASE WHEN failed_logins + 1 >= $2 THEN now() + $3::interval ELSE locked_until END WHERE id = $1`,
		id, MaxFailedLogins, fmt.Sprintf("%d seconds", int(LockoutDuration/time.Second)))
	return err
}

// RecordLoginSuccess resets the failure counter.
func (s *Store) RecordLoginSuccess(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE users SET failed_logins = 0, locked_until = NULL, last_login = now() WHERE id = $1`, id)
	return err
}

// UseTOTPStep records an accepted TOTP time step; it fails if the step is not newer than the
// stored one (a replay, possibly against another replica).
func (s *Store) UseTOTPStep(ctx context.Context, id string, step uint64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2`, id, int64(step))
	return err == nil && tag.RowsAffected() == 1, err
}

// SetPendingTOTP stores a sealed secret awaiting confirmation.
func (s *Store) SetPendingTOTP(ctx context.Context, id, sealed string) error {
	_, err := s.pool.Exec(ctx, `UPDATE users SET totp_pending_sealed = $2 WHERE id = $1`, id, sealed)
	return mapErr(err)
}

// ActivateTOTP makes the pending secret active.
func (s *Store) ActivateTOTP(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE users SET totp_sealed = totp_pending_sealed, totp_pending_sealed = NULL WHERE id = $1 AND totp_pending_sealed IS NOT NULL`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: no pending TOTP enrolment", ErrConflict)
	}
	return mapErr(err)
}

// ClearTOTP removes MFA for a user visible in the scope.
func (s *Store) ClearTOTP(ctx context.Context, id string) error {
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE users SET totp_sealed = NULL, totp_pending_sealed = NULL WHERE id = $1 AND `+visibleCond("tenant_id", 2, 3), id, ta, prov)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return mapErr(err)
}

// Setting reads a boolean installation setting (provider-wide; no scope).
func (s *Store) Setting(ctx context.Context, key string) (bool, error) {
	var v bool
	err := s.pool.QueryRow(ctx, `SELECT value::boolean FROM settings WHERE key = $1`, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return v, err
}

// SetSetting writes a boolean setting.
func (s *Store) SetSetting(ctx context.Context, key string, v bool) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, to_jsonb($2::boolean))
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, v)
	return err
}

// Session is a browser or API session of a user.
type Session struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	MFA       bool      `json:"mfa"`
	SourceIP  string    `json:"src_ip"`
	UserAgent string    `json:"user_agent"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
	ExpiresAt time.Time `json:"expires_at"`
	// AuthenticatedAt is when the user last proved a credential (ADR-0159): the sign-in, a
	// re-authentication, or the identity provider's authentication time for SSO.
	AuthenticatedAt time.Time `json:"authenticated_at"`
	Current         bool      `json:"current"`
	csrfHash        []byte
}

// CSRFMatches compares a presented CSRF token with the session's.
func (s Session) CSRFMatches(token string) bool {
	h := hashToken(token)
	return len(s.csrfHash) == len(h) && subtleEq(s.csrfHash, h)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// CreateSession starts a session and returns it with its secret and CSRF token.
// CreateSession opens a session. authAt is when the user proved a credential: the zero time is
// now (a local sign-in); an SSO sign-in passes the identity provider's authentication time.
func (s *Store) CreateSession(ctx context.Context, userID string, mfa bool, srcIP, userAgent string, authAt time.Time) (Session, string, string, error) {
	secret := SessionPrefix + randomHex(32)
	csrf := randomHex(24)
	if len(userAgent) > 256 {
		userAgent = userAgent[:256]
	}
	sess := Session{UserID: userID, MFA: mfa, SourceIP: srcIP, UserAgent: userAgent}
	var at *time.Time
	if !authAt.IsZero() {
		at = &authAt
	}
	err := s.pool.QueryRow(ctx, `INSERT INTO sessions (token_hash, csrf_hash, user_id, mfa, src_ip, user_agent, expires_at, authenticated_at)
		VALUES ($1, $2, $3, $4, $5, $6, now() + $7::interval, least(coalesce($8, now()), now())) RETURNING id::text, created_at, last_seen, expires_at, authenticated_at`,
		hashToken(secret), hashToken(csrf), userID, mfa, srcIP, userAgent, fmt.Sprintf("%d seconds", int(SessionLifetime/time.Second)), at).
		Scan(&sess.ID, &sess.CreatedAt, &sess.LastSeen, &sess.ExpiresAt, &sess.AuthenticatedAt)
	if err != nil {
		return Session{}, "", "", mapErr(err)
	}
	return sess, secret, csrf, nil
}

// SessionByToken resolves a live session (absolute and idle limits) and slides its idle timer.
// Sessions of disabled users and of users of disabled tenants are refused. No scope: the
// session determines it.
func (s *Store) SessionByToken(ctx context.Context, secret string) (Session, User, error) {
	if !strings.HasPrefix(secret, SessionPrefix) || len(secret) != len(SessionPrefix)+64 {
		return Session{}, User{}, ErrNotFound
	}
	var sess Session
	err := s.pool.QueryRow(ctx, `UPDATE sessions SET last_seen = now()
		WHERE token_hash = $1 AND expires_at > now() AND last_seen > now() - $2::interval
		  AND user_id IN (SELECT u.id FROM users u WHERE NOT u.disabled
		      AND NOT coalesce((SELECT t.disabled FROM tenants t WHERE t.id = u.tenant_id), false))
		RETURNING id::text, user_id::text, mfa, src_ip, user_agent, created_at, last_seen, expires_at, authenticated_at, csrf_hash`,
		hashToken(secret), fmt.Sprintf("%d seconds", int(SessionIdle/time.Second))).
		Scan(&sess.ID, &sess.UserID, &sess.MFA, &sess.SourceIP, &sess.UserAgent, &sess.CreatedAt, &sess.LastSeen, &sess.ExpiresAt, &sess.AuthenticatedAt, &sess.csrfHash)
	if err != nil {
		return Session{}, User{}, mapErr(err)
	}
	u, err := s.getUser(ctx, `id = $1`, sess.UserID)
	return sess, u, err
}

// MarkAuthenticated records that the session's user proved a credential again (step-up
// re-authentication, ADR-0159).
func (s *Store) MarkAuthenticated(ctx context.Context, sessionID string) error {
	t, err := s.pool.Exec(ctx, `UPDATE sessions SET authenticated_at = now() WHERE id = $1 AND expires_at > now()`, sessionID)
	if err != nil {
		return err
	}
	if t.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// UserProvider is the identity provider a federated user signs in with: source "oidc" or
// "saml" and the provider's id; "local" and "" for a local user.
func (s *Store) UserProvider(ctx context.Context, userID string) (string, string, error) {
	var source string
	var oidcID, samlID *string
	err := s.pool.QueryRow(ctx, `SELECT source, provider_id::text, saml_provider_id::text FROM users WHERE id = $1`, userID).Scan(&source, &oidcID, &samlID)
	if err != nil {
		return "", "", mapErr(err)
	}
	switch {
	case source == "oidc" && oidcID != nil:
		return source, *oidcID, nil
	case source == "saml" && samlID != nil:
		return source, *samlID, nil
	}
	return source, "", nil
}

// ListSessions returns a user's live sessions.
func (s *Store) ListSessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text, user_id::text, mfa, src_ip, user_agent, created_at, last_seen, expires_at FROM sessions
		WHERE user_id = $1 AND expires_at > now() AND last_seen > now() - $2::interval ORDER BY created_at`,
		userID, fmt.Sprintf("%d seconds", int(SessionIdle/time.Second)))
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Session, error) {
		var x Session
		return x, r.Scan(&x.ID, &x.UserID, &x.MFA, &x.SourceIP, &x.UserAgent, &x.CreatedAt, &x.LastSeen, &x.ExpiresAt)
	})
	if out == nil {
		out = []Session{}
	}
	return out, err
}

// DeleteSession ends one session of a user.
func (s *Store) DeleteSession(ctx context.Context, userID, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// PurgeSessions deletes expired sessions and abandoned OIDC, SAML and WebAuthn ceremonies (housekeeping).
func (s *Store) PurgeSessions(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= now() OR last_seen <= now() - $1::interval`,
		fmt.Sprintf("%d seconds", int(SessionIdle/time.Second)))
	if err != nil {
		return 0, err
	}
	for _, q := range []string{`DELETE FROM oidc_states WHERE expires_at <= now()`, `DELETE FROM saml_requests WHERE expires_at <= now()`,
		`DELETE FROM webauthn_challenges WHERE expires_at <= now()`} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			return tag.RowsAffected(), err
		}
	}
	return tag.RowsAffected(), nil
}

// GetEnrollToken returns one enrolment token in scope.
func (s *Store) GetEnrollToken(ctx context.Context, id string) (EnrollToken, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return EnrollToken{}, err
	}
	return scanEnrollToken(s.pool.QueryRow(ctx, `SELECT `+enrollTokenCols+` FROM enrollment_tokens WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta))
}
