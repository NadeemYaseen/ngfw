package api

import (
	"net/http"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/authn"
	"github.com/gencore/ngfw/pkg/openapi"
)

// Users and API tokens are split into tenant ones (/api/v1/users, /api/v1/tokens: those of the
// request's tenant, managed by its admins) and provider ones (/api/v1/provider/…: the staff and
// automation of the provider operating Central), ADR-0136 §6.

// accountKind names the kind of user or token routes.
type accountKind struct {
	provider bool
	prefix   string // path prefix after /api/v1
	id       string // operation id prefix
	noun     string
}

var (
	tenantAccounts   = accountKind{prefix: "/api/v1", id: "", noun: "the tenant's"}
	providerAccounts = accountKind{provider: true, prefix: "/api/v1/provider", id: "provider_", noun: "the provider's"}
)

func (k accountKind) route(rt Route) Route {
	rt.Path = k.prefix + rt.Path
	rt.ID = k.id + rt.ID
	rt.Provider = k.provider
	return rt
}

// owns reports whether a user or token of tenant t (nil: the provider) belongs to the routes'
// kind in the request's scope.
func (k accountKind) owns(r *http.Request, t *string) bool {
	if k.provider {
		return t == nil
	}
	return t != nil && *t == principal(r.Context()).Scope.Tenant
}

// userFor loads the path's user, reporting users of another kind or tenant as not found.
func (s *Server) userFor(r *http.Request, k accountKind) (store.User, error) {
	id, err := pathID(r)
	if err != nil {
		return store.User{}, err
	}
	u, err := s.b.GetUser(r.Context(), id)
	if err != nil {
		return u, err
	}
	if !k.owns(r, u.TenantID) {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

// adminGuard protects the last global administrator of the provider, and of a tenant when a
// tenant principal would lock its tenant out (the provider can always restore a tenant's admins,
// and must be able to empty a tenant before deleting it).
func (s *Server) adminGuard(r *http.Request, k accountKind, userID string) error {
	if !k.provider && principal(r.Context()).provider() {
		return nil
	}
	return s.lastAdminGuard(r, userID)
}

func (s *Server) userRoutes(k accountKind) []Route {
	return []Route{
		k.route(Route{Method: "GET", Path: "/users", ID: "users.list", Tag: "iam", Summary: "List " + k.noun + " users with their bindings", MinRole: RoleAdmin, Response: []store.User{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListUsers(r.Context()) }}),
		k.route(Route{Method: "POST", Path: "/users", ID: "users.create", Tag: "iam", Summary: "Create a local user of " + k.noun, MinRole: RoleAdmin, Audit: true,
			Request: UserInput{}, Response: store.User{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in UserInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := authn.CheckPasswordPolicy(in.Password, in.Username); err != nil {
					return nil, errf(http.StatusUnprocessableEntity, "auth.weak_password", "%v", err)
				}
				hash, err := authn.HashPassword(in.Password)
				if err != nil {
					return nil, err
				}
				return s.b.CreateUser(r.Context(), in.Username, in.DisplayName, in.Email, hash, principal(r.Context()).Name, in.Bindings)
			}}),
		k.route(Route{Method: "GET", Path: "/users/{id}", ID: "users.get", Tag: "iam", Summary: "Get a user of " + k.noun, MinRole: RoleAdmin, Response: store.User{},
			Params:  []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.userFor(r, k) }}),
		k.route(Route{Method: "PATCH", Path: "/users/{id}", ID: "users.update", Tag: "iam", Summary: "Change name, e-mail, disable/enable or unlock a user", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.UserPatch{}, Response: store.User{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				u, err := s.userFor(r, k)
				if err != nil {
					return nil, err
				}
				var in store.UserPatch
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if in.Disabled != nil && *in.Disabled && isGlobalAdmin(u.Bindings) {
					if err := s.adminGuard(r, k, u.ID); err != nil {
						return nil, err
					}
				}
				return s.b.UpdateUser(r.Context(), u.ID, in)
			}}),
		k.route(Route{Method: "PUT", Path: "/users/{id}/bindings", ID: "users.bindings", Tag: "iam", Summary: "Replace a user's role bindings", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: []store.Binding{}, Response: store.User{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				u, err := s.userFor(r, k)
				if err != nil {
					return nil, err
				}
				var in []store.Binding
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if !isGlobalAdmin(in) {
					if err := s.adminGuard(r, k, u.ID); err != nil {
						return nil, err
					}
				}
				return s.b.SetBindings(r.Context(), u.ID, in)
			}}),
		k.route(Route{Method: "POST", Path: "/users/{id}/password", ID: "users.password_reset", Tag: "iam", Summary: "Set a user's password (signs all their sessions out)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: PasswordReset{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				u, err := s.userFor(r, k)
				if err != nil {
					return nil, err
				}
				var in PasswordReset
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := authn.CheckPasswordPolicy(in.Password, u.Username); err != nil {
					return nil, errf(http.StatusUnprocessableEntity, "auth.weak_password", "%v", err)
				}
				hash, err := authn.HashPassword(in.Password)
				if err != nil {
					return nil, err
				}
				return nil, s.b.SetPassword(r.Context(), u.ID, hash, "")
			}}),
		k.route(Route{Method: "DELETE", Path: "/users/{id}/mfa", ID: "users.mfa_reset", Tag: "iam", Summary: "Remove a user's TOTP and security keys (lost authenticator)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				u, err := s.userFor(r, k)
				if err != nil {
					return nil, err
				}
				if err := s.b.ClearTOTP(r.Context(), u.ID); err != nil {
					return nil, err
				}
				return nil, s.b.ClearWebAuthn(r.Context(), u.ID)
			}}),
		k.route(Route{Method: "DELETE", Path: "/users/{id}", ID: "users.delete", Tag: "iam", Summary: "Delete a user", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				u, err := s.userFor(r, k)
				if err != nil {
					return nil, err
				}
				if isGlobalAdmin(u.Bindings) {
					if err := s.adminGuard(r, k, u.ID); err != nil {
						return nil, err
					}
				}
				return nil, s.b.DeleteUser(r.Context(), u.ID)
			}}),
	}
}

func (s *Server) tokenRoutes(k accountKind) []Route {
	return []Route{
		k.route(Route{Method: "GET", Path: "/tokens", ID: "tokens.list", Tag: "access", Summary: "List " + k.noun + " live API tokens", MinRole: RoleAdmin, Response: []store.Token{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListTokens(r.Context()) }}),
		k.route(Route{Method: "POST", Path: "/tokens", ID: "tokens.create", Tag: "access", StepUp: true, Summary: "Create an API token of " + k.noun + " (the secret is returned once)", MinRole: RoleAdmin, Audit: true,
			Request: TokenInput{}, Response: CreatedToken{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in TokenInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if in.Name == "" || len(in.Name) > 64 || in.TTLHours < 0 || in.TTLHours > 87600 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "name must be 1-64 characters and ttl_hours 0-87600")
				}
				tok, secret, err := s.b.CreateToken(r.Context(), in.Name, in.Role, principal(r.Context()).Name, time.Duration(in.TTLHours)*time.Hour)
				if err != nil {
					return nil, err
				}
				return CreatedToken{Token: tok, Secret: secret}, nil
			}}),
		k.route(Route{Method: "DELETE", Path: "/tokens/{id}", ID: "tokens.revoke", Tag: "access", Summary: "Revoke an API token of " + k.noun, MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.RevokeToken(r.Context(), id)
			}}),
	}
}
