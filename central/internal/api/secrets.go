package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/openapi"
)

// SecretInput sets a Central secret's value (write-only: it is never returned).
type SecretInput struct {
	Value       string `json:"value" jsonschema:"required,minLength=1,maxLength=8192"`
	Description string `json:"description,omitempty" jsonschema:"maxLength=200"`
}

var secretNameParam = openapi.Param{Name: "id", In: "path", Description: "Secret name, as in secret://<name>", Schema: map[string]any{"type": "string", "pattern": enroll.SecretNameRE.String()}}

// secretAAD binds a sealed value to its tenant and name, so a sealed value cannot be moved to
// another secret or tenant. The default tenant keeps the form from before multi-tenancy, so
// its stored values still open (ADR-0136).
func secretAAD(tenant, name string) string {
	if tenant == "" || tenant == tenancy.DefaultID {
		return "central-secret:" + name
	}
	return "central-secret:" + tenant + ":" + name
}

func (s *Server) secretName(r *http.Request) (string, error) {
	name := r.PathValue("id")
	if !enroll.SecretNameRE.MatchString(name) {
		return "", errf(http.StatusBadRequest, "secret.bad_name", "secret names are 1-64 letters, digits, '.', '_' or '-', starting with a letter or digit")
	}
	return name, nil
}

// secretRoutes manage the secrets. Configuration documents reference one as secret://<name>;
// devices whose desired configuration references it receive the value over the device channel
// and re-apply their configuration when it changes.
//
// secretRoutes manage the secrets Central distributes to devices (CEN-04, ADR-0106).
func (s *Server) secretRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/v1/secrets", ID: "secrets.list", Tag: "config", Summary: "List Central secrets (names and metadata; values are never returned)", MinRole: RoleAuditor, Response: []store.Secret{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListSecrets(r.Context()) }},
		{Method: "PUT", Path: "/api/v1/secrets/{id}", ID: "secrets.put", Tag: "config", Summary: "Create or replace a Central secret", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{secretNameParam}, Request: SecretInput{}, Response: store.Secret{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				name, err := s.secretName(r)
				if err != nil {
					return nil, err
				}
				if s.box == nil {
					return nil, errf(http.StatusServiceUnavailable, "secret.unavailable", "the secrets key (GENCORE_CENTRAL_SECRETS_KEY_FILE) is not configured; Central cannot hold secrets")
				}
				var in SecretInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if in.Value == "" || len(in.Value) > 8192 || len(in.Description) > 200 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "value must be 1-8192 characters and the description at most 200")
				}
				// The appliance refuses password hashes as secrets (they could be referenced as an
				// admin password); refuse them here so the push does not fail later.
				for _, pfx := range []string{"$argon2", "$2a$", "$2b$", "$2y$"} {
					if strings.HasPrefix(in.Value, pfx) {
						return nil, errf(http.StatusUnprocessableEntity, "secret.password_hash", "password hashes cannot be distributed as secrets")
					}
				}
				sealed, err := s.box.Seal(in.Value, secretAAD(principal(r.Context()).Scope.Tenant, name))
				if err != nil {
					return nil, err
				}
				return s.b.PutSecret(r.Context(), name, sealed, in.Description, principal(r.Context()).Name)
			}},
		{Method: "DELETE", Path: "/api/v1/secrets/{id}", ID: "secrets.delete", Tag: "config", Summary: "Delete a Central secret no device configuration references", MinRole: RoleAdmin, Audit: true, Status: http.StatusNoContent,
			Params: []openapi.Param{secretNameParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				name, err := s.secretName(r)
				if err != nil {
					return nil, err
				}
				users, err := s.b.SecretUsers(r.Context(), name)
				if err != nil {
					return nil, err
				}
				if len(users) > 0 {
					if len(users) > 10 {
						users = append(users[:10], "…")
					}
					return nil, errf(http.StatusConflict, "secret.in_use", "secret %q is referenced by the configuration of %s", name, strings.Join(users, ", "))
				}
				return nil, s.b.DeleteSecret(r.Context(), name)
			}},
	}
}

// deviceSecrets opens the secrets a device's desired configuration references.
func (s *Server) deviceSecrets(r *http.Request, deviceID string) (enroll.SecretBundle, error) {
	rows, err := s.b.DeviceSecrets(r.Context(), deviceID)
	if err != nil {
		return enroll.SecretBundle{}, err
	}
	b := enroll.SecretBundle{Secrets: map[string]string{}}
	epochs := map[string]int64{}
	for _, x := range rows {
		if s.box == nil {
			return enroll.SecretBundle{}, errf(http.StatusServiceUnavailable, "secret.unavailable", "the secrets key is not configured")
		}
		v, err := s.box.Open(x.Sealed, secretAAD(principal(r.Context()).Scope.Tenant, x.Name))
		if err != nil {
			return enroll.SecretBundle{}, errors.New("secret " + x.Name + ": cannot be opened with the configured secrets key")
		}
		b.Secrets[x.Name], epochs[x.Name] = v, x.Epoch
	}
	b.Hash = enroll.SecretStateHash(epochs)
	return b, nil
}

// secretsHash is the heartbeat's SecretsHash: the state of the referenced secrets, unopened.
func (s *Server) secretsHash(r *http.Request, deviceID string) (string, error) {
	rows, err := s.b.DeviceSecrets(r.Context(), deviceID)
	if err != nil {
		return "", err
	}
	epochs := make(map[string]int64, len(rows))
	for _, x := range rows {
		epochs[x.Name] = x.Epoch
	}
	return enroll.SecretStateHash(epochs), nil
}

// deviceSecretRoutes serve a device the secrets its configuration references (mTLS).
func (s *Server) deviceSecretRoutes() []Route {
	return []Route{
		{Method: "GET", Path: enroll.PathSecrets, ID: "device.secrets", Tag: "device-channel", Summary: "The Central secrets the caller's desired configuration references", MinRole: RoleDevice, Audit: true, Response: enroll.SecretBundle{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				w.Header().Set("Cache-Control", "no-store")
				return s.deviceSecrets(r, principal(r.Context()).TokenID)
			}},
	}
}
