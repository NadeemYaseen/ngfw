package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gencore/ngfw/central/internal/ca"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/wake"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/openapi"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// RoleDevice marks device-channel routes: the caller is an enrolled device proven by its client
// certificate (ADR-0015 §4).
const RoleDevice = "device"

// HeartbeatInterval is what Central asks agents to use unless Options.HeartbeatInterval says
// otherwise. Agents accept 10 s to 1 h.
const HeartbeatInterval = 60 * time.Second

var deviceSecurity = []map[string][]string{{"deviceCert": {}}}

// DeviceTLSConfig is the device listener's TLS configuration: server certificate from the CA,
// client certificates optional at the handshake (enrolment has none) and verified against the CA.
func DeviceTLSConfig(authority *ca.CA, hosts []string) (*tls.Config, error) {
	cert, err := authority.ServerCertificate(hosts)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    authority.Pool(),
	}, nil
}

// DeviceHandler serves the device listener (enrolment and the mTLS device channel).
func (s *Server) DeviceHandler() http.Handler { return s.deviceMux }

// signer issues device certificates. Issuing the first certificate brings a device under
// management, so it is where Central's licence capacity is enforced (ADR-0132 §4): enrolment
// with an auto-approving token and manual approval alike; renewals are not affected.
func (s *Server) signer() store.Signer {
	return func(ctx context.Context, csr, id string) (ca.Issued, error) {
		if err := s.checkCapacity(context.WithoutCancel(ctx), id); err != nil {
			return ca.Issued{}, err
		}
		return s.ca.SignDevice(csr, id, ca.DeviceCertTTL)
	}
}

func (s *Server) needCA() error {
	if s.ca == nil {
		return errf(http.StatusServiceUnavailable, "ca.unavailable", "the device CA is not configured (gencore-central init-ca)")
	}
	return nil
}

// deviceFromTLS authenticates a device-channel call.
func (s *Server) deviceFromTLS(r *http.Request) (Principal, string, error) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return Principal{}, "", errf(http.StatusUnauthorized, "auth.device_cert", "a device certificate is required")
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if !hasClientAuth(leaf) {
		return Principal{}, "", errf(http.StatusUnauthorized, "auth.device_cert", "certificate is not a device certificate")
	}
	id, err := enroll.DeviceIDFromCert(leaf)
	if err != nil {
		return Principal{}, "", errf(http.StatusUnauthorized, "auth.device_cert", "%v", err)
	}
	serial := ca.SerialHex(leaf)
	d, err := s.b.DeviceByCertificate(r.Context(), id, serial)
	if err != nil {
		if errors.Is(err, store.ErrDenied) {
			return Principal{Kind: KindDevice, Name: "device:" + id, Role: RoleDevice}, "", errf(http.StatusForbidden, "auth.device_denied", "%v", err)
		}
		return Principal{}, "", err
	}
	// The device works in its own tenant (ADR-0136 §1).
	return Principal{Kind: KindDevice, TokenID: id, Name: "device:" + id, Role: RoleDevice, Tenant: d.TenantID}, serial, nil
}

func hasClientAuth(c *x509.Certificate) bool {
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

// EnrollTokenInput creates an enrolment token.
type EnrollTokenInput struct {
	Name        string  `json:"name" jsonschema:"required,minLength=1,maxLength=64"`
	GroupID     *string `json:"group_id,omitempty" jsonschema:"description=Group assigned to devices enrolling with this token"`
	MaxUses     int     `json:"max_uses,omitempty" jsonschema:"minimum=1,maximum=10000,description=Default 1"`
	TTLHours    int     `json:"ttl_hours" jsonschema:"required,minimum=1,maximum=720"`
	AutoApprove bool    `json:"auto_approve,omitempty" jsonschema:"description=Issue certificates without manual approval (admin only)"`
}

// CreatedEnrollToken returns the secret and what the appliance needs, once.
type CreatedEnrollToken struct {
	store.EnrollToken
	Secret        string `json:"secret"`
	CAFingerprint string `json:"ca_fingerprint"`
	Command       string `json:"command" jsonschema:"description=Run on the appliance (replace CENTRAL with the device listener URL)"`
}

// CAInfo describes the device CA.
type CAInfo struct {
	Certificate string    `json:"certificate"`
	Fingerprint string    `json:"fingerprint"`
	NotAfter    time.Time `json:"not_after"`
}

func (s *Server) enrollmentRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/v1/ca", ID: "ca.get", Tag: "enrollment", Summary: "The device CA certificate and its fingerprint", MinRole: RoleAuditor, Response: CAInfo{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needCA(); err != nil {
					return nil, err
				}
				return CAInfo{Certificate: string(s.ca.PEM), Fingerprint: enroll.Fingerprint(s.ca.Cert), NotAfter: s.ca.Cert.NotAfter}, nil
			}},
		{Method: "GET", Path: "/api/v1/enrollment-tokens", ID: "enrollment_tokens.list", Tag: "enrollment", Summary: "List live enrolment tokens", MinRole: RoleOperator, Scoped: true, Response: []store.EnrollToken{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				all, err := s.b.ListEnrollTokens(r.Context())
				p := principal(r.Context())
				if err != nil || p.global(RoleOperator) {
					return all, err
				}
				out := []store.EnrollToken{}
				for _, t := range all {
					if p.can(RoleOperator, t.GroupID) {
						out = append(out, t)
					}
				}
				return out, nil
			}},
		{Method: "POST", Path: "/api/v1/enrollment-tokens", ID: "enrollment_tokens.create", Tag: "enrollment", Summary: "Create an enrolment token (the secret is returned once)", MinRole: RoleOperator, Scoped: true, Audit: true,
			Request: EnrollTokenInput{}, Response: CreatedEnrollToken{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needCA(); err != nil {
					return nil, err
				}
				var in EnrollTokenInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if in.Name == "" || len(in.Name) > 64 || in.TTLHours < 1 || in.TTLHours > 720 || in.MaxUses < 0 || in.MaxUses > 10000 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "name 1-64 characters, ttl_hours 1-720, max_uses 1-10000")
				}
				if in.GroupID != nil && !reUUID.MatchString(*in.GroupID) {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "group_id must be a UUID")
				}
				p := principal(r.Context())
				if !p.can(RoleOperator, in.GroupID) {
					return nil, forbidden(p, "create enrolment tokens for that group")
				}
				if in.AutoApprove && !p.can(RoleAdmin, in.GroupID) {
					return nil, errf(http.StatusForbidden, "auth.forbidden", "only admins may create auto-approving tokens")
				}
				tok, secret, err := s.b.CreateEnrollToken(r.Context(), in.Name, in.GroupID, in.MaxUses, time.Duration(in.TTLHours)*time.Hour, in.AutoApprove, p.Name)
				if err != nil {
					return nil, err
				}
				fp := enroll.Fingerprint(s.ca.Cert)
				return CreatedEnrollToken{EnrollToken: tok, Secret: secret, CAFingerprint: fp,
					Command: "gencore-agent enroll --central https://CENTRAL:8443 --token " + secret + " --ca-fingerprint " + fp}, nil
			}},
		{Method: "DELETE", Path: "/api/v1/enrollment-tokens/{id}", ID: "enrollment_tokens.revoke", Tag: "enrollment", Summary: "Revoke an enrolment token", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				t, err := s.b.GetEnrollToken(r.Context(), id)
				if err != nil {
					return nil, err
				}
				if p := principal(r.Context()); !p.can(RoleOperator, t.GroupID) {
					return nil, store.ErrNotFound
				}
				return nil, s.b.RevokeEnrollToken(r.Context(), id)
			}},
		{Method: "POST", Path: "/api/v1/devices/{id}/approve", ID: "devices.approve", Tag: "enrollment", Summary: "Approve a device awaiting enrolment approval (issues its certificate)", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam}, Response: store.Device{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needCA(); err != nil {
					return nil, err
				}
				d, err := s.deviceFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				return s.b.ApproveDevice(r.Context(), d.ID, s.signer())
			}},
		{Method: "POST", Path: "/api/v1/devices/{id}/reset-enrollment", ID: "devices.reset_enrollment", Tag: "enrollment", Summary: "Invalidate the device certificate; the device must enrol again with a new token", MinRole: RoleAdmin, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam}, Response: store.Device{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleAdmin)
				if err != nil {
					return nil, err
				}
				return s.b.ResetEnrollment(r.Context(), d.ID)
			}},
	}
}

// deviceRoutes are served on the device listener only.
func (s *Server) deviceRoutes() []Route {
	return []Route{
		{Method: "GET", Path: enroll.PathCA, ID: "device.ca", Tag: "device-channel", Summary: "Device CA certificate (PEM); verify its fingerprint before trusting it",
			RawSuccess: map[string]any{"description": "PEM certificate", "content": map[string]any{"application/x-pem-file": map[string]any{"schema": map[string]any{"type": "string"}}}},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needCA(); err != nil {
					return nil, err
				}
				w.Header().Set("Content-Type", "application/x-pem-file")
				_, _ = w.Write(s.ca.PEM)
				return nil, nil
			}},
		{Method: "POST", Path: enroll.PathEnroll, ID: "device.enroll", Tag: "device-channel", Summary: "Enrol with a token: 201 with the certificate, or 202 while awaiting approval (re-send to poll)", Audit: true,
			Request: enroll.Request{}, Response: enroll.Response{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needCA(); err != nil {
					return nil, err
				}
				var req enroll.Request
				if err := decode(r, &req); err != nil {
					return nil, err
				}
				res, err := s.b.Enroll(r.Context(), req, s.signer())
				if err == nil {
					setTenant(r, &res.Device.TenantID) // audited in the device's tenant
				}
				if errors.Is(err, store.ErrDenied) {
					return nil, errf(http.StatusForbidden, "enroll.denied", "%v", err)
				}
				if err != nil {
					return nil, err
				}
				if res.CertPEM == "" {
					w.Header().Set("Retry-After", "30")
					writeJSON(w, http.StatusAccepted, enroll.Response{Status: enroll.StatusPending, DeviceID: req.DeviceID, RetryAfter: 30})
					return nil, nil
				}
				return enroll.Response{Status: enroll.StatusIssued, DeviceID: req.DeviceID, Certificate: res.CertPEM, CA: string(s.ca.PEM)}, nil
			}},
		{Method: "POST", Path: enroll.PathRenew, ID: "device.renew", Tag: "device-channel", Summary: "Renew the caller's own device certificate", MinRole: RoleDevice, Audit: true,
			Request: enroll.RenewRequest{}, Response: enroll.Response{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needCA(); err != nil {
					return nil, err
				}
				var req enroll.RenewRequest
				if err := decode(r, &req); err != nil {
					return nil, err
				}
				p := principal(r.Context())
				certPEM, err := s.b.RenewCertificate(r.Context(), p.TokenID, serialFrom(r), req.CSR, s.signer())
				if err != nil {
					return nil, err
				}
				return enroll.Response{Status: enroll.StatusIssued, DeviceID: p.TokenID, Certificate: certPEM, CA: string(s.ca.PEM)}, nil
			}},
		{Method: "POST", Path: enroll.PathHeartbeat, ID: "device.heartbeat", Tag: "device-channel", Summary: "Report device state; the reply says when to renew", MinRole: RoleDevice,
			Request: enroll.Heartbeat{}, Response: enroll.HeartbeatReply{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var hb enroll.Heartbeat
				if err := decode(r, &hb); err != nil {
					return nil, err
				}
				if len(hb.Checks) > 64 || len(hb.AgentVersion) > 64 || len(hb.Hostname) > 253 || len(hb.Installed) > 8 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "heartbeat fields too large")
				}
				if o := hb.LocalOverride; o != nil && (len(o.By) > 64 || len(o.Reason) > 1024 || o.Since.IsZero()) {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "local_override: since required, by at most 64 and reason at most 1024 bytes")
				}
				for k, v := range hb.Installed {
					if !tufrepo.IsClass(k) || len(v) > 64 {
						return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "installed: unknown class %q or version too long", k)
					}
				}
				p := principal(r.Context())
				if err := s.b.RecordHeartbeat(r.Context(), p.TokenID, hb); err != nil {
					return nil, err
				}
				leaf := r.TLS.VerifiedChains[0][0]
				life := leaf.NotAfter.Sub(leaf.NotBefore)
				renew := leaf.NotAfter.Add(-life / 3)
				reply, err := s.desiredState(r, p.TokenID)
				if err != nil {
					return nil, err
				}
				reply.RenewAfter, reply.Interval = renew.UTC().Format(time.RFC3339), int(s.heartbeat/time.Second)
				return reply, nil
			}},
		{Method: "GET", Path: enroll.PathWait, ID: "device.wait", Tag: "device-channel", Summary: "Wait until the device has something new to fetch (long-poll)", MinRole: RoleDevice,
			Description: "Held until a change to the device's desired configuration, secrets, licence or update offers, or for timeout seconds (at most 50). Answers wake true at once when state no longer matches the last heartbeat reply's state. On wake the device sends a heartbeat. Lowers the delay of a deploy from the heartbeat interval to about a second (AGT-07, ADR-0157).",
			Params: []openapi.Param{
				{Name: "state", In: "query", Description: "The state of the device's last heartbeat reply", Schema: map[string]any{"type": "string"}},
				{Name: "timeout", In: "query", Description: "Seconds to wait, 1 to 50 (default 50)", Schema: map[string]any{"type": "integer", "minimum": 1, "maximum": enroll.WaitMax}},
			},
			Response: enroll.WaitReply{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if s.wake == nil {
					return nil, errf(http.StatusServiceUnavailable, "wake.unavailable", "device wake is not running on this Central")
				}
				timeout := enroll.WaitMax
				if v := r.URL.Query().Get("timeout"); v != "" {
					n, err := strconv.Atoi(v)
					if err != nil || n < 1 || n > enroll.WaitMax {
						return nil, errf(http.StatusBadRequest, "request.invalid", "timeout must be 1 to %d seconds", enroll.WaitMax)
					}
					timeout = n
				}
				id := principal(r.Context()).TokenID
				// Subscribe before reading the state, so a change in between is not missed.
				woken, cancel, ok := s.wake.Subscribe(id)
				defer cancel()
				if !ok {
					return nil, errf(http.StatusTooManyRequests, "wake.too_many", "this device already holds %d waits", wake.MaxPerDevice)
				}
				if st := r.URL.Query().Get("state"); st != "" {
					cur, err := s.desiredState(r, id)
					if err != nil {
						return nil, err
					}
					if cur.State != st {
						return enroll.WaitReply{Wake: true}, nil
					}
				}
				t := time.NewTimer(time.Duration(timeout) * time.Second)
				defer t.Stop()
				select {
				case <-woken:
					return enroll.WaitReply{Wake: true}, nil
				case <-t.C:
					return enroll.WaitReply{}, nil
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}},
	}
}

// desiredState is what device id should fetch: its desired configuration and secrets, licence
// and update offers, with their fingerprint (the heartbeat reply without its timing fields).
func (s *Server) desiredState(r *http.Request, id string) (enroll.HeartbeatReply, error) {
	var reply enroll.HeartbeatReply
	if v, err := s.b.DesiredConfig(r.Context(), id, false); err == nil {
		reply.DesiredVersion, reply.DesiredHash = v.Version, v.ContentHash
		if reply.SecretsHash, err = s.secretsHash(r, id); err != nil {
			return reply, err
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return reply, err
	}
	lh, err := s.licenseHash(r.Context(), id)
	if err != nil {
		return reply, err
	}
	reply.LicenseHash = lh
	if s.release != nil {
		offers, err := s.release.Offers(r.Context(), id)
		if err != nil {
			return reply, err
		}
		reply.Updates = offers
	}
	reply.State = enroll.StateOf(reply)
	return reply, nil
}

func serialFrom(r *http.Request) string { return ca.SerialHex(r.TLS.VerifiedChains[0][0]) }
