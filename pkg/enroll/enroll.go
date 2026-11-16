// Package enroll holds the wire types and identity helpers shared by gencore-agent and Gencore
// Central for device enrolment and the v1 device channel (ADR-0015).
package enroll

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Endpoint paths on Central's device listener.
const (
	PathCA        = "/enroll/v1/ca"        // GET, no client certificate: the device CA (PEM)
	PathEnroll    = "/enroll/v1/enroll"    // POST Request → Response (201 issued, 202 pending)
	PathRenew     = "/device/v1/renew"     // POST RenewRequest → Response (mTLS)
	PathHeartbeat = "/device/v1/heartbeat" // POST Heartbeat → HeartbeatReply (mTLS)
)

// TokenPrefix marks enrolment tokens.
const TokenPrefix = "gce_"

// Request is an enrolment request.
type Request struct {
	Token    string `json:"token" jsonschema:"required"`
	DeviceID string `json:"device_id" jsonschema:"required"`
	Name     string `json:"name,omitempty" jsonschema:"description=Proposed device name (defaults to the hostname)"`
	Serial   string `json:"serial,omitempty"`
	Version  string `json:"agent_version,omitempty"`
	CSR      string `json:"csr" jsonschema:"required,description=PEM certificate signing request"`
}

// Status of an enrolment or renewal.
const (
	StatusIssued  = "issued"
	StatusPending = "pending_approval"
)

// Response carries the issued certificate, or the pending state.
type Response struct {
	Status      string `json:"status" jsonschema:"required,enum=issued,enum=pending_approval"`
	DeviceID    string `json:"device_id"`
	Certificate string `json:"certificate,omitempty" jsonschema:"description=PEM device certificate"`
	CA          string `json:"ca,omitempty" jsonschema:"description=PEM device CA"`
	// RetryAfter is the polling interval in seconds while pending.
	RetryAfter int `json:"retry_after,omitempty"`
}

// RenewRequest asks for a new certificate for the caller's own device.
type RenewRequest struct {
	CSR string `json:"csr" jsonschema:"required"`
}

// Heartbeat reports device state.
type Heartbeat struct {
	AgentVersion   string            `json:"agent_version"`
	RunningVersion int64             `json:"running_version"`
	Hostname       string            `json:"hostname"`
	Healthy        bool              `json:"healthy"`
	Checks         map[string]string `json:"checks,omitempty" jsonschema:"description=Failing health checks and their errors"`
}

// HeartbeatReply tells the agent what Central expects next.
type HeartbeatReply struct {
	// RenewAfter is when the agent should renew its certificate (RFC 3339).
	RenewAfter string `json:"renew_after"`
	// Interval is the heartbeat interval in seconds.
	Interval int `json:"interval"`
}

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidDeviceID reports whether id is a lower-case UUID.
func ValidDeviceID(id string) bool { return reUUID.MatchString(id) }

// DeviceURI is the URI SAN of a device certificate.
func DeviceURI(id string) *url.URL { return &url.URL{Scheme: "urn", Opaque: "gencore:device:" + id} }

// DeviceIDFromCert returns the device id named by the certificate's single device URI SAN.
func DeviceIDFromCert(c *x509.Certificate) (string, error) {
	var ids []string
	for _, u := range c.URIs {
		if u.Scheme == "urn" && strings.HasPrefix(u.Opaque, "gencore:device:") {
			ids = append(ids, strings.TrimPrefix(u.Opaque, "gencore:device:"))
		}
	}
	if len(ids) != 1 || !ValidDeviceID(ids[0]) {
		return "", errors.New("enroll: certificate must carry exactly one urn:gencore:device:<uuid> SAN")
	}
	return ids[0], nil
}

// Fingerprint is "sha256:" plus the hex SHA-256 of a certificate's DER bytes.
func Fingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return "sha256:" + hex.EncodeToString(h[:])
}

// CheckFingerprint compares a certificate with an operator-supplied fingerprint
// (case-insensitive, colons allowed, "sha256:" prefix optional).
func CheckFingerprint(c *x509.Certificate, want string) error {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(want), "sha256:"), ":", ""))
	got := strings.TrimPrefix(Fingerprint(c), "sha256:")
	if len(norm) != 64 || norm != got {
		return fmt.Errorf("enroll: CA fingerprint mismatch: got sha256:%s", got)
	}
	return nil
}
