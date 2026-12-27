// Package enroll holds the wire types and identity helpers shared by gencore-agent and Gencore
// Central for device enrolment and the v1 device channel (ADR-0015).
package enroll

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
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
	// RunningHash is appconfig.ContentHash of the running configuration (drift detection).
	RunningHash string `json:"running_hash,omitempty"`
	// AppliedVersion is the last Central config version this device applied.
	AppliedVersion int `json:"applied_version,omitempty"`
	// Installed maps each artefact class to the installed version (ADR-0022 §6).
	Installed map[string]string `json:"installed,omitempty"`
	// LocalOverride is set while the operator refuses Central changes (ADR-0023); absent = off.
	LocalOverride *LocalOverride `json:"local_override,omitempty"`
	// HA is the device's part in an HA pair (ADR-0122); absent = standalone.
	HA *HAState `json:"ha,omitempty"`
}

// HAState is a pair node's state as its agent sees it (ADR-0122).
type HAState struct {
	Role  string    `json:"role" jsonschema:"enum=primary,enum=secondary"`
	State string    `json:"state" jsonschema:"enum=active,enum=standby,enum=partial,enum=unknown"`
	Peer  string    `json:"peer,omitempty" jsonschema:"maxLength=64"`
	Since time.Time `json:"since"`
	// InSync: the configuration sync last succeeded; SyncError is its last error.
	InSync    bool   `json:"in_sync"`
	SyncError string `json:"sync_error,omitempty" jsonschema:"maxLength=512"`
}

// LocalOverride describes an operator's local override (ADR-0023).
type LocalOverride struct {
	Since  time.Time `json:"since"`
	By     string    `json:"by" jsonschema:"maxLength=64"`
	Reason string    `json:"reason,omitempty" jsonschema:"maxLength=256"`
}

// HeartbeatReply tells the agent what Central expects next.
type HeartbeatReply struct {
	// RenewAfter is when the agent should renew its certificate (RFC 3339).
	RenewAfter string `json:"renew_after"`
	// Interval is the heartbeat interval in seconds.
	Interval int `json:"interval"`
	// DesiredVersion and DesiredHash name the Central configuration the device should run
	// (0 = Central does not manage its configuration).
	DesiredVersion int    `json:"desired_version,omitempty"`
	DesiredHash    string `json:"desired_hash,omitempty"`
	// SecretsHash names the state of the Central secrets the desired configuration references
	// ("" = none); when it differs from the bundle the device last fetched, the device fetches
	// PathSecrets (ADR-0106).
	SecretsHash string `json:"secrets_hash,omitempty"`
	// LicenseHash is the SHA-256 of the licence file Central assigns this device ("" = none);
	// when it differs from the one the device holds, the device fetches PathLicense
	// (DOC-04, ADR-0132 §9).
	LicenseHash string `json:"license_hash,omitempty"`
	// Updates are the artefacts Central asks this device to install now (inside the rollout's
	// maintenance window and stage).
	Updates []UpdateOffer `json:"updates,omitempty"`
	// State fingerprints everything above that the device acts on (StateOf); the device passes
	// it to PathWait, which answers at once when it no longer matches (ADR-0157).
	State string `json:"state,omitempty"`
}

// StateOf fingerprints what a heartbeat reply asks of the device: the desired configuration,
// secrets, licence and update offers. Interval and RenewAfter are left out: they change
// nothing the device must fetch.
func StateOf(r HeartbeatReply) string {
	r.RenewAfter, r.Interval, r.State = "", 0, ""
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// PathWait is the device's wake long-poll (GET, mTLS; ADR-0157): Central holds it until
// something the device should fetch changes, or up to WaitMax, and answers WaitReply.
// Query: state (the last HeartbeatReply.State) and timeout (seconds, 1 to WaitMax).
const PathWait = "/device/v1/wait"

// WaitMax is the longest wait Central holds, in seconds: under the device listener's write
// timeout (60 s) and the idle timeouts of common proxies and NAT tables.
const WaitMax = 50

// WaitReply ends a wait. Wake true means a heartbeat now will find something new.
type WaitReply struct {
	Wake bool `json:"wake"`
}

// UpdateOffer asks the device to install one TUF target (ADR-0022 §5). It is a request, not a
// trust decision: the agent verifies the target against its own TUF root.
type UpdateOffer struct {
	RolloutID      string `json:"rollout_id"`
	Target         string `json:"target"`
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"`
	// Reboot permits the agent to reboot after installing a target that needs it.
	Reboot bool `json:"reboot,omitempty"`
	// WindowEnd is when the maintenance window closes (RFC 3339); no reboot is started after it.
	WindowEnd string `json:"window_end,omitempty"`
}

// Update states a device reports.
const (
	UpdateDownloading = "downloading"
	UpdateInstalling  = "installing"
	UpdateInstalled   = "installed" // done; may await a reboot (RebootPending)
	UpdateFailed      = "failed"    // download or installer failure
	UpdateRejected    = "rejected"  // an agent check refused the target
)

// UpdateStatus reports progress on one offer (POST PathUpdateStatus).
type UpdateStatus struct {
	RolloutID     string `json:"rollout_id"`
	Target        string `json:"target"`
	State         string `json:"state" jsonschema:"enum=downloading,enum=installing,enum=installed,enum=failed,enum=rejected"`
	Detail        string `json:"detail,omitempty" jsonschema:"maxLength=1024"`
	Version       string `json:"version,omitempty"`
	RebootPending bool   `json:"reboot_pending,omitempty"`
}

// Terminal reports whether a state ends the offer.
func (s UpdateStatus) Terminal() bool {
	return s.State == UpdateInstalled || s.State == UpdateFailed || s.State == UpdateRejected
}

// PathConfig serves the desired configuration (GET → ConfigDocument); PathConfigStatus takes
// the apply report (POST store.ApplyReport-compatible ConfigStatus).
const (
	PathConfig       = "/device/v1/config"
	PathConfigStatus = "/device/v1/config/status"
	// PathTelemetry + "/<table>" ingests one JSONEachRow batch (ADR-0020).
	PathTelemetry = "/device/v1/telemetry"
	// PathTUF serves TUF metadata ("/<file>") and artefacts ("/targets/<path>") (ADR-0022).
	PathTUF = "/device/v1/tuf"
	// PathUpdateStatus takes UpdateStatus reports.
	PathUpdateStatus = "/device/v1/updates/status"
	// PathSecrets serves the Central secrets the caller's desired configuration references
	// (GET → SecretBundle, ADR-0106).
	PathSecrets = "/device/v1/secrets"
	// PathLicense serves the licence Central assigns the caller (GET → LicenseBundle;
	// ADR-0132 §9).
	PathLicense = "/device/v1/license"
)

// LicenseBundle is the licence file Central assigns a device. The device verifies it offline
// against its own trusted keys: Central cannot make a licence, only hand one out.
type LicenseBundle struct {
	// Hash is the SHA-256 of License (hex); the heartbeat reply's LicenseHash announces it.
	Hash string `json:"hash"`
	// License is the licence file as Gencore issued it ("" = none assigned).
	License string `json:"license"`
}

// SecretBundle is the set of Central secrets a device's desired configuration references.
type SecretBundle struct {
	// Hash names the bundle's state; the heartbeat reply's SecretsHash announces a new one.
	Hash string `json:"hash"`
	// Secrets maps a secret name (secret://<name> in the document) to its value.
	Secrets map[string]string `json:"secrets"`
}

// SecretNameRE is the syntax of a secret name, shared with the appliance's secret store.
var SecretNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// SecretStateHash is the bundle hash for the given name → change-counter pairs: it changes
// when a referenced secret is added, removed or rewritten, and never reveals a value.
func SecretStateHash(epochs map[string]int64) string {
	if len(epochs) == 0 {
		return ""
	}
	names := make([]string, 0, len(epochs))
	for n := range epochs {
		names = append(names, n)
	}
	slices.Sort(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s=%d\n", n, epochs[n])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ConfigDocument is the desired configuration.
type ConfigDocument struct {
	Version     int             `json:"version"`
	ContentHash string          `json:"content_hash"`
	Message     string          `json:"message"`
	Author      string          `json:"author"`
	Document    json.RawMessage `json:"document"`
}

// ConfigStatus reports the outcome of applying a version.
type ConfigStatus struct {
	Version     int    `json:"version"`
	Applied     bool   `json:"applied"`
	Error       string `json:"error,omitempty"`
	RunningHash string `json:"running_hash"`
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
