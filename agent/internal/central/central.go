// Package central is the agent side of Gencore Central enrolment and the v1 device channel
// (ADR-0015): one-time enrolment with a token and a pinned CA fingerprint, then mTLS heartbeats
// and automatic certificate renewal. State lives in <data_dir>/central/.
package central

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/enroll"
)

// State file names under <data_dir>/central.
const (
	fileKey   = "device.key"
	fileCert  = "device.crt"
	fileCA    = "ca.crt"
	fileState = "central.json"
)

// ErrNotEnrolled is returned by Open when the device has not enrolled.
var ErrNotEnrolled = errors.New("central: device is not enrolled")

type stateFile struct {
	URL        string    `json:"url"`
	DeviceID   string    `json:"device_id"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

// Dir returns the state directory.
func Dir(dataDir string) string { return filepath.Join(dataDir, "central") }

// Enrolled reports whether enrolment completed.
func Enrolled(dataDir string) bool {
	_, err := os.Stat(filepath.Join(Dir(dataDir), fileState))
	return err == nil
}

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func csrFor(k *ecdsa.PrivateKey, deviceID string) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: deviceID}}, k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func parseKey(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("central: device key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("central: device key is not ECDSA")
	}
	return ek, nil
}

func parseCert(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("central: not a PEM certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// writeAtomic writes via a temp file and rename.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// EnrollOptions configures Enroll.
type EnrollOptions struct {
	DataDir       string
	URL           string // https://central:8443
	Token         string
	CAFingerprint string
	DeviceID      string
	Name          string
	Serial        string
	Version       string
	// Wait bounds the time spent waiting for manual approval (0 = return ErrPending at once).
	Wait time.Duration
	// Poll overrides the server's polling interval (tests).
	Poll   time.Duration
	Logger *slog.Logger
}

// ErrPending means the device awaits approval in Central; run enroll again to keep polling.
var ErrPending = errors.New("central: enrolment awaits approval in Central")

func normURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("central: url must be https://host[:port], got %q", raw)
	}
	return u.String(), nil
}

// fetchCA downloads the device CA and checks it against the out-of-band fingerprint. The TLS
// server certificate cannot be verified yet (we do not have the CA); the fingerprint check on
// the content is what anchors trust.
func fetchCA(ctx context.Context, base, fingerprint string) (*x509.Certificate, []byte, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}} //nolint:gosec // content verified by fingerprint below
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+enroll.PathCA, nil)
	resp, err := (&http.Client{Transport: tr, Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("central: fetch CA: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("central: fetch CA: HTTP %d", resp.StatusCode)
	}
	ca, err := parseCert(body)
	if err != nil {
		return nil, nil, err
	}
	if err := enroll.CheckFingerprint(ca, fingerprint); err != nil {
		return nil, nil, err
	}
	if !ca.IsCA {
		return nil, nil, errors.New("central: fetched certificate is not a CA")
	}
	return ca, body, nil
}

func pinnedClient(caCert *x509.Certificate, getCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	tc := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, GetClientCertificate: getCert}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true, ResponseHeaderTimeout: 30 * time.Second}, Timeout: 30 * time.Second}
}

type apiError struct {
	Status int
	Code   string
	Detail string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("central: HTTP %d %s: %s", e.Status, e.Code, e.Detail)
}

func postJSON(ctx context.Context, c *http.Client, u string, in, out any) (int, http.Header, error) {
	b, _ := json.Marshal(in)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var p struct{ Code, Detail string }
		_ = json.Unmarshal(body, &p)
		return resp.StatusCode, resp.Header, &apiError{resp.StatusCode, p.Code, p.Detail}
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, resp.Header, fmt.Errorf("central: bad response: %w", err)
		}
	}
	return resp.StatusCode, resp.Header, nil
}

// Enroll performs enrolment and writes the state directory. The device key is created once and
// reused while polling, so the certificate Central issues on approval matches it.
func Enroll(ctx context.Context, o EnrollOptions) error {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if Enrolled(o.DataDir) {
		return errors.New("central: already enrolled (remove <data_dir>/central after an admin resets the enrolment in Central)")
	}
	if !strings.HasPrefix(o.Token, enroll.TokenPrefix) {
		return fmt.Errorf("central: token must start with %s", enroll.TokenPrefix)
	}
	base, err := normURL(o.URL)
	if err != nil {
		return err
	}
	dir := Dir(o.DataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caCert, caPEM, err := fetchCA(ctx, base, o.CAFingerprint)
	if err != nil {
		return err
	}
	keyPath := filepath.Join(dir, fileKey)
	var key *ecdsa.PrivateKey
	if b, err := os.ReadFile(keyPath); err == nil {
		if key, err = parseKey(b); err != nil {
			return err
		}
	} else {
		var keyPEM []byte
		if key, keyPEM, err = newKey(); err != nil {
			return err
		}
		if err := writeAtomic(keyPath, keyPEM, 0o600); err != nil {
			return err
		}
	}
	csr, err := csrFor(key, o.DeviceID)
	if err != nil {
		return err
	}
	client := pinnedClient(caCert, nil)
	defer client.CloseIdleConnections()
	req := enroll.Request{Token: o.Token, DeviceID: o.DeviceID, Name: o.Name, Serial: o.Serial, Version: o.Version, CSR: csr}
	deadline := time.Now().Add(o.Wait)
	for {
		var resp enroll.Response
		status, hdr, err := postJSON(ctx, client, base+enroll.PathEnroll, req, &resp)
		if err != nil {
			return err
		}
		if status == http.StatusCreated && resp.Status == enroll.StatusIssued {
			cert, err := parseCert([]byte(resp.Certificate))
			if err != nil {
				return err
			}
			if err := verifyDeviceCert(cert, caCert, o.DeviceID, &key.PublicKey); err != nil {
				return err
			}
			if err := writeAtomic(filepath.Join(dir, fileCA), caPEM, 0o644); err != nil {
				return err
			}
			if err := writeAtomic(filepath.Join(dir, fileCert), []byte(resp.Certificate), 0o644); err != nil {
				return err
			}
			st, _ := json.MarshalIndent(stateFile{URL: base, DeviceID: o.DeviceID, EnrolledAt: time.Now().UTC()}, "", "  ")
			if err := writeAtomic(filepath.Join(dir, fileState), st, 0o644); err != nil {
				return err
			}
			o.Logger.Info("enrolled with Central", "url", base, "device_id", o.DeviceID, "cert_not_after", cert.NotAfter)
			return nil
		}
		if time.Now().After(deadline) {
			return ErrPending
		}
		wait := o.Poll
		if wait == 0 {
			wait = 30 * time.Second
			if n, err := strconv.Atoi(hdr.Get("Retry-After")); err == nil && n > 0 && n <= 600 {
				wait = time.Duration(n) * time.Second
			}
		}
		o.Logger.Info("awaiting approval in Central", "device_id", o.DeviceID, "retry_in", wait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func verifyDeviceCert(cert, caCert *x509.Certificate, deviceID string, pub *ecdsa.PublicKey) error {
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("central: issued certificate does not verify: %w", err)
	}
	if id, err := enroll.DeviceIDFromCert(cert); err != nil || id != deviceID {
		return fmt.Errorf("central: issued certificate names device %q", id)
	}
	if cp, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !cp.Equal(pub) {
		return errors.New("central: issued certificate does not match the device key")
	}
	return nil
}

// Client runs the device channel for an enrolled device.
type Client struct {
	dir     string
	st      stateFile
	ca      *x509.Certificate
	log     *slog.Logger
	http    *http.Client
	mu      sync.Mutex
	cert    *tls.Certificate
	leaf    *x509.Certificate
	key     *ecdsa.PrivateKey
	lastOK  time.Time
	lastErr error
	// Last heartbeat outcome, for the local status page.
	lastContact time.Time
	lastHBErr   error

	applier    ConfigApplier
	secretSink SecretSink
	cfgState   configState
	updater    UpdateHandler
	override   *enroll.LocalOverride // ADR-0023; nil = off
	license    LicenseSink           // ADR-0132; nil = not followed
	// licenseRefused is the hash of a licence file the sink refused (not fetched again).
	licenseRefused string

	// Wake long-poll (ADR-0157): waitHTTP allows the long wait; state is the last heartbeat
	// reply's; kick asks the heartbeat loop for a heartbeat now; hbDone is closed (and
	// replaced) when a heartbeat ends.
	waitHTTP *http.Client
	state    string
	kick     chan struct{}
	hbDone   chan struct{}
}

// UpdateHandler installs offered updates (agent/internal/updater, ADR-0022 §6).
type UpdateHandler interface {
	// Handle starts an offer without blocking the heartbeat loop.
	Handle(ctx context.Context, o enroll.UpdateOffer)
	// Installed is the installed version per artefact class.
	Installed() map[string]string
}

// SetUpdater enables update offers.
func (c *Client) SetUpdater(h UpdateHandler) {
	c.mu.Lock()
	c.updater = h
	c.mu.Unlock()
}

// ReportUpdate sends an update status to Central.
func (c *Client) ReportUpdate(ctx context.Context, st enroll.UpdateStatus) error {
	_, _, err := postJSON(ctx, c.http, c.st.URL+enroll.PathUpdateStatus, st, nil)
	return err
}

// TUFURLs are the metadata and targets locations on the device channel.
func (c *Client) TUFURLs() (metadataURL, targetsURL string) {
	return c.st.URL + enroll.PathTUF, c.st.URL + enroll.PathTUF + "/targets"
}

// TransferClient shares the device-certificate transport but has no overall timeout, for
// artefact downloads that the caller bounds with its context.
func (c *Client) TransferClient() *http.Client {
	return &http.Client{Transport: c.http.Transport}
}

// Open loads the state of an enrolled device.
func Open(dataDir string, log *slog.Logger) (*Client, error) {
	if log == nil {
		log = slog.Default()
	}
	dir := Dir(dataDir)
	b, err := os.ReadFile(filepath.Join(dir, fileState))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	c := &Client{dir: dir, log: log.With("component", "central"), kick: make(chan struct{}, 1), hbDone: make(chan struct{})}
	if err := json.Unmarshal(b, &c.st); err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, fileCA))
	if err != nil {
		return nil, err
	}
	if c.ca, err = parseCert(caPEM); err != nil {
		return nil, err
	}
	if err := c.loadIdentity(); err != nil {
		return nil, err
	}
	if err := c.loadOverride(); err != nil {
		return nil, err
	}
	getCert := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.cert, nil
	}
	c.http = pinnedClient(c.ca, getCert)
	c.waitHTTP = pinnedClient(c.ca, getCert)
	c.waitHTTP.Timeout = (enroll.WaitMax + 20) * time.Second
	c.waitHTTP.Transport.(*http.Transport).ResponseHeaderTimeout = (enroll.WaitMax + 15) * time.Second
	return c, nil
}

func (c *Client) loadIdentity() error {
	keyPEM, err := os.ReadFile(filepath.Join(c.dir, fileKey))
	if err != nil {
		return err
	}
	certPEM, err := os.ReadFile(filepath.Join(c.dir, fileCert))
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("central: device key and certificate do not match: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.cert, c.leaf, c.key = &pair, leaf, key
	c.mu.Unlock()
	return nil
}

// DeviceID is the enrolled device id.
func (c *Client) DeviceID() string { return c.st.DeviceID }

// NotAfter is the current certificate's expiry.
func (c *Client) NotAfter() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leaf.NotAfter
}

// Heartbeat sends one heartbeat and returns Central's reply.
func (c *Client) Heartbeat(ctx context.Context, hb enroll.Heartbeat) (enroll.HeartbeatReply, error) {
	var reply enroll.HeartbeatReply
	_, _, err := postJSON(ctx, c.http, c.st.URL+enroll.PathHeartbeat, hb, &reply)
	c.mu.Lock()
	if err == nil {
		c.lastOK, c.lastErr = time.Now(), nil
	} else {
		c.lastErr = err
	}
	c.mu.Unlock()
	return reply, err
}

// Renew obtains a new certificate for a fresh key and swaps it in. The new key is written only
// after Central returns a matching certificate; a crash in between leaves the old pair intact.
func (c *Client) Renew(ctx context.Context) error {
	key, keyPEM, err := newKey()
	if err != nil {
		return err
	}
	csr, err := csrFor(key, c.st.DeviceID)
	if err != nil {
		return err
	}
	var resp enroll.Response
	if _, _, err := postJSON(ctx, c.http, c.st.URL+enroll.PathRenew, enroll.RenewRequest{CSR: csr}, &resp); err != nil {
		return err
	}
	cert, err := parseCert([]byte(resp.Certificate))
	if err != nil {
		return err
	}
	if err := verifyDeviceCert(cert, c.ca, c.st.DeviceID, &key.PublicKey); err != nil {
		return err
	}
	// Write the pair under temporary names, then rename the key and the certificate. If the
	// process dies between the two renames, loadIdentity fails on the mismatch and the
	// .next files let it recover (see recoverPair).
	if err := writeAtomic(filepath.Join(c.dir, fileKey+".next"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(c.dir, fileCert+".next"), []byte(resp.Certificate), 0o644); err != nil {
		return err
	}
	if err := commitPair(c.dir); err != nil {
		return err
	}
	if err := c.loadIdentity(); err != nil {
		return err
	}
	c.http.CloseIdleConnections() // new handshakes present the new certificate
	c.log.Info("device certificate renewed", "not_after", cert.NotAfter)
	return nil
}

func commitPair(dir string) error {
	if err := os.Rename(filepath.Join(dir, fileKey+".next"), filepath.Join(dir, fileKey)); err != nil {
		return err
	}
	return os.Rename(filepath.Join(dir, fileCert+".next"), filepath.Join(dir, fileCert))
}

// RecoverPair completes an interrupted renewal: if a .next certificate is left over, the key was
// already moved, so the certificate must follow. Called before Open.
func RecoverPair(dataDir string) error {
	dir := Dir(dataDir)
	next := filepath.Join(dir, fileCert+".next")
	if _, err := os.Stat(next); err != nil {
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, fileKey+".next")); err == nil {
		return commitPair(dir) // crashed before either rename
	}
	return os.Rename(next, filepath.Join(dir, fileCert))
}

// Health reports the device-channel state for the agent's health registry.
func (c *Client) Health(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastErr != nil && time.Since(c.lastOK) > 5*time.Minute {
		return fmt.Errorf("central unreachable: %v", c.lastErr)
	}
	if time.Until(c.leaf.NotAfter) < 7*24*time.Hour {
		return fmt.Errorf("device certificate expires %s", c.leaf.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// Run sends heartbeats and renews the certificate when Central says so (or when a third of its
// lifetime remains, if Central is unreachable). report is called before every heartbeat.
func (c *Client) Run(ctx context.Context, report func(context.Context) enroll.Heartbeat) error {
	interval := time.Minute
	backoff := 5 * time.Second
	go c.runWait(ctx)
	var last time.Time
	for {
		last = time.Now()
		hb := report(ctx)
		c.mu.Lock()
		if c.applier != nil {
			hb.RunningHash, hb.AppliedVersion = c.applier.RunningContentHash(), c.cfgState.AppliedVersion
		}
		upd := c.updater
		override := c.overrideLocked()
		hb.LocalOverride = override
		c.mu.Unlock()
		if upd != nil {
			hb.Installed = upd.Installed()
		}
		reply, err := c.Heartbeat(ctx, hb)
		c.mu.Lock()
		if err == nil {
			c.lastContact = time.Now()
		}
		c.lastHBErr = err
		if err == nil {
			c.state = reply.State
		}
		close(c.hbDone)
		c.hbDone = make(chan struct{})
		c.mu.Unlock()
		var ae *apiError
		switch {
		case err == nil:
			backoff = 5 * time.Second
			if reply.Interval >= 10 && reply.Interval <= 3600 {
				interval = time.Duration(reply.Interval) * time.Second
			}
			if err := c.Sync(ctx, reply); err != nil {
				c.log.Warn("configuration sync failed", "err", err)
			}
			c.mu.Lock()
			pending := c.cfgState.PendingVersion != 0
			c.mu.Unlock()
			if pending {
				// A provisional commit is confirmed by the next heartbeat, which proves Central is
				// still reachable under it: sent soon, so a deploy completes in seconds (ADR-0157).
				interval = min(interval, 10*time.Second)
			}
			if err := c.SyncLicense(ctx, reply.LicenseHash); err != nil {
				c.log.Warn("licence from Central not taken", "err", err)
			}
			for _, o := range reply.Updates {
				if override != nil {
					// ADR-0023: left pending in Central; installed once the override ends.
					c.log.Info("update offer not started: local override is on", "target", o.Target, "rollout", o.RolloutID)
					continue
				}
				if upd != nil {
					upd.Handle(ctx, o)
				} else {
					c.log.Warn("Central offered an update but the updater is not enabled", "target", o.Target)
				}
			}
			renewAt, perr := time.Parse(time.RFC3339, reply.RenewAfter)
			if perr == nil && time.Now().After(renewAt) {
				if err := c.Renew(ctx); err != nil {
					c.log.Warn("certificate renewal failed", "err", err)
				}
			}
		case errors.As(err, &ae) && (ae.Status == http.StatusForbidden || ae.Status == http.StatusUnauthorized):
			// Disabled, reset or unknown in Central: keep trying slowly so re-enabling works.
			c.log.Error("Central refused the device", "status", ae.Status, "code", ae.Code, "detail", ae.Detail)
			interval = 5 * time.Minute
		default:
			c.log.Warn("heartbeat failed", "err", err, "retry_in", backoff)
			interval = backoff
			backoff = min(2*backoff, 5*time.Minute)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		case <-c.kick:
			// Woken by Central (ADR-0157); at most one heartbeat a second.
			if d := time.Second - time.Since(last); d > 0 {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(d):
				}
			}
		}
	}
}

// Wait holds one wake long-poll (ADR-0157) and reports whether Central woke the device.
func (c *Client) Wait(ctx context.Context, timeout int) (bool, error) {
	c.mu.Lock()
	state := c.state
	c.mu.Unlock()
	q := url.Values{"timeout": {strconv.Itoa(timeout)}}
	if state != "" {
		q.Set("state", state)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.st.URL+enroll.PathWait+"?"+q.Encode(), nil)
	resp, err := c.waitHTTP.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var p struct{ Code, Detail string }
		_ = json.Unmarshal(body, &p)
		return false, &apiError{resp.StatusCode, p.Code, p.Detail}
	}
	var r enroll.WaitReply
	if err := json.Unmarshal(body, &r); err != nil {
		return false, fmt.Errorf("central: bad wait response: %w", err)
	}
	return r.Wake, nil
}

// runWait keeps a wake long-poll open and kicks the heartbeat loop when Central wakes the
// device. A Central without the wait route (older, or wake not running) is asked again hourly;
// other failures back off. The heartbeat loop runs regardless, so this only lowers latency.
func (c *Client) runWait(ctx context.Context) {
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		woken, err := c.Wait(ctx, enroll.WaitMax)
		var pause time.Duration
		var ae *apiError
		switch {
		case err == nil:
			backoff = 5 * time.Second
			if woken {
				// Wait for the heartbeat this asks for: it refreshes the state, and waiting with the
				// old one would return at once.
				c.mu.Lock()
				done := c.hbDone
				c.mu.Unlock()
				select {
				case c.kick <- struct{}{}:
				default:
				}
				select {
				case <-ctx.Done():
					return
				case <-done:
				case <-time.After(time.Minute):
				}
			}
		case ctx.Err() != nil:
			return
		case errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusServiceUnavailable || ae.Status == http.StatusMethodNotAllowed):
			c.log.Info("Central does not offer device wake; configuration reaches this device at its heartbeat interval", "status", ae.Status)
			pause = time.Hour
		default:
			c.log.Debug("wake wait failed", "err", err, "retry_in", backoff)
			pause = backoff
			backoff = min(2*backoff, 5*time.Minute)
		}
		if pause > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
		}
	}
}
