package central

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/enroll"
)

const fileConfigState = "central-config.json"

// ConfigApplier commits Central configuration into the appliance's config store.
type ConfigApplier interface {
	// RunningContentHash is appconfig.ContentHash of the running configuration.
	RunningContentHash() string
	// Apply commits the document provisionally (commit-confirmed) and returns the local
	// store version awaiting confirmation.
	Apply(ctx context.Context, doc *appconfig.Config, author, message string) (uint64, error)
	// Confirm confirms local version n; it fails if n is no longer pending (reverted).
	Confirm(n uint64) error
}

// Reapplier is implemented by appliers that can commit the running document again, so its
// services are rendered with changed secret values (ADR-0106). Like Apply it commits
// provisionally and returns the local version awaiting confirmation.
type Reapplier interface {
	Reapply(ctx context.Context, message string) (uint64, error)
}

// SecretSink is the appliance's secret store, written with the values Central distributes.
type SecretSink interface {
	Get(id string) (string, error)
	Set(id, value string) error
}

type configState struct {
	AppliedVersion int    `json:"applied_version"`
	PendingVersion int    `json:"pending_version,omitempty"` // Central version committed, not yet confirmed
	PendingLocal   uint64 `json:"pending_local,omitempty"`   // its local store version
	FailedVersion  int    `json:"failed_version,omitempty"`  // not retried until Central deploys another
	SecretsHash    string `json:"secrets_hash,omitempty"`    // the Central secret bundle last written
}

// SetSecrets enables secret distribution: values Central holds for the references in this
// device's configuration are written into sink (ADR-0106).
func (c *Client) SetSecrets(sink SecretSink) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.secretSink = sink
}

// syncSecrets fetches the secret bundle when Central announces a new one and writes the values
// that differ. It reports whether any value changed.
func (c *Client) syncSecrets(ctx context.Context, hash string) (bool, error) {
	c.mu.Lock()
	sink, have := c.secretSink, c.cfgState.SecretsHash
	c.mu.Unlock()
	if sink == nil || hash == have {
		return false, nil
	}
	if hash == "" {
		// The configuration no longer references Central secrets; the values stay (the local
		// store refuses to delete what is referenced, and stale ones are harmless).
		c.mu.Lock()
		c.cfgState.SecretsHash = ""
		c.mu.Unlock()
		return false, c.saveConfigState()
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.st.URL+enroll.PathSecrets, nil)
	resp, err := c.http.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("central: fetch secrets: HTTP %d", resp.StatusCode)
	}
	var b enroll.SecretBundle
	if err := json.Unmarshal(body, &b); err != nil {
		return false, fmt.Errorf("central: secrets: %w", err)
	}
	changed := false
	for name, v := range b.Secrets {
		if !enroll.SecretNameRE.MatchString(name) || v == "" || len(v) > 8192 || strings.HasPrefix(v, "$argon2") || strings.HasPrefix(v, "$2") {
			c.log.Warn("Central secret refused", "name", name)
			continue
		}
		if cur, err := sink.Get(name); err == nil && cur == strings.TrimRight(v, "\n") {
			continue
		}
		if err := sink.Set(name, v); err != nil {
			return changed, fmt.Errorf("central: store secret %s: %w", name, err)
		}
		changed = true
	}
	c.mu.Lock()
	c.cfgState.SecretsHash = b.Hash
	c.mu.Unlock()
	if changed {
		c.log.Info("Central secrets updated", "count", len(b.Secrets))
	}
	return changed, c.saveConfigState()
}

// reapply commits the running configuration again so it is rendered with changed secrets,
// provisionally like a pushed version (a changed VPN key could cut the path to Central).
func (c *Client) reapply(ctx context.Context, a ConfigApplier, version int) error {
	ra, ok := a.(Reapplier)
	if !ok {
		return nil
	}
	local, err := ra.Reapply(ctx, fmt.Sprintf("Central v%d: secrets changed", version))
	if err != nil {
		c.log.Warn("re-applying the configuration with changed Central secrets failed", "err", err)
		return c.report(ctx, version, false, "re-applying with changed secrets failed: "+err.Error())
	}
	c.mu.Lock()
	c.cfgState.PendingVersion, c.cfgState.PendingLocal = version, local
	c.mu.Unlock()
	c.log.Info("configuration re-applied with changed Central secrets; confirming after the next heartbeat", "version", version, "local_version", local)
	return c.saveConfigState()
}

// SetApplier enables configuration sync (ADR-0018 §4).
func (c *Client) SetApplier(a ConfigApplier) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.applier = a
	b, err := os.ReadFile(filepath.Join(c.dir, fileConfigState))
	if err == nil {
		_ = json.Unmarshal(b, &c.cfgState)
	}
}

func (c *Client) saveConfigState() error {
	b, _ := json.MarshalIndent(c.cfgState, "", "  ")
	return writeAtomic(filepath.Join(c.dir, fileConfigState), b, 0o644)
}

// AppliedVersion is the last Central configuration version this device applied.
func (c *Client) AppliedVersion() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfgState.AppliedVersion
}

func (c *Client) report(ctx context.Context, version int, applied bool, msg string) error {
	st := enroll.ConfigStatus{Version: version, Applied: applied, Error: msg, RunningHash: c.applier.RunningContentHash()}
	_, _, err := postJSON(ctx, c.http, c.st.URL+enroll.PathConfigStatus, st, nil)
	return err
}

func (c *Client) fetchConfig(ctx context.Context) (*enroll.ConfigDocument, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.st.URL+enroll.PathConfig, nil)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("central: fetch config: HTTP %d", resp.StatusCode)
	}
	var doc enroll.ConfigDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// Sync acts on a heartbeat reply: it confirms a provisional Central commit (the device evidently
// still reaches Central), then fetches and applies a newer desired version. Called after every
// successful heartbeat.
func (c *Client) Sync(ctx context.Context, reply enroll.HeartbeatReply) error {
	c.mu.Lock()
	a := c.applier
	c.mu.Unlock()
	if a == nil {
		return nil
	}
	if p := c.cfgState.PendingVersion; p != 0 {
		err := a.Confirm(c.cfgState.PendingLocal)
		c.mu.Lock()
		c.cfgState.PendingVersion, c.cfgState.PendingLocal = 0, 0
		c.mu.Unlock()
		if err != nil {
			c.mu.Lock()
			c.cfgState.FailedVersion = p
			c.mu.Unlock()
			_ = c.saveConfigState()
			return c.report(ctx, p, false, "provisional commit was reverted before it could be confirmed: "+err.Error())
		}
		c.mu.Lock()
		c.cfgState.AppliedVersion = p
		c.mu.Unlock()
		if err := c.saveConfigState(); err != nil {
			return err
		}
		c.log.Info("Central configuration confirmed", "version", p)
		return c.report(ctx, p, true, "")
	}
	c.mu.Lock()
	override := c.override != nil
	c.mu.Unlock()
	want := reply.DesiredVersion
	if override {
		// ADR-0023: nothing is fetched or reported; the version stays pending in Central.
		if want != 0 && want != c.cfgState.AppliedVersion && want != c.cfgState.FailedVersion {
			c.log.Info("Central configuration not applied: local override is on", "desired_version", want)
		}
		return nil
	}
	// Secrets first: a new version is validated against the values it references.
	secretsChanged, err := c.syncSecrets(ctx, reply.SecretsHash)
	if err != nil {
		return err
	}
	if want == 0 || want == c.cfgState.AppliedVersion || want == c.cfgState.FailedVersion {
		if secretsChanged && want != 0 && want == c.cfgState.AppliedVersion {
			return c.reapply(ctx, a, want)
		}
		return nil
	}
	if reply.DesiredHash != "" && a.RunningContentHash() == reply.DesiredHash {
		c.mu.Lock()
		c.cfgState.AppliedVersion = want
		c.mu.Unlock()
		if err := c.saveConfigState(); err != nil {
			return err
		}
		if secretsChanged {
			return c.reapply(ctx, a, want)
		}
		return c.report(ctx, want, true, "")
	}
	doc, err := c.fetchConfig(ctx)
	if err != nil {
		return err
	}
	fail := func(msg string) error {
		c.mu.Lock()
		c.cfgState.FailedVersion = doc.Version
		c.mu.Unlock()
		_ = c.saveConfigState()
		c.log.Warn("Central configuration rejected", "version", doc.Version, "err", msg)
		return c.report(ctx, doc.Version, false, msg)
	}
	dec := json.NewDecoder(bytes.NewReader(doc.Document))
	dec.DisallowUnknownFields()
	var cfg appconfig.Config
	if err := dec.Decode(&cfg); err != nil {
		return fail("document does not decode on this agent: " + err.Error())
	}
	if h, _ := appconfig.ContentHash(&cfg); h != doc.ContentHash {
		return fail("content hash mismatch")
	}
	local, err := a.Apply(ctx, &cfg, doc.Author, fmt.Sprintf("Central v%d: %s", doc.Version, doc.Message))
	if err != nil {
		return fail(err.Error())
	}
	c.mu.Lock()
	c.cfgState.PendingVersion, c.cfgState.PendingLocal = doc.Version, local
	c.mu.Unlock()
	c.log.Info("Central configuration committed; confirming after the next heartbeat", "version", doc.Version, "local_version", local)
	return c.saveConfigState()
}
