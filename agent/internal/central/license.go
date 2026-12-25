package central

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/gencore/ngfw/pkg/enroll"
)

// LicenseSink holds the licence Central assigns (agent/internal/licensing).
type LicenseSink interface {
	// CentralHash is the SHA-256 of the licence held from Central ("" = none).
	CentralHash() string
	// SetCentral verifies and stores the licence file; nil removes it.
	SetCentral(data []byte) error
}

// SetLicense enables licence distribution (DOC-04, ADR-0132 §9).
func (c *Client) SetLicense(sink LicenseSink) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.license = sink
}

// SyncLicense fetches the licence Central assigns when the heartbeat reply announces another
// one, and removes it when Central no longer assigns one. A licence is not configuration: it is
// followed during a local override too.
func (c *Client) SyncLicense(ctx context.Context, hash string) error {
	c.mu.Lock()
	sink, refused := c.license, c.licenseRefused
	c.mu.Unlock()
	if sink == nil || hash == sink.CentralHash() || hash != "" && hash == refused {
		return nil // a refused file is not fetched again until Central assigns another
	}
	if hash == "" {
		return sink.SetCentral(nil)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.st.URL+enroll.PathLicense, nil)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("central: fetch licence: HTTP %d", resp.StatusCode)
	}
	var b enroll.LicenseBundle
	if err := json.Unmarshal(body, &b); err != nil {
		return fmt.Errorf("central: licence: %w", err)
	}
	if b.License == "" {
		return sink.SetCentral(nil)
	}
	sum := sha256.Sum256([]byte(b.License))
	if hex.EncodeToString(sum[:]) != b.Hash {
		return fmt.Errorf("central: licence hash mismatch")
	}
	if err := sink.SetCentral([]byte(b.License)); err != nil {
		c.mu.Lock()
		c.licenseRefused = b.Hash
		c.mu.Unlock()
		return err
	}
	return nil
}
