package tlsproxy

import (
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// SecretStore is what the inspection CA is kept in: the agent's secret store (ADR-0124).
type SecretStore interface {
	Get(id string) (string, error)
	Set(id, value string) error
}

// CAID is the secret store's entry of the inspection CA: its certificate and key, PEM, in one
// entry so that a reader never sees one without the other.
const CAID = "tls-inspection-ca"

// storeMu serializes the agent's readers and writers of the entry: two first uses at once
// would otherwise make two CAs.
var storeMu sync.Mutex

// splitPair returns the certificate and key blocks of a stored pair.
func splitPair(v string) (certPEM, keyPEM string) {
	rest := []byte(v)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return certPEM, keyPEM
		}
		s := string(pem.EncodeToMemory(b))
		if b.Type == "CERTIFICATE" {
			certPEM += s
		} else if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			keyPEM += s
		}
	}
}

// StoredCA returns the inspection CA kept in store, making one named name the first time
// (ADR-0181 §4). An enterprise CA is stored with ImportCA.
func StoredCA(store SecretStore, name string, now time.Time) (certPEM, keyPEM string, err error) {
	storeMu.Lock()
	defer storeMu.Unlock()
	if v, err := store.Get(CAID); err == nil {
		c, k := splitPair(v)
		if _, err := LoadCA([]byte(c), []byte(k)); err == nil {
			return c, k, nil
		}
	}
	ca, err := NewCA(name, now)
	if err != nil {
		return "", "", err
	}
	cp, kp, err := ca.PEM()
	if err != nil {
		return "", "", err
	}
	if err := store.Set(CAID, string(cp)+string(kp)); err != nil {
		return "", "", err
	}
	return string(cp), string(kp), nil
}

// ImportCA replaces the inspection CA with an enterprise one (a sub-CA the clients already
// trust): the pair must load as a CA allowed to sign.
func ImportCA(store SecretStore, certPEM, keyPEM string) error {
	if certPEM == "" || keyPEM == "" {
		return errors.New("a certificate and its key are required")
	}
	if _, err := LoadCA([]byte(certPEM), []byte(keyPEM)); err != nil {
		return fmt.Errorf("import: %w", err)
	}
	c, k := splitPair(certPEM + "\n" + keyPEM)
	storeMu.Lock()
	defer storeMu.Unlock()
	return store.Set(CAID, c+k)
}
