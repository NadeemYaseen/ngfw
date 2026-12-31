package tlsproxy

import (
	"errors"
	"fmt"
	"time"
)

// SecretStore is what the inspection CA is kept in: the agent's secret store (ADR-0124).
type SecretStore interface {
	Get(id string) (string, error)
	Set(id, value string) error
}

// The secret store's entries of the inspection CA.
const (
	CACertID = "tls-inspection-ca-cert"
	CAKeyID  = "tls-inspection-ca-key"
)

// StoredCA returns the inspection CA kept in store, making one for the appliance named name
// the first time (ADR-0181 §4). An imported enterprise CA is stored with ImportCA.
func StoredCA(store SecretStore, name string, now time.Time) (certPEM, keyPEM string, err error) {
	c, err1 := store.Get(CACertID)
	k, err2 := store.Get(CAKeyID)
	if err1 == nil && err2 == nil {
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
	if err := store.Set(CAKeyID, string(kp)); err != nil {
		return "", "", err
	}
	if err := store.Set(CACertID, string(cp)); err != nil {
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
	if err := store.Set(CAKeyID, keyPEM); err != nil {
		return err
	}
	return store.Set(CACertID, certPEM)
}
