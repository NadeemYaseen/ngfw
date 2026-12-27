package pkcs11keys

// Kind is the key store kind in keys/store.json.
const Kind = "pkcs11"

// Key types for Generate.
const (
	KeyEd25519   = "ed25519"
	KeyECDSAP256 = "ecdsa-p256"
)

// Config is the "config" of keys/store.json. It holds no secret.
type Config struct {
	// Module is the token's PKCS#11 library (e.g. /usr/lib/softhsm/libsofthsm2.so).
	Module string `json:"module"`
	// Token is the label of the token holding the keys.
	Token string `json:"token"`
	// KeyTokens names another token for some keys: the root keys are held by different people
	// (ADR-0019), each on a token of their own.
	KeyTokens map[string]string `json:"key_tokens,omitempty"`
	// KeyPrefix is put before a key's name to make its token label; default "gencore-tuf-".
	KeyPrefix string `json:"key_prefix,omitempty"`
	// KeyType is the type Generate makes: "ed25519" (default) or "ecdsa-p256" (tokens without
	// EdDSA).
	KeyType string `json:"key_type,omitempty"`
}
