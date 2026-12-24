package openvpn

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/gencore/ngfw/agent/internal/ipsec"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// TLSCryptID is the secret id of the control channel key (ADR-0113 §5).
const TLSCryptID = "openvpn-tls-crypt.key"

// Keys returns the server's credentials: the VPN CA (ADR-0077), a server certificate for
// server_name, and the tls-crypt key (created on first use).
func Keys(store ipsec.SecretStore, o *appconfig.OpenVPNServer) (*render.OpenVPNKeys, error) {
	ca, err := ipsec.CACert(store)
	if err != nil {
		return nil, err
	}
	cred, err := ipsec.OpenVPNServerCredentials(store, o.ServerName)
	if err != nil {
		return nil, err
	}
	tc, err := TLSCryptKey(store)
	if err != nil {
		return nil, err
	}
	return &render.OpenVPNKeys{CA: ca, Cert: cred.CertPEM, Key: cred.KeyPEM, TLSCrypt: tc}, nil
}

// TLSCryptKey returns the stored tls-crypt key, creating it the first time.
func TLSCryptKey(store ipsec.SecretStore) (string, error) {
	if k, err := store.Get(TLSCryptID); err == nil && validStaticKey(k) {
		return k, nil
	}
	k, err := newStaticKey()
	if err != nil {
		return "", err
	}
	if err := store.Set(TLSCryptID, k); err != nil {
		return "", err
	}
	return k, nil
}

const (
	staticBegin = "-----BEGIN OpenVPN Static key V1-----"
	staticEnd   = "-----END OpenVPN Static key V1-----"
)

// newStaticKey is a 2048-bit OpenVPN static key in OpenVPN's file format (openvpn --genkey).
func newStaticKey() (string, error) {
	key := make([]byte, 256)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	var b bytes.Buffer
	b.WriteString("#\n# 2048 bit OpenVPN static key\n#\n" + staticBegin + "\n")
	h := hex.EncodeToString(key)
	for i := 0; i < len(h); i += 32 {
		b.WriteString(h[i:i+32] + "\n")
	}
	b.WriteString(staticEnd + "\n")
	return b.String(), nil
}

func validStaticKey(s string) bool {
	_, body, ok := strings.Cut(s, staticBegin)
	if !ok {
		return false
	}
	body, _, ok = strings.Cut(body, staticEnd)
	if !ok {
		return false
	}
	raw, err := hex.DecodeString(strings.Join(strings.Fields(body), ""))
	return err == nil && len(raw) == 256
}

// Profile is the client profile (.ovpn) every user imports (ADR-0113 §5): the server, the CA,
// the tls-crypt key, and a user name and password prompt.
func Profile(o *appconfig.OpenVPNServer, k *render.OpenVPNKeys) ([]byte, error) {
	if strings.ContainsAny(o.ServerName, " \t\r\n\"'\\#;") || o.ServerName == "" {
		return nil, fmt.Errorf("openvpn: server name %q", o.ServerName)
	}
	proto := "udp"
	if o.Proto() == "tcp" {
		proto = "tcp-client"
	}
	var b bytes.Buffer
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Gencore NGFW OpenVPN profile for %s", o.ServerName)
	w("# Import it into OpenVPN Connect (or OpenVPN 2.6) and sign in with your user name and password.")
	w("client")
	w("dev tun")
	w("proto %s", proto)
	w("remote %s %d", o.ServerName, o.ListenPort())
	w("resolv-retry infinite")
	w("nobind")
	w("persist-key")
	w("persist-tun")
	w("remote-cert-tls server")
	w("verify-x509-name %s name", o.ServerName)
	w("auth-user-pass")
	w("auth-nocache")
	w("tls-version-min 1.2")
	w("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
	w("verb 3")
	w("<ca>")
	b.WriteString(strings.TrimSpace(k.CA) + "\n")
	w("</ca>")
	w("<tls-crypt>")
	b.WriteString(strings.TrimSpace(k.TLSCrypt) + "\n")
	w("</tls-crypt>")
	return b.Bytes(), nil
}
