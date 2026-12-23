package ipsec

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/strongswan/govici/vici"
)

// fakeDP is VPP as the copier sees it.
type fakeDP struct {
	sas    map[uint32]vpprender.IPsecSA
	prots  map[protKey]vpprender.IPsecProtection
	routes map[vpprender.IPsecHostRoute]bool
	up     map[string]bool
	ops    []string
}

func newFakeDP(itfs ...string) *fakeDP {
	f := &fakeDP{sas: map[uint32]vpprender.IPsecSA{}, prots: map[protKey]vpprender.IPsecProtection{}, routes: map[vpprender.IPsecHostRoute]bool{}, up: map[string]bool{}}
	for _, i := range itfs {
		f.up[i] = false
	}
	return f
}

func (f *fakeDP) IPsecSAs(context.Context) ([]vpprender.IPsecSA, error) {
	var out []vpprender.IPsecSA
	for _, s := range f.sas {
		out = append(out, s)
	}
	return out, nil
}

func (f *fakeDP) AddIPsecSA(_ context.Context, sa vpprender.IPsecSA) error {
	if _, ok := f.sas[sa.ID]; ok {
		return errors.New("sa id in use")
	}
	f.sas[sa.ID] = sa
	f.ops = append(f.ops, "add")
	return nil
}

func (f *fakeDP) DelIPsecSA(_ context.Context, id uint32) error {
	for _, p := range f.prots {
		if p.Out == id || slices.Contains(p.In, id) {
			return errors.New("sa in use")
		}
	}
	delete(f.sas, id)
	f.ops = append(f.ops, "del")
	return nil
}

func (f *fakeDP) IPsecProtections(context.Context) ([]vpprender.IPsecProtection, error) {
	var out []vpprender.IPsecProtection
	for _, p := range f.prots {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeDP) ProtectIPsec(_ context.Context, p vpprender.IPsecProtection) error {
	for _, id := range append([]uint32{p.Out}, p.In...) {
		if _, ok := f.sas[id]; !ok {
			return errors.New("no such sa")
		}
	}
	f.prots[protKey{p.Interface, p.NH}] = p
	f.ops = append(f.ops, "protect")
	return nil
}

func (f *fakeDP) UnprotectIPsec(_ context.Context, itf string, nh netip.Addr) error {
	delete(f.prots, protKey{itf, nh})
	f.ops = append(f.ops, "unprotect")
	return nil
}

func (f *fakeDP) IPsecUp(_ context.Context, itf string) (bool, error) {
	up, ok := f.up[itf]
	if !ok {
		return false, errors.New("no such interface")
	}
	return up, nil
}

func (f *fakeDP) SetIPsecUp(_ context.Context, itf string, up bool) error {
	f.up[itf] = up
	f.ops = append(f.ops, "admin")
	return nil
}

func (f *fakeDP) IPsecHostRoutes(context.Context) ([]vpprender.IPsecHostRoute, error) {
	var out []vpprender.IPsecHostRoute
	for r := range f.routes {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeDP) SetIPsecHostRoute(_ context.Context, r vpprender.IPsecHostRoute, add bool) error {
	if add {
		f.routes[r] = true
	} else {
		delete(f.routes, r)
	}
	return nil
}

var (
	appliance = netip.MustParseAddr("192.0.2.1")
	branch    = netip.MustParseAddr("198.51.100.7")
	client    = netip.MustParseAddr("203.0.113.9")
	vip       = netip.MustParseAddr("10.97.0.1")
)

func gcmSA(spi uint32, src, dst netip.Addr, reqid uint32, added uint64) KernelSA {
	k := KernelSA{SPI: spi, Src: src, Dst: dst, ReqID: reqid, AddTime: added}
	k.SA.SPI, k.SA.Src, k.SA.Dst = spi, src, dst
	if err := kernelAlgorithms(&k.SA, "rfc4106(gcm(aes))", "", "", make([]byte, 36), nil, nil, 128, 0); err != nil {
		panic(err)
	}
	return k
}

func testPlan() vpprender.IPsecPlan {
	return vpprender.IPsecPlan{
		Conns:        []vpprender.IKEConn{{Name: "branch", Interface: "ipsec0", Local: appliance, Remote: branch.String()}},
		RemoteAccess: &vpprender.RemoteAccess{Interface: "ipsec9", Local: appliance},
	}
}

func TestCopy(t *testing.T) {
	ctx := context.Background()
	dp := newFakeDP("ipsec0", "ipsec9")
	plan := testPlan()
	children := []Child{
		{Conn: connName("branch"), ReqID: 1, Local: appliance, Remote: branch, State: "INSTALLED"},
		{Conn: raConn, ReqID: 2, Local: appliance, Remote: client, VIPs: []netip.Addr{vip}, State: "INSTALLED"},
		{Conn: "operator-conn", ReqID: 3, Local: appliance, Remote: client}, // not the agent's
	}
	kernel := []KernelSA{
		gcmSA(0x100, branch, appliance, 1, 10), gcmSA(0x101, appliance, branch, 1, 10),
		gcmSA(0x200, client, appliance, 2, 10), gcmSA(0x201, appliance, client, 2, 10),
		gcmSA(0x300, client, appliance, 3, 10), gcmSA(0x301, appliance, client, 3, 10),
	}
	res, err := Copy(ctx, dp, plan, children, kernel)
	if err != nil {
		t.Fatal(err)
	}
	if len(dp.sas) != 4 || len(dp.prots) != 2 || !dp.up["ipsec0"] || dp.up["ipsec9"] {
		t.Fatalf("after first copy: sas %d prots %v up %v (%v)", len(dp.sas), dp.prots, dp.up, res.Ops)
	}
	p := dp.prots[protKey{"ipsec9", vip}]
	if out := dp.sas[p.Out]; out.SPI != 0x201 || out.Inbound || len(p.In) != 1 || !dp.sas[p.In[0]].Inbound || dp.sas[p.In[0]].AntiReplay == 0 {
		t.Fatalf("remote-access protection %+v", p)
	}
	if !dp.routes[vpprender.IPsecHostRoute{Interface: "ipsec9", Addr: vip}] {
		t.Fatal("no route to the client")
	}
	// Steady state: nothing to do.
	dp.ops = nil
	if _, err := Copy(ctx, dp, plan, children, kernel); err != nil || len(dp.ops) != 0 {
		t.Fatalf("second copy: %v %v", dp.ops, err)
	}

	// Rekey of the site-to-site child: charon adds the new inbound SA first.
	kernel = append(kernel, gcmSA(0x110, branch, appliance, 1, 20))
	if _, err := Copy(ctx, dp, plan, children, kernel); err != nil {
		t.Fatal(err)
	}
	p = dp.prots[protKey{itf: "ipsec0"}]
	if len(p.In) != 2 || dp.sas[p.Out].SPI != 0x101 {
		t.Fatalf("during rekey: %+v", p)
	}
	// Then the new outbound SA, then the old ones go.
	kernel = append(kernel, gcmSA(0x111, appliance, branch, 1, 20))
	if _, err := Copy(ctx, dp, plan, children, kernel); err != nil {
		t.Fatal(err)
	}
	if p = dp.prots[protKey{itf: "ipsec0"}]; dp.sas[p.Out].SPI != 0x111 {
		t.Fatalf("new outbound not used: %+v", p)
	}
	kernel = slices.DeleteFunc(kernel, func(k KernelSA) bool { return k.SPI == 0x100 || k.SPI == 0x101 })
	if _, err := Copy(ctx, dp, plan, children, kernel); err != nil {
		t.Fatal(err)
	}
	if p = dp.prots[protKey{itf: "ipsec0"}]; len(p.In) != 1 || len(dp.sas) != 4 {
		t.Fatalf("after rekey: %+v, %d sas", p, len(dp.sas))
	}

	// The client leaves and the branch goes down: protections, route and SAs go, the tunnel is
	// taken down.
	children = children[:0]
	if _, err := Copy(ctx, dp, plan, children, kernel); err != nil {
		t.Fatal(err)
	}
	if len(dp.sas) != 0 || len(dp.prots) != 0 || len(dp.routes) != 0 || dp.up["ipsec0"] {
		t.Fatalf("after teardown: %v %v %v %v", dp.sas, dp.prots, dp.routes, dp.up)
	}
}

func TestCopyUnsupported(t *testing.T) {
	k := KernelSA{SPI: 1, Src: branch, Dst: appliance, ReqID: 1}
	if err := kernelAlgorithms(&k.SA, "", "cbc(des3_ede)", "hmac(md5)", nil, make([]byte, 24), make([]byte, 16), 0, 96); err == nil {
		t.Fatal("3DES accepted")
	}
	k.Unsupported = "cipher"
	res, err := Copy(context.Background(), newFakeDP("ipsec0"), testPlan(), []Child{{Conn: connName("branch"), ReqID: 1, Local: appliance}}, []KernelSA{k})
	if err != nil || res.Unsupported[connName("branch")] == "" {
		t.Fatalf("unsupported not reported: %+v %v", res, err)
	}
}

func TestKernelAlgorithms(t *testing.T) {
	for _, c := range []struct {
		aead, crypt, auth string
		key, akey         int
		icv, trunc        int
		crypto, integ     uint32
		salt              bool
	}{
		{aead: "rfc4106(gcm(aes))", key: 36, icv: 128, crypto: vpprender.CryptoAESGCM256, salt: true},
		{aead: "rfc4106(gcm(aes))", key: 20, icv: 128, crypto: vpprender.CryptoAESGCM128, salt: true},
		{aead: "rfc7539esp(chacha20,poly1305)", key: 36, icv: 128, crypto: vpprender.CryptoChaCha20, salt: true},
		{crypt: "cbc(aes)", key: 32, auth: "hmac(sha256)", akey: 32, trunc: 128, crypto: vpprender.CryptoAESCBC256, integ: vpprender.IntegSHA256_128},
		{crypt: "cbc(aes)", key: 16, auth: "hmac(sha1)", akey: 20, trunc: 96, crypto: vpprender.CryptoAESCBC128, integ: vpprender.IntegSHA1_96},
		{crypt: "rfc3686(ctr(aes))", key: 20, auth: "hmac(sha512)", akey: 64, trunc: 256, crypto: vpprender.CryptoAESCTR128, integ: vpprender.IntegSHA512_256, salt: true},
	} {
		key := make([]byte, c.key)
		for i := range key {
			key[i] = byte(i + 1)
		}
		var sa vpprender.IPsecSA
		var err error
		if c.aead != "" {
			err = kernelAlgorithms(&sa, c.aead, "", "", key, nil, nil, c.icv, 0)
		} else {
			err = kernelAlgorithms(&sa, "", c.crypt, c.auth, nil, key, make([]byte, c.akey), 0, c.trunc)
		}
		if err != nil || sa.Crypto != c.crypto || sa.Integ != c.integ {
			t.Errorf("%s%s: %+v %v", c.aead, c.crypt, sa, err)
			continue
		}
		if c.salt {
			n := c.key - 4
			want := uint32(key[n])<<24 | uint32(key[n+1])<<16 | uint32(key[n+2])<<8 | uint32(key[n+3])
			if sa.Salt != want || len(sa.CryptoKey) != n {
				t.Errorf("%s%s: salt %#x key %d", c.aead, c.crypt, sa.Salt, len(sa.CryptoKey))
			}
		}
	}
	var sa vpprender.IPsecSA
	if err := kernelAlgorithms(&sa, "rfc4106(gcm(aes))", "", "", make([]byte, 36), nil, nil, 64, 0); err == nil {
		t.Error("a 64-bit GCM ICV accepted")
	}
	if err := kernelAlgorithms(&sa, "", "cbc(aes)", "hmac(sha256)", nil, make([]byte, 32), make([]byte, 32), 0, 96); err == nil {
		t.Error("SHA-256 truncated to 96 bits accepted")
	}
}

type memStore map[string]string

func (m memStore) Get(id string) (string, error) {
	v, ok := m[id]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

func (m memStore) Set(id, v string) error { m[id] = v; return nil }

func TestServerCredentials(t *testing.T) {
	store := memStore{}
	cred, err := ServerCredentials(store, "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := CACert(store)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(cred.CertPEM))
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(caPEM))
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "vpn.example.com", Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("server certificate does not verify: %v", err)
	}
	if len(cert.UnknownExtKeyUsage) != 1 || !cert.UnknownExtKeyUsage[0].Equal(oidIKEIntermediate) {
		t.Fatalf("no IKE intermediate EKU: %v", cert.UnknownExtKeyUsage)
	}
	// Kept while valid; reissued for another name; the CA stays.
	again, _ := ServerCredentials(store, "vpn.example.com")
	if again.CertPEM != cred.CertPEM {
		t.Fatal("certificate reissued without a reason")
	}
	other, _ := ServerCredentials(store, "203.0.113.1")
	if other.CertPEM == cred.CertPEM {
		t.Fatal("certificate not reissued for a new name")
	}
	b, _ = pem.Decode([]byte(other.CertPEM))
	cert, _ = x509.ParseCertificate(b.Bytes)
	if len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "203.0.113.1" {
		t.Fatalf("IP SAN = %v", cert.IPAddresses)
	}
	if ca2, _ := CACert(store); ca2 != caPEM {
		t.Fatal("CA changed")
	}
}

func TestPrintable(t *testing.T) {
	if got := printable(" alice\x1b[2J\x00\n "); got != "alice[2J" {
		t.Fatalf("printable = %q", got)
	}
}

// ADR-0083: the VPN CA issues a site certificate for the local identity, usable both ways.
func TestSiteCredentials(t *testing.T) {
	store := memStore{}
	caPEM, _ := CACert(store)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(caPEM))
	parse := func(c *Credentials) *x509.Certificate {
		b, _ := pem.Decode([]byte(c.CertPEM))
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	cred, err := SiteCredentials(store, "branch", "203.0.113.2")
	if err != nil {
		t.Fatal(err)
	}
	cert := parse(cred)
	if len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "203.0.113.2" {
		t.Fatalf("IP SAN = %v", cert.IPAddresses)
	}
	for _, eku := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{eku}}); err != nil {
			t.Fatalf("site certificate does not verify for %v: %v", eku, err)
		}
	}
	if again, _ := SiteCredentials(store, "branch", "203.0.113.2"); again.CertPEM != cred.CertPEM {
		t.Fatal("reissued without a reason")
	}
	fqdn, _ := SiteCredentials(store, "branch", "hq.example.com")
	if c := parse(fqdn); len(c.DNSNames) != 1 || c.DNSNames[0] != "hq.example.com" {
		t.Fatalf("DNS SAN = %v", c.DNSNames)
	}
	mail, _ := SiteCredentials(store, "other", "vpn@example.com")
	if c := parse(mail); len(c.EmailAddresses) != 1 {
		t.Fatalf("e-mail SAN = %v", c.EmailAddresses)
	}
	if _, err := SiteCredentials(store, "dn", "C=DE, O=Gencore, CN=hq"); err == nil {
		t.Fatal("a distinguished name was issued")
	}
	if store["ipsec-s2s-branch.key"] == "" || store["ipsec-s2s-other.crt"] == "" {
		t.Fatal("credentials not kept per connection")
	}
}

func TestS2SConnCertificate(t *testing.T) {
	conn := vpprender.IKEConn{Name: "branch", Local: netip.MustParseAddr("203.0.113.2"), Remote: "branch.example.com",
		RemoteID: "branch.example.com", Cert: true, PeerCAs: []string{"CA-PEM"}, IKEProposal: "aes256gcm16-prfsha384-ecp384", ESPProposal: "aes256gcm16"}
	m := s2sConn(conn, "LEAF-PEM")
	local, _ := m.Get("local").(*vici.Message)
	remote, _ := m.Get("remote").(*vici.Message)
	if local.Get("auth") != "pubkey" || !reflect.DeepEqual(local.Get("certs"), []string{"LEAF-PEM"}) || local.Get("id") != "203.0.113.2" {
		t.Fatalf("local = %v %v %v", local.Get("auth"), local.Get("certs"), local.Get("id"))
	}
	if remote.Get("auth") != "pubkey" || !reflect.DeepEqual(remote.Get("cacerts"), []string{"CA-PEM"}) || remote.Get("id") != "branch.example.com" {
		t.Fatalf("remote = %v %v %v", remote.Get("auth"), remote.Get("cacerts"), remote.Get("id"))
	}
	conn.Cert = false
	m = s2sConn(conn, "")
	if l, _ := m.Get("local").(*vici.Message); l.Get("auth") != "psk" || l.Get("certs") != nil {
		t.Fatal("PSK connection with certificates")
	}
}
