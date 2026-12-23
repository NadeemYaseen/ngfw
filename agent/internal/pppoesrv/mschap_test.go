package pppoesrv

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The example of RFC 2759 §9.2.
func TestMSCHAPv2RFC2759(t *testing.T) {
	auth := unhex(t, "5B5D7C7D7B3F2F3E3C2C602132262628")
	peer := unhex(t, "21402324255E262A28295F2B3A337C7E")
	if got := ntPasswordHash("clientPass"); !bytes.Equal(got, unhex(t, "44EBBA8D5312B8D611474411F56989AE")) {
		t.Fatalf("password hash %X", got)
	}
	if got := challengeHash(peer, auth, "User"); !bytes.Equal(got, unhex(t, "D02E4386BCE91226")) {
		t.Fatalf("challenge %X", got)
	}
	nt := ntResponse(auth, peer, "User", "clientPass")
	if !bytes.Equal(nt, unhex(t, "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")) {
		t.Fatalf("NT-Response %X", nt)
	}
	if got := authenticatorResponse("clientPass", nt, peer, auth, "User"); got != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Fatalf("authenticator response %s", got)
	}
	resp := make([]byte, 50)
	resp[0] = 7
	copy(resp[2:18], peer)
	copy(resp[26:], nt)
	ok, good := verifyMSCHAPv2(auth, resp, "User", "clientPass")
	if !good || len(ok) != 43 || ok[0] != 7 || string(ok[1:3]) != "S=" {
		t.Fatalf("verify: %q %v", ok, good)
	}
	if _, good := verifyMSCHAPv2(auth, resp, "User", "wrong"); good {
		t.Fatal("wrong password accepted")
	}
	if _, good := verifyMSCHAPv2(auth, resp, `DOMAIN\User`, "clientPass"); !good {
		t.Fatal("a domain prefix is not part of the challenge hash")
	}
}
