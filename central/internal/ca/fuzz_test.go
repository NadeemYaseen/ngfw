package ca

import "testing"

// FuzzParseCSR: arbitrary enrolment input never crashes CSR parsing.
func FuzzParseCSR(f *testing.F) {
	f.Add("-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseCSR(s)
	})
}
