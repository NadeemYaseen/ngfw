package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/gencore/ngfw/pkg/sshsig"
	"golang.org/x/crypto/ssh"
)

// BundleNamespace is the ssh-keygen -n namespace of release bundle signatures (ADR-0071).
const BundleNamespace = "gencore-bundle"

// DefaultSignersFile is where the installer keeps the release keys it trusts.
const DefaultSignersFile = "/usr/share/gencore/release-signers"

// runVerifyBundle is `gencore-agent verify-bundle <bundle.tar.gz>`: the bundle's signature
// (<bundle>.sig) must be by a release key of the installed release (ADR-0071). gencore-upgrade
// runs it before unpacking a new bundle.
func runVerifyBundle(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("verify-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	signers := fs.String("signers", DefaultSignersFile, "trusted release keys (ssh-keygen allowed_signers format)")
	sigPath := fs.String("sig", "", "signature file (default <bundle>.sig)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: gencore-agent verify-bundle [-signers file] [-sig file] <bundle.tar.gz>")
		return exitConfig
	}
	bundle := fs.Arg(0)
	if *sigPath == "" {
		*sigPath = bundle + ".sig"
	}
	keysRaw, err := os.ReadFile(*signers)
	if err != nil {
		fmt.Fprintln(stderr, "verify-bundle: no trusted release keys:", err)
		return exitConfig
	}
	keys, err := sshsig.ParseSigners(keysRaw, BundleNamespace)
	if err != nil || len(keys) == 0 {
		fmt.Fprintf(stderr, "verify-bundle: %s holds no release key (%v)\n", *signers, err)
		return exitConfig
	}
	sig, err := os.ReadFile(*sigPath)
	if err != nil {
		fmt.Fprintln(stderr, "verify-bundle: the bundle is not signed:", err)
		return exitRunFailed
	}
	f, err := os.Open(bundle)
	if err != nil {
		fmt.Fprintln(stderr, "verify-bundle:", err)
		return exitConfig
	}
	defer f.Close()
	key, err := sshsig.Verify(f, sig, BundleNamespace, keys)
	if err != nil {
		msg := err.Error()
		if errors.Is(err, sshsig.ErrUntrusted) {
			msg += " (" + *signers + ")"
		}
		fmt.Fprintln(stderr, "verify-bundle: REJECTED:", msg)
		return exitRunFailed
	}
	fmt.Fprintf(stdout, "%s: good signature by %s\n", bundle, strings.TrimSpace(ssh.FingerprintSHA256(key)))
	return exitOK
}
