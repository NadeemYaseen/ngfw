// Command gencore-license is Gencore's internal licence issuing tool (DOC-04, ADR-0132). It is
// not shipped to customers.
//
//	go run ./tools/license keygen -out /secure/gencore-license           # writes .key (0600) and .pub
//	go run ./tools/license issue -key /secure/gencore-license.key \
//	    -id GC-2027-0001 -customer "Example Ltd" -tier virtual -days 365 -o example.lic
//	go run ./tools/license issue ... -kind fleet -appliances 25          # a Central seat pool
//	go run ./tools/license verify -keys gencore-license.pub example.lic
//	go run ./tools/license show example.lic                              # payload, not verified
//
// Keys are generated at run time and never committed: the private key stays on the issuing
// machine (offline, encrypted storage, two copies: ADR-0132 §8); the public line goes into
// pkg/license/keys.go (production) or a development keys file (labs and tests).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/license"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now)) }

const usage = "usage: gencore-license keygen|issue|verify|show [flags] (see -h of each)"

func run(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygen(args[1:], stdout)
	case "issue":
		err = issue(args[1:], stdout, now)
	case "verify":
		err = verify(args[1:], stdout, now)
	case "show":
		err = show(args[1:], stdout)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "gencore-license:", err)
		return 1
	}
	return 0
}

func keygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "path prefix: writes <out>.key (private, 0600) and <out>.pub")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen: -out is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	// O_EXCL: never overwrite a key.
	kf, err := os.OpenFile(*out+".key", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := kf.WriteString(license.EncodePrivateKey(priv)); err != nil {
		_ = kf.Close()
		return err
	}
	if err := kf.Close(); err != nil {
		return err
	}
	line := fmt.Sprintf("# Gencore licence key %s, created %s\n%s\n", license.KeyID(pub), time.Now().UTC().Format(time.DateOnly), license.EncodePublicKey(pub))
	if err := os.WriteFile(*out+".pub", []byte(line), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "key id %s\nprivate key %s.key (keep offline; never commit)\npublic key  %s.pub\n", license.KeyID(pub), *out, *out)
	return nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func parseDate(s string) (time.Time, error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339, s)
}

func issue(args []string, stdout io.Writer, now func() time.Time) error {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	keyFile := fs.String("key", "", "private key file (from keygen)")
	id := fs.String("id", "", "licence number, e.g. GC-2027-0001")
	customer := fs.String("customer", "", "customer name")
	kind := fs.String("kind", license.KindAppliance, "appliance or fleet")
	tier := fs.String("tier", license.TierVirtual, strings.Join(license.Tiers, ", "))
	appliances := fs.Int("appliances", 1, "appliances covered (fleet licences)")
	var devices multi
	fs.Var(&devices, "device-id", "bind to an appliance device id (repeatable; default unbound)")
	features := fs.String("features", "all", "comma-separated features or \"all\": "+strings.Join(license.Features, ", "))
	start := fs.String("start", "", "first day (YYYY-MM-DD or RFC 3339; default now)")
	days := fs.Int("days", 365, "term in days from the start (ignored with -expires)")
	expires := fs.String("expires", "", "end of the term (YYYY-MM-DD or RFC 3339)")
	grace := fs.Int("grace", license.DefaultGraceDays, "grace days after expiry (0-90)")
	dev := fs.Bool("dev", false, "development or evaluation licence")
	note := fs.String("note", "", "free text (order number)")
	out := fs.String("o", "", "output file (default stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyFile == "" {
		return errors.New("issue: -key is required")
	}
	kb, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := license.ParsePrivateKey(kb)
	if err != nil {
		return err
	}
	p := license.Payload{ID: *id, Customer: *customer, Kind: *kind, Tier: *tier, Appliances: *appliances,
		DeviceIDs: devices, GraceDays: *grace, Dev: *dev, Note: *note, IssuedAt: now().UTC()}
	if *kind == license.KindAppliance && *appliances != 1 {
		return errors.New("issue: an appliance licence covers one appliance; use -kind fleet")
	}
	p.NotBefore = p.IssuedAt
	if *start != "" {
		if p.NotBefore, err = parseDate(*start); err != nil {
			return fmt.Errorf("issue: -start: %w", err)
		}
	}
	p.ExpiresAt = p.NotBefore.AddDate(0, 0, *days)
	if *expires != "" {
		if p.ExpiresAt, err = parseDate(*expires); err != nil {
			return fmt.Errorf("issue: -expires: %w", err)
		}
	}
	if *features == "all" {
		p.Features = append([]string(nil), license.Features...)
	} else {
		for _, f := range strings.Split(*features, ",") {
			if f = strings.TrimSpace(f); f != "" {
				p.Features = append(p.Features, f)
			}
		}
	}
	file, err := license.Sign(priv, p)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = stdout.Write(file)
		return err
	}
	if err := os.WriteFile(*out, file, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "licence %s for %s written to %s (expires %s, key %s)\n", p.ID, p.Customer, *out, p.ExpiresAt.Format(time.DateOnly), license.KeyID(priv.Public().(ed25519.PublicKey)))
	return nil
}

func verify(args []string, stdout io.Writer, now func() time.Time) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	keys := fs.String("keys", "", "public keys file (default: the production keys compiled into this tool)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("verify: one licence file")
	}
	ring := license.ProductionKeys()
	if *keys != "" {
		b, err := os.ReadFile(*keys)
		if err != nil {
			return err
		}
		if ring, err = license.ParsePublicKeys(b, false); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	l, err := ring.Verify(data)
	if err != nil {
		return err
	}
	st := license.Evaluate(l, now())
	fmt.Fprintf(stdout, "OK: licence %s for %s, %s %s, %d appliance(s), features %s\nterm %s to %s, grace %d days; state %s\nkey %s, sha256 %s\n",
		l.ID, l.Customer, l.Kind, l.Tier, l.Appliances, strings.Join(l.Features, ","), l.NotBefore.Format(time.DateOnly), l.ExpiresAt.Format(time.DateOnly), l.GraceDays, st.State, l.KeyID, l.SHA256)
	for _, w := range st.Warnings {
		fmt.Fprintln(stdout, "warning:", w)
	}
	return nil
}

func show(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("show: one licence file")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	var f license.File
	if err := json.Unmarshal(data, &f); err != nil || f.Format != license.Format {
		return license.ErrFormat
	}
	body, err := base64.StdEncoding.DecodeString(f.Payload)
	if err != nil {
		return license.ErrFormat
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return license.ErrFormat
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintf(stdout, "NOT VERIFIED (use verify). key %s\n%s\n", f.KeyID, b)
	return nil
}
