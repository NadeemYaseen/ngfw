// Command gencore-release maintains the release-side TUF repository (root, targets and the class
// delegations) and publishes it to Gencore Central (ADR-0019, ADR-0022 §7).
//
// Keys are Ed25519 files under <repo>/keys for development and CI. A production repository keeps
// root, targets and the class keys on PKCS#11 tokens (ADR-0168, SEC-02): init --pkcs11-module
// writes keys/store.json, and every later command signs on the token. A token's PIN comes from
// GENCORE_PKCS11_PIN_<LABEL>, GENCORE_PKCS11_PIN (the main token) or the terminal.
//
//	gencore-release init     --repo DIR --online-key central-key.json
//	gencore-release init     --repo DIR --online-key K --pkcs11-module /usr/lib/softhsm/libsofthsm2.so --pkcs11-token release \
//	                         [--pkcs11-key-token root-2=officer-2 ...] [--pkcs11-key-type ed25519|ecdsa-p256]
//	gencore-release add      --repo DIR --path os/edge/gencoreos-2026.12.0.raucb --file F --version 2026.12.0 --compatible gencore-edge --reboot
//	gencore-release remove   --repo DIR --path P
//	gencore-release resign   --repo DIR --role targets|os|rulesets|feeds|geoip
//	gencore-release rotate-online --repo DIR --online-key new-key.json
//	gencore-release publish  --repo DIR --central https://central:8080   (token: GENCORE_RELEASE_TOKEN or --token-file)
//	gencore-release list     --repo DIR
//	gencore-release feeds    --repo DIR --feed feodo=https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt [--feed ...] [--domain-feed name=https://... ...] [--tor-exits tor-exits]
//	gencore-release urlcat   --repo DIR --category gambling,adult [--source https://mirror/]
//	gencore-release rulesets --repo DIR --ruleset et-open=https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz
//
// feeds runs on the host that holds the feeds delegation's key, from a timer (hourly), followed
// by publish: it signs each threat feed's normalised list as feeds/<name>.txt when it changed
// (ADR-0088 §3). urlcat runs the same way (daily): it signs the UT1 archives of the named
// categories as feeds/urlcat/<category>.tar.gz for appliances without Internet access
// (ADR-0089 §5). rulesets signs Suricata rule feeds as rulesets/<name>.tar.gz (IDS-06).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/gencore/ngfw/pkg/tufrepo"
	"github.com/gencore/ngfw/pkg/tufrepo/pkcs11keys"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = "usage: gencore-release init|add|remove|resign|rotate-online|publish|list|feeds|urlcat|rulesets [flags] (-h for flags)"

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoDir := fs.String("repo", "", "repository directory")
	var err error
	switch args[0] {
	case "init":
		online := fs.String("online-key", "", "Central's online public key (GET /api/v1/releases/online-key)")
		var hsm pkcs11keys.Config
		hsm.KeyTokens = map[string]string{}
		fs.StringVar(&hsm.Module, "pkcs11-module", "", "keep the keys on PKCS#11 tokens: the token's module")
		fs.StringVar(&hsm.Token, "pkcs11-token", "", "label of the token holding the keys")
		fs.Var(keyTokenFlag(hsm.KeyTokens), "pkcs11-key-token", "name=label: a key on another token (repeatable; root-1..root-3 for the officers)")
		fs.StringVar(&hsm.KeyType, "pkcs11-key-type", "", "ed25519 (default) or ecdsa-p256 for keys made on the token")
		fs.StringVar(&hsm.KeyPrefix, "pkcs11-key-prefix", "", "label prefix of the keys (default gencore-tuf-)")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		opts := tufrepo.InitOptions{}
		if hsm.Module != "" {
			b, merr := json.Marshal(hsm)
			if merr != nil {
				err = merr
				break
			}
			opts.Store = &tufrepo.StoreConfig{Kind: pkcs11keys.Kind, Config: b}
		}
		var r *tufrepo.Repo
		if opts.Online, err = loadPublicKey(*online); err == nil {
			if r, err = tufrepo.Init(*repoDir, opts); err == nil {
				err = r.Close()
			}
		}
		if err == nil {
			fmt.Fprintf(stdout, "repository created in %s; ship %s in appliance images\n", *repoDir, filepath.Join(*repoDir, "metadata", "1.root.json"))
		}
	case "add":
		path := fs.String("path", "", "target path <class>/[<sub>/]<name>")
		file := fs.String("file", "", "artefact file")
		version := fs.String("version", "", "dotted numeric version")
		compatible := fs.String("compatible", "", "comma-separated RAUC compatible strings (os)")
		minAgent := fs.String("min-agent-version", "", "oldest agent that may install it")
		channel := fs.String("channel", tufrepo.ChannelStable, "stable | beta")
		reboot := fs.Bool("reboot", false, "installing needs a reboot")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		err = add(*repoDir, *path, *file, tufrepo.Custom{Version: *version, Compatible: splitList(*compatible), MinAgentVersion: *minAgent, Channel: *channel, Reboot: *reboot}, stdout)
	case "remove":
		path := fs.String("path", "", "target path")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		var r *tufrepo.Repo
		if r, err = tufrepo.Open(*repoDir); err == nil {
			err = errors.Join(r.RemoveTarget(*path), r.Close())
		}
	case "resign":
		role := fs.String("role", "", "targets or a class")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		var r *tufrepo.Repo
		if r, err = tufrepo.Open(*repoDir); err == nil {
			err = errors.Join(r.Resign(*role), r.Close())
		}
	case "rotate-online":
		online := fs.String("online-key", "", "Central's new online public key")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		var r *tufrepo.Repo
		var k *metadata.Key
		if r, err = tufrepo.Open(*repoDir); err == nil {
			if k, err = loadPublicKey(*online); err == nil {
				err = r.RotateOnline(k)
			}
			err = errors.Join(err, r.Close())
		}
	case "publish":
		centralURL := fs.String("central", "", "Central operator API base URL")
		tokenFile := fs.String("token-file", "", "file holding an admin API token (default: $GENCORE_RELEASE_TOKEN)")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		token := os.Getenv("GENCORE_RELEASE_TOKEN")
		if *tokenFile != "" {
			b, rerr := os.ReadFile(*tokenFile)
			if rerr != nil {
				err = rerr
				break
			}
			token = strings.TrimSpace(string(b))
		}
		if token == "" || *centralURL == "" {
			fmt.Fprintln(stderr, "publish needs --central and an admin token (GENCORE_RELEASE_TOKEN or --token-file)")
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Hour)
		defer cancel()
		err = publish(ctx, &client{base: strings.TrimRight(*centralURL, "/"), token: token, http: &http.Client{}}, *repoDir, stdout)
	case "feeds":
		var feeds feedFlag
		fs.Var(&feeds, "feed", "name=https://url of an IP threat feed (repeatable)")
		fs.Var(domainFeedFlag{&feeds}, "domain-feed", "name=https://url of a domain threat feed, signed as feeds/domains/<name>.txt (repeatable)")
		fs.Var(torExitsFlag{&feeds}, "tor-exits", "name of a feed of Tor exit addresses, from the newest TorDNSEL list on CollecTor (CC0)")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		err = refreshFeeds(context.Background(), *repoDir, feeds, &http.Client{Timeout: 3 * time.Minute}, time.Now(), 3*24*time.Hour, stdout)
	case "rulesets":
		var feeds feedFlag
		fs.Var(&feeds, "ruleset", "name=https://url of a Suricata rule feed (repeatable)")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		err = refreshRulesets(context.Background(), *repoDir, feeds, &http.Client{Timeout: 20 * time.Minute}, time.Now(), 3*24*time.Hour, stdout)
	case "urlcat":
		var cats catFlag
		fs.Var(&cats, "category", "UT1 category to sign (repeatable or comma-separated)")
		source := fs.String("source", "", "base URL of the archives (default: UT1)")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		err = refreshURLCategories(context.Background(), *repoDir, *source, cats, &http.Client{Timeout: 20 * time.Minute}, time.Now(), 3*24*time.Hour, stdout)
	case "list":
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		err = list(*repoDir, stdout)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "gencore-release:", err)
		return 1
	}
	return 0
}

// keyTokenFlag is --pkcs11-key-token name=label.
type keyTokenFlag map[string]string

func (f keyTokenFlag) String() string { return fmt.Sprint(map[string]string(f)) }

func (f keyTokenFlag) Set(v string) error {
	name, label, ok := strings.Cut(v, "=")
	if !ok || name == "" || label == "" {
		return fmt.Errorf("want name=label, not %q", v)
	}
	f[name] = label
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadPublicKey(path string) (*metadata.Key, error) {
	if path == "" {
		return nil, errors.New("--online-key is required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k metadata.Key
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("%s: not a TUF key: %w", path, err)
	}
	if k.Type != "ed25519" || k.Value.PublicKey == "" {
		return nil, fmt.Errorf("%s: expected an ed25519 TUF key", path)
	}
	return &k, nil
}

// add signs a target into its class delegation and keeps a copy of the artefact under
// <repo>/targets/<path> for publish.
func add(repoDir, path, file string, c tufrepo.Custom, stdout io.Writer) error {
	if path == "" || file == "" {
		return errors.New("--path and --file are required")
	}
	class, _ := tufrepo.ClassOf(path)
	c.Class = class
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	r, err := tufrepo.Open(repoDir)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := c.Validate(path); err != nil {
		return err
	}
	dest := filepath.Join(repoDir, "targets", filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dest, data, 0o644); err != nil {
		return err
	}
	tf, err := r.AddTarget(path, data, c)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s %s %d bytes sha256:%s (%s version %d)\n", path, c.Version, tf.Length, hex.EncodeToString(tf.Hashes["sha256"]), class, r.Delegated[class].Signed.Version)
	return nil
}

func list(repoDir string, stdout io.Writer) error {
	r, err := tufrepo.Open(repoDir)
	if err != nil {
		return err
	}
	defer r.Close()
	fmt.Fprintf(stdout, "root v%d (expires %s), targets v%d (expires %s)\n", r.Root().Signed.Version, r.Root().Signed.Expires.Format(time.DateOnly), r.Targets.Signed.Version, r.Targets.Signed.Expires.Format(time.DateOnly))
	var paths []string
	all := map[string]*metadata.TargetFiles{}
	for _, class := range tufrepo.Classes {
		d := r.Delegated[class]
		fmt.Fprintf(stdout, "%-9s v%d (expires %s)\n", class, d.Signed.Version, d.Signed.Expires.Format(time.DateOnly))
		for p, tf := range d.Signed.Targets {
			tf.Path = p
			all[p] = tf
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		c, _ := tufrepo.CustomOf(all[p])
		fmt.Fprintf(stdout, "  %s  %s  %s  %d bytes\n", p, c.Version, c.Channel, all[p].Length)
	}
	return nil
}

type client struct {
	base, token string
	http        *http.Client
}

func (c *client) do(ctx context.Context, method, path, contentType string, body io.Reader, length int64, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if length >= 0 {
		req.ContentLength = length
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var p struct{ Code, Detail string }
		_ = json.Unmarshal(b, &p)
		return fmt.Errorf("%s %s: HTTP %d %s: %s", method, path, resp.StatusCode, p.Code, p.Detail)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (c *client) postJSON(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, "application/json", bytes.NewReader(b), int64(len(b)), out)
}

// publish installs the first root if Central has none, uploads all metadata (Central skips what
// it already has) and uploads the artefacts Central is missing.
func publish(ctx context.Context, c *client, repoDir string, stdout io.Writer) error {
	r, err := tufrepo.Open(repoDir)
	if err != nil {
		return err
	}
	defer r.Close()
	var st struct {
		Roles []struct{ Role string }
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/releases/status", "", nil, -1, &st); err != nil {
		return err
	}
	hasRoot := false
	for _, role := range st.Roles {
		hasRoot = hasRoot || role.Role == tufrepo.RoleRoot
	}
	if !hasRoot {
		root1, err := r.Roots[0].ToBytes(false)
		if err != nil {
			return err
		}
		if err := c.postJSON(ctx, "/api/v1/releases/root", map[string]string{"root": base64.StdEncoding.EncodeToString(root1)}, nil); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "root version 1 installed")
	}
	files, err := r.Files()
	if err != nil {
		return err
	}
	var acc struct {
		Accepted []struct {
			Role    string `json:"role"`
			Version int64  `json:"version"`
		} `json:"accepted"`
	}
	if err := c.postJSON(ctx, "/api/v1/releases/metadata", map[string]any{"files": files}, &acc); err != nil {
		return err
	}
	for _, a := range acc.Accepted {
		fmt.Fprintf(stdout, "accepted %s version %d\n", a.Role, a.Version)
	}
	var targets []struct {
		Path      string `json:"path"`
		SHA256    string `json:"sha256"`
		Available bool   `json:"available"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/releases/targets", "", nil, -1, &targets); err != nil {
		return err
	}
	for _, t := range targets {
		if t.Available {
			continue
		}
		p := filepath.Join(repoDir, "targets", filepath.FromSlash(t.Path))
		f, err := os.Open(p)
		if err != nil {
			return fmt.Errorf("artefact for %s: %w", t.Path, err)
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return err
		}
		// Check locally first: a copy that changed since `add` would be refused by Central anyway.
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			f.Close()
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != t.SHA256 {
			f.Close()
			return fmt.Errorf("%s changed since it was signed; run add again", p)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			f.Close()
			return err
		}
		err = c.do(ctx, http.MethodPut, "/api/v1/releases/blobs/"+t.SHA256, "application/octet-stream", f, fi.Size(), nil)
		f.Close()
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "uploaded %s (%d bytes)\n", t.Path, fi.Size())
	}
	return nil
}
