// Command notices writes THIRD-PARTY-NOTICES.txt for a release bundle (DOC-02): the third-party
// code Gencore builds into the bundle's packages (components.json, with the upstream licence
// texts in texts/), the Go modules compiled into the agent, and the npm packages compiled into
// the web UI, each with its licence text. A module or package whose licence it cannot identify,
// or whose licence the licence policy forbids in the product, stops the build
// (docs/research/02-license-policy.md).
//
//	go run ./tools/notices -out dist/THIRD-PARTY-NOTICES.txt
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

type component struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	License     string   `json:"license"`
	LicenseNote string   `json:"license_note"`
	Packages    []string `json:"packages"`
	Source      string   `json:"source"`
	Modified    string   `json:"modified"`
	Copyright   string   `json:"copyright"`
	Offer       bool     `json:"offer"`
	Texts       []string `json:"texts"`
}

type dataSource struct {
	Name    string `json:"name"`
	License string `json:"license"`
	Note    string `json:"note"`
}

type manifest struct {
	Components []component  `json:"components"`
	Data       []dataSource `json:"data"`
}

// dep is a Go module or npm package with its licence files.
type dep struct {
	Name, Version, License string
	Files                  map[string]string // file name → text
}

func main() {
	dir := flag.String("dir", "tools/notices", "directory with components.json and texts/")
	pkg := flag.String("go", "./agent/cmd/gencore-agent", "Go main package of the agent")
	web := flag.String("web", "web", "web UI directory (pnpm; node_modules installed)")
	out := flag.String("out", "THIRD-PARTY-NOTICES.txt", "output file")
	flag.Parse()
	if err := run(*dir, *pkg, *web, *out); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run(dir, pkg, web, out string) error {
	var m manifest
	b, err := os.ReadFile(filepath.Join(dir, "components.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("components.json: %w", err)
	}
	goDeps, err := goModules(pkg)
	if err != nil {
		return err
	}
	webDeps, err := npmPackages(web)
	if err != nil {
		return err
	}
	// A dependency without a licence file may have a reviewed text in texts/deps/<name>.txt
	// (name with "/" as "__"), taken from its source headers.
	for _, list := range [][]dep{goDeps, webDeps} {
		for i := range list {
			if len(list[i].Files) > 0 {
				continue
			}
			p := filepath.Join(dir, "texts", "deps", strings.ReplaceAll(list[i].Name, "/", "__")+".txt")
			if t, err := os.ReadFile(p); err == nil {
				list[i].Files = map[string]string{"LICENSE (reviewed, " + filepath.Base(p) + ")": strings.TrimSpace(string(t))}
			}
		}
	}
	var problems []string
	for _, d := range append(slices.Clone(goDeps), webDeps...) {
		if p := check(d); p != "" {
			problems = append(problems, p)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("licences to review (docs/research/02-license-policy.md):\n  %s", strings.Join(problems, "\n  "))
	}
	text, err := render(dir, m, goDeps, webDeps)
	if err != nil {
		return err
	}
	return os.WriteFile(out, text, 0o644)
}

// forbidden are licences the policy does not allow linked into or embedded in the product.
var forbidden = regexp.MustCompile(`(?i)\b(A?GPL|SSPL|BUSL|Elastic|Commons-Clause|CC-BY-NC)`)

// allowedLinked are the licences of code compiled into Gencore's own binaries.
var allowedLinked = map[string]bool{
	"MIT": true, "Apache-2.0": true, "BSD-2-Clause": true, "BSD-3-Clause": true, "ISC": true,
	"MPL-2.0": true, "0BSD": true, "Zlib": true, "Unlicense": true, "CC0-1.0": true, "BlueOak-1.0.0": true,
	"Python-2.0": true, "CC-BY-4.0": true,
}

func check(d dep) string {
	if len(d.Files) == 0 {
		return fmt.Sprintf("%s %s: no licence file", d.Name, d.Version)
	}
	if d.License == "" {
		return fmt.Sprintf("%s %s: licence not identified", d.Name, d.Version)
	}
	for _, l := range splitSPDX(d.License) {
		if forbidden.MatchString(l) && !strings.Contains(d.License, " OR ") {
			return fmt.Sprintf("%s %s: %s is not allowed in the product", d.Name, d.Version, d.License)
		}
	}
	// "A OR B": one allowed option is enough.
	for _, l := range splitSPDX(d.License) {
		if allowedLinked[l] {
			return ""
		}
	}
	return fmt.Sprintf("%s %s: %s is not on the allowed list", d.Name, d.Version, d.License)
}

func splitSPDX(expr string) []string {
	f := strings.FieldsFunc(expr, func(r rune) bool { return r == '(' || r == ')' || r == ' ' })
	var out []string
	for _, s := range f {
		if s != "OR" && s != "AND" && s != "WITH" {
			out = append(out, s)
		}
	}
	return out
}

// goModules lists the modules whose packages are compiled into pkg.
func goModules(pkg string) ([]dep, error) {
	cmd := exec.Command("go", "list", "-deps", "-f", `{{with .Module}}{{if not .Main}}{{.Path}}	{{.Version}}	{{.Dir}}{{end}}{{end}}`, pkg)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %v: %s", err, stderr.String())
	}
	seen := map[string]bool{}
	var out []dep
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		files, err := licenceFiles(f[2])
		if err != nil {
			return nil, err
		}
		out = append(out, dep{Name: f[0], Version: f[1], License: identify(files), Files: files})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	// The Go standard library and runtime are compiled in as well.
	gv, err := exec.Command("go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return nil, fmt.Errorf("go env: %w", err)
	}
	f := strings.Fields(string(gv))
	if len(f) != 2 {
		return nil, fmt.Errorf("go env: %q", gv)
	}
	files, err := licenceFiles(f[0])
	if err != nil {
		return nil, err
	}
	std := dep{Name: "Go standard library and runtime", Version: f[1], License: identify(files), Files: files}
	return append([]dep{std}, out...), nil
}

type pnpmEntry struct {
	Name     string   `json:"name"`
	Versions []string `json:"versions"`
	Paths    []string `json:"paths"`
	License  string   `json:"license"`
}

// npmPackages lists the web UI's production dependencies (the code Vite bundles).
func npmPackages(web string) ([]dep, error) {
	cmd := exec.Command("pnpm", "licenses", "list", "--prod", "--json")
	cmd.Dir = web
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("pnpm licenses: %v: %s", err, stderr.String())
	}
	var byLicence map[string][]pnpmEntry
	if err := json.Unmarshal(b, &byLicence); err != nil {
		return nil, fmt.Errorf("pnpm licenses output: %w", err)
	}
	var out []dep
	for _, entries := range byLicence {
		for _, e := range entries {
			for i, v := range e.Versions {
				d := dep{Name: e.Name, Version: v, License: e.License, Files: map[string]string{}}
				if i < len(e.Paths) {
					files, err := licenceFiles(e.Paths[i])
					if err != nil {
						return nil, err
					}
					d.Files = files
				}
				out = append(out, d)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

var reLicenceFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|copyright|patents)([._-].*)?$`)

func licenceFiles(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !reLicenceFile.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out[e.Name()] = strings.TrimSpace(string(b))
	}
	return out, nil
}

// identify names the licence of a Go module from its licence files (Go modules declare none).
// Only unambiguous texts are recognised; anything else is left for review.
func identify(files map[string]string) string {
	var all strings.Builder
	for name, t := range files {
		if strings.HasPrefix(strings.ToLower(name), "licen") || strings.HasPrefix(strings.ToLower(name), "copying") {
			all.WriteString(t)
			all.WriteString("\n")
		}
	}
	t := strings.Join(strings.Fields(all.String()), " ")
	switch {
	case t == "":
		return ""
	case strings.Contains(t, "GNU AFFERO GENERAL PUBLIC LICENSE"):
		return "AGPL-3.0"
	case strings.Contains(t, "GNU LESSER GENERAL PUBLIC LICENSE"):
		return "LGPL"
	case strings.Contains(t, "GNU GENERAL PUBLIC LICENSE"):
		return "GPL"
	case strings.Contains(t, "Apache License") && strings.Contains(t, "Version 2.0"):
		return "Apache-2.0"
	case strings.Contains(t, "Mozilla Public License Version 2.0") || strings.Contains(t, "Mozilla Public License, version 2.0"):
		return "MPL-2.0"
	case strings.Contains(t, "Permission is hereby granted, free of charge"):
		return "MIT"
	case strings.Contains(t, "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee"),
		strings.Contains(t, "Permission to use, copy, modify, and distribute this software for any purpose with or without fee"):
		return "ISC"
	case strings.Contains(t, "Redistribution and use in source and binary forms"):
		if strings.Contains(t, "Neither the name") || strings.Contains(t, "names of its contributors may be used") {
			return "BSD-3-Clause"
		}
		return "BSD-2-Clause"
	}
	return ""
}

func render(dir string, m manifest, goDeps, webDeps []dep) ([]byte, error) {
	var b bytes.Buffer
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	rule := strings.Repeat("=", 78)
	w("Gencore NGFW: third-party software notices")
	w("")
	w("Gencore NGFW contains third-party software, listed below with its licence. Gencore's own")
	w("software is proprietary; nothing here grants rights to it.")
	w("")
	w("Contents")
	w("  1. Software in the bundle's packages (data plane, deep packet inspection, IDS)")
	w("  2. Go modules compiled into gencore-agent (%d, with the Go standard library)", len(goDeps)-1)
	w("  3. Packages compiled into the web interface (%d)", len(webDeps))
	w("  4. Data the appliance downloads")
	w("  5. Source code offer")
	w("")
	w("Packages the installer takes from Debian carry their own notices in /usr/share/doc/<package>/.")
	w("")
	w(rule)
	w("1. Software in the bundle's packages")
	w(rule)
	for _, c := range m.Components {
		w("")
		w("---- %s %s", c.Name, c.Version)
		w("Licence: %s", c.License)
		if c.LicenseNote != "" {
			w("         %s", c.LicenseNote)
		}
		w("In packages: %s", strings.Join(c.Packages, ", "))
		w("Source: %s", c.Source)
		if c.Modified != "" {
			w("%s", c.Modified)
		}
		if c.Copyright != "" {
			w("%s", c.Copyright)
		}
		if c.Offer {
			w("The corresponding source is available from Gencore (section 5).")
		}
		for _, t := range c.Texts {
			txt, err := os.ReadFile(filepath.Join(dir, "texts", t))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Name, err)
			}
			w("")
			w("%s", strings.TrimSpace(string(txt)))
		}
	}
	for i, sec := range []struct {
		title string
		deps  []dep
	}{{"Go modules compiled into gencore-agent", goDeps}, {"Packages compiled into the web interface", webDeps}} {
		w("")
		w(rule)
		w("%d. %s", i+2, sec.title)
		w(rule)
		for _, d := range sec.deps {
			w("")
			w("---- %s %s (%s)", d.Name, d.Version, d.License)
			names := make([]string, 0, len(d.Files))
			for n := range d.Files {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				w("")
				w("%s", d.Files[n])
			}
		}
	}
	w("")
	w(rule)
	w("4. Data the appliance downloads")
	w(rule)
	for _, d := range m.Data {
		w("")
		w("---- %s", d.Name)
		w("Licence: %s", d.License)
		w("%s", d.Note)
	}
	w("")
	w(rule)
	w("5. Source code offer")
	w(rule)
	w("")
	w("For the software above under the GNU GPL or LGPL (Suricata, nDPI), Gencore provides the")
	w("complete corresponding source code, including Gencore's build scripts for it, to anyone")
	w("who asks within three years of receiving this release, for no more than the cost of")
	w("providing it. Ask your Gencore contact or support, naming the release. The upstream")
	w("source each package was built from is named in section 1.")
	return b.Bytes(), nil
}
