package tufrepo

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// FuzzApply: whatever an uploader sends, Apply never panics and never accepts a document it did
// not see signed by the trusted chain (Central's import path, ADR-0022 §1).
func FuzzApply(f *testing.F) {
	online, _ := GenerateKey()
	r, err := Init(f.TempDir()+"/repo", InitOptions{Online: online.Public(), Now: func() time.Time { return t0 }})
	if err != nil {
		f.Fatal(err)
	}
	if _, err := r.AddTarget("geoip/a.csv", []byte("a"), Custom{Class: "geoip", Version: "1", Channel: "stable"}); err != nil {
		f.Fatal(err)
	}
	files, _ := r.Files()
	known := map[string]bool{}
	for i, fl := range files {
		known[string(fl.Data)] = true
		f.Add(uint8(i), fl.Data)
	}
	root, _ := r.Root().ToBytes(false)
	roles := append([]string{RoleRoot, RoleTargets}, Classes...)
	f.Fuzz(func(t *testing.T, role uint8, data []byte) {
		tr, err := NewTrusted(root, t0)
		if err != nil {
			t.Fatal(err)
		}
		// Load the genuine targets first so delegated uploads reach signature checks.
		tr, _, err = tr.Apply(files[1:2], t0)
		if err != nil {
			t.Fatal(err)
		}
		_, changed, err := tr.Apply([]File{{Role: roles[int(role)%len(roles)], Data: data}}, t0)
		if err != nil {
			return
		}
		for _, c := range changed {
			if !known[string(c.Data)] {
				t.Fatalf("accepted a document the release side never signed: %q", c.Data)
			}
		}
	})
}

// FuzzCustom: target custom fields from metadata never panic the parser, and anything accepted
// has a valid path whose class prefix matches the declared class.
func FuzzCustom(f *testing.F) {
	f.Add("os/edge/a.raucb", []byte(`{"gencore":{"class":"os","version":"1.2","compatible":["gencore-edge"],"channel":"stable"}}`))
	f.Add("geoip/../x", []byte(`{"gencore":{"class":"geoip","version":"1","channel":"beta"}}`))
	f.Fuzz(func(t *testing.T, path string, raw []byte) {
		js := json.RawMessage(append([]byte(nil), raw...))
		c, err := CustomOf(&metadata.TargetFiles{Path: path, Custom: &js})
		if err != nil {
			return
		}
		if err := ValidPath(path); err != nil {
			t.Fatalf("accepted invalid path %q: %v", path, err)
		}
		for _, seg := range strings.Split(path, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("accepted path %q with segment %q", path, seg)
			}
		}
		if cl, _ := ClassOf(path); cl != c.Class {
			t.Fatalf("class %q accepted for %q", c.Class, path)
		}
	})
}
