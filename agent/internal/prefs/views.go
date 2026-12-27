// Package prefs keeps per-administrator UI settings on the appliance (ADR-0155): the saved
// views of the explorers, so they follow the administrator to another browser. They are not
// configuration: changing one commits nothing and is not audited.
package prefs

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"unicode/utf8"
)

// Limits of one administrator's saved views of one explorer.
const (
	MaxViews      = 50
	MaxNameLen    = 60
	MaxParams     = 24
	MaxParamValue = 256
	maxUsers      = 1000
)

// ErrInvalid is returned for views that break the limits.
var ErrInvalid = errors.New("prefs: invalid saved views")

var (
	reView  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	reParam = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// View is a named set of explorer filters.
type View struct {
	Name   string            `json:"name" jsonschema:"required,maxLength=60"`
	Params map[string]string `json:"params" jsonschema:"required,description=Filter names and values (at most 24)"`
}

// Views is the store: <data_dir>/views.json, user → explorer → views.
type Views struct {
	mu   sync.Mutex
	path string
	data map[string]map[string][]View
}

// Open loads (or starts) the store at path.
func Open(path string) (*Views, error) {
	v := &Views{path: path, data: map[string]map[string][]View{}}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &v.data); err != nil {
			return nil, fmt.Errorf("prefs: parse %s: %w", path, err)
		}
		if v.data == nil {
			v.data = map[string]map[string][]View{}
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("prefs: read %s: %w", path, err)
	}
	return v, nil
}

// ValidView reports whether name is an explorer's id ("sessions", "flows").
func ValidView(name string) bool { return reView.MatchString(name) }

// Get returns a user's saved views of an explorer (never nil).
func (v *Views) Get(user, view string) []View {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := append([]View{}, v.data[user][view]...)
	return out
}

// Put replaces a user's saved views of an explorer. Names must be unique; an empty list
// removes them.
func (v *Views) Put(user, view string, views []View) error {
	if user == "" || !ValidView(view) {
		return fmt.Errorf("%w: explorer %q", ErrInvalid, view)
	}
	if err := check(views); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	old, had := v.data[user]
	if !had && len(views) > 0 && len(v.data) >= maxUsers {
		return fmt.Errorf("%w: too many users", ErrInvalid)
	}
	next := map[string][]View{}
	for k, x := range old {
		next[k] = x
	}
	if len(views) == 0 {
		delete(next, view)
	} else {
		next[view] = append([]View{}, views...)
	}
	prev := v.data[user]
	if len(next) == 0 {
		delete(v.data, user)
	} else {
		v.data[user] = next
	}
	if err := v.saveLocked(); err != nil {
		if prev == nil {
			delete(v.data, user)
		} else {
			v.data[user] = prev
		}
		return err
	}
	return nil
}

// Prune drops the views of users not in keep (users removed from the configuration).
func (v *Views) Prune(keep map[string]bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	changed := false
	for u := range v.data {
		if !keep[u] {
			delete(v.data, u)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return v.saveLocked()
}

func check(views []View) error {
	if len(views) > MaxViews {
		return fmt.Errorf("%w: at most %d views", ErrInvalid, MaxViews)
	}
	seen := map[string]bool{}
	for _, x := range views {
		if x.Name == "" || utf8.RuneCountInString(x.Name) > MaxNameLen || !utf8.ValidString(x.Name) {
			return fmt.Errorf("%w: name %q", ErrInvalid, x.Name)
		}
		if seen[x.Name] {
			return fmt.Errorf("%w: name %q twice", ErrInvalid, x.Name)
		}
		seen[x.Name] = true
		if len(x.Params) > MaxParams {
			return fmt.Errorf("%w: view %q has more than %d filters", ErrInvalid, x.Name, MaxParams)
		}
		for k, val := range x.Params {
			if !reParam.MatchString(k) || len(val) > MaxParamValue || !utf8.ValidString(val) {
				return fmt.Errorf("%w: view %q filter %q", ErrInvalid, x.Name, k)
			}
		}
	}
	return nil
}

func (v *Views) saveLocked() error {
	b, err := json.MarshalIndent(v.data, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(v.path), ".views.*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error { _ = tmp.Close(); _ = os.Remove(name); return err }
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, v.path)
}
