package ipdr

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// The archive is a ZIP with one JSON file per case and search, the customers and the settings.
// It is the backup of the portal's records; the signing key is not in it (the appliance backup
// with secrets holds it).

const (
	maxArchive = 2 << 30 // upload
	maxEntry   = 256 << 20
)

// ArchiveResult is what an import added.
type ArchiveResult struct {
	Cases    int `json:"cases"`
	Searches int `json:"searches"`
	Contacts int `json:"contacts"`
	// Skipped records were there already; nothing is overwritten.
	Skipped int `json:"skipped"`
}

func (s *Service) export(ctx context.Context, c *Call) (any, error) {
	f, err := os.CreateTemp("", "ipdr-archive-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	z := zip.NewWriter(f)
	add := func(name string, v any) error {
		w, err := z.Create(name)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(v)
	}
	cases, err := s.h.Store.Cases(ctx, CaseFilter{})
	if err != nil {
		return nil, err
	}
	for _, x := range cases {
		full, err := s.h.Store.Case(ctx, x.ID)
		if err != nil {
			return nil, err
		}
		if err := add("cases/"+x.ID+".json", full); err != nil {
			return nil, err
		}
	}
	xs, err := s.h.Store.Searches(ctx, SearchFilter{})
	if err != nil {
		return nil, err
	}
	for _, x := range xs {
		full, err := s.h.Store.Search(ctx, x.ID)
		if err != nil {
			return nil, err
		}
		if err := add("searches/"+x.ID+".json", full); err != nil {
			return nil, err
		}
	}
	contacts, err := s.h.Store.Contacts(ctx)
	if err != nil {
		return nil, err
	}
	if err := add("contacts.json", contacts); err != nil {
		return nil, err
	}
	st, err := s.h.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if err := add("settings.json", st); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	c.Detail["cases"], c.Detail["searches"] = len(cases), len(xs)
	return &File{Name: "ipdr-archive-" + s.h.Now().UTC().Format("20060102-150405") + ".zip", Type: "application/zip", Data: b}, nil
}

func (s *Service) restore(ctx context.Context, c *Call) (any, error) {
	f, err := os.CreateTemp("", "ipdr-archive-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	n, err := io.Copy(f, c.HTTP.Body)
	if err != nil {
		return nil, errf(http.StatusRequestEntityTooLarge, "ipdr.too_large", "the archive could not be read: %v", err)
	}
	z, err := zip.NewReader(f, n)
	if err != nil {
		return nil, bad("this is not an IPDR archive")
	}
	load := func(e *zip.File, v any) error {
		if e.UncompressedSize64 > maxEntry {
			return bad("%s is too large", e.Name)
		}
		r, err := e.Open()
		if err != nil {
			return bad("%s: %v", e.Name, err)
		}
		defer func() { _ = r.Close() }()
		if err := json.NewDecoder(io.LimitReader(r, maxEntry)).Decode(v); err != nil {
			return bad("%s: %v", e.Name, err)
		}
		return nil
	}
	var res ArchiveResult
	for _, e := range z.File {
		switch {
		case strings.HasPrefix(e.Name, "cases/"):
			var x Case
			if err := load(e, &x); err != nil {
				return nil, err
			}
			if !reID.MatchString(x.ID) || (x.Status != CaseOpen && x.Status != CaseClosed) || x.Title == "" {
				return nil, bad("%s is not a case", e.Name)
			}
			switch err := s.h.Store.AddCase(ctx, &x); {
			case errors.Is(err, ErrConflict):
				res.Skipped++
			case err != nil:
				return nil, err
			default:
				res.Cases++
			}
		case strings.HasPrefix(e.Name, "searches/"):
			var x Search
			if err := load(e, &x); err != nil {
				return nil, err
			}
			if !reID.MatchString(x.ID) || x.By == "" {
				return nil, bad("%s is not a search", e.Name)
			}
			if _, err := s.h.Store.Search(ctx, x.ID); err == nil {
				res.Skipped++
				continue
			} else if !errors.Is(err, ErrNotFound) {
				return nil, err
			}
			if x.Status == SearchRunning {
				x.Status, x.Error = SearchFailed, "It was running when the archive was made."
			}
			if err := s.h.Store.PutSearch(ctx, &x); err != nil {
				return nil, err
			}
			res.Searches++
		case e.Name == "contacts.json":
			in := map[string]*Contact{}
			if err := load(e, &in); err != nil {
				return nil, err
			}
			have, err := s.h.Store.Contacts(ctx)
			if err != nil {
				return nil, err
			}
			for k := range in {
				if _, ok := have[k]; ok || in[k] == nil {
					delete(in, k)
					res.Skipped++
				}
			}
			if err := s.h.Store.PutContacts(ctx, in); err != nil {
				return nil, err
			}
			res.Contacts = len(in)
		case e.Name == "settings.json":
			var in Settings
			if err := load(e, &in); err != nil {
				return nil, err
			}
			if err := checkSettings(&in); err != nil {
				return nil, err
			}
			if have, err := s.h.Store.Settings(ctx); err != nil {
				return nil, err
			} else if have == (Settings{}) {
				if err := s.h.Store.PutSettings(ctx, in); err != nil {
					return nil, err
				}
			}
		default:
			return nil, bad("%q does not belong in an IPDR archive", fmt.Sprintf("%.60s", e.Name))
		}
	}
	c.Detail["cases"], c.Detail["searches"] = res.Cases, res.Searches
	return res, nil
}
