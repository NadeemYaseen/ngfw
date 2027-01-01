package ipdr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// FileStore keeps the appliance's cases and searches as JSON files: cases/<id>.json,
// searches/<id>.json, contacts.json, settings.json. The directory is in the appliance backup.
// Lists come from an index in memory, built when the store opens.
type FileStore struct {
	dir string

	mu       sync.Mutex
	cases    map[string]Case   // without events
	searches map[string]Search // without evidence
	contacts map[string]Contact
}

// OpenFileStore opens or creates the store in dir.
func OpenFileStore(dir string) (*FileStore, error) {
	s := &FileStore{dir: dir, cases: map[string]Case{}, searches: map[string]Search{}, contacts: map[string]Contact{}}
	for _, d := range []string{"cases", "searches"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	if err := each(filepath.Join(dir, "cases"), func(c Case) { c.Events = nil; s.cases[c.ID] = c }); err != nil {
		return nil, err
	}
	err := each(filepath.Join(dir, "searches"), func(x Search) {
		x.Evidence = nil
		if x.Status == SearchRunning { // the service stopped while it ran
			x.Status, x.Error = SearchFailed, "The service was restarted while this search ran. Start it again."
		}
		s.searches[x.ID] = x
	})
	if err != nil {
		return nil, err
	}
	if err := read(filepath.Join(dir, "contacts.json"), &s.contacts); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

func each[T any](dir string, add func(T)) error {
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var v T
		if err := read(filepath.Join(dir, e.Name()), &v); err != nil {
			return fmt.Errorf("%s: %w", e.Name(), err)
		}
		add(v)
	}
	return nil
}

func read(path string, v any) error {
	b, err := os.ReadFile(path) // #nosec G304 -- paths are built from validated ids
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// write replaces a file so that a crash leaves the old or the new content.
func write(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

var reID = regexp.MustCompile(`^[a-z0-9]{8,40}$`)

func (s *FileStore) path(kind, id string) (string, error) {
	if !reID.MatchString(id) {
		return "", ErrNotFound
	}
	return filepath.Join(s.dir, kind, id+".json"), nil
}

// CreateCase implements Store.
func (s *FileStore) CreateCase(_ context.Context, c *Case) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	year := time.UnixMilli(c.Created).UTC().Year()
	n := 0
	for _, x := range s.cases {
		n = max(n, caseSeq(x.Number, year))
	}
	c.Number, c.Revision = fmt.Sprintf("%d-%04d", year, n+1), 1
	return s.putCase(c)
}

// AddCase implements Store.
func (s *FileStore) AddCase(_ context.Context, c *Case) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.cases {
		if x.ID == c.ID || x.Number == c.Number {
			return ErrConflict
		}
	}
	return s.putCase(c)
}

// caseSeq is a case number's running number in year, 0 for another year.
func caseSeq(number string, year int) int {
	var y, n int
	if _, err := fmt.Sscanf(number, "%d-%d", &y, &n); err != nil || y != year {
		return 0
	}
	return n
}

func (s *FileStore) putCase(c *Case) error {
	p, err := s.path("cases", c.ID)
	if err != nil {
		return err
	}
	if err := write(p, c); err != nil {
		return err
	}
	x := *c
	x.Events = nil
	s.cases[c.ID] = x
	return nil
}

// UpdateCase implements Store.
func (s *FileStore) UpdateCase(_ context.Context, c *Case, rev int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.cases[c.ID]
	if !ok {
		return ErrNotFound
	}
	if old.Revision != rev {
		return ErrConflict
	}
	c.Number, c.Revision = old.Number, rev+1
	return s.putCase(c)
}

// Case implements Store.
func (s *FileStore) Case(_ context.Context, id string) (*Case, error) {
	p, err := s.path("cases", id)
	if err != nil {
		return nil, err
	}
	var c Case
	if err := read(p, &c); errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	return &c, nil
}

// Cases implements Store.
func (s *FileStore) Cases(_ context.Context, f CaseFilter) ([]Case, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Case{}
	for _, c := range s.cases {
		if (f.User == "" || c.Visible(f.User, false)) && (f.Status == "" || c.Status == f.Status) && c.Matches(f.Q) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return cut(out, f.Limit), nil
}

// Matches reports whether q is in the case's number or descriptions.
func (c *Case) Matches(q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return true
	}
	return slices.ContainsFunc([]string{c.Number, c.Title, c.Agency, c.Reference, c.Officer, c.Owner}, func(v string) bool { return strings.Contains(strings.ToLower(v), q) })
}

func cut[T any](v []T, n int) []T {
	if n > 0 && len(v) > n {
		return v[:n]
	}
	return v
}

// PutSearch implements Store.
func (s *FileStore) PutSearch(_ context.Context, x *Search) error {
	p, err := s.path("searches", x.ID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := write(p, x); err != nil {
		return err
	}
	c := *x
	c.Evidence = nil
	s.searches[x.ID] = c
	return nil
}

// Search implements Store.
func (s *FileStore) Search(_ context.Context, id string) (*Search, error) {
	p, err := s.path("searches", id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	meta, ok := s.searches[id]
	s.mu.Unlock()
	if !ok {
		return nil, ErrNotFound
	}
	var x Search
	if err := read(p, &x); err != nil {
		return nil, err
	}
	meta.Evidence = x.Evidence
	return &meta, nil
}

// Searches implements Store.
func (s *FileStore) Searches(_ context.Context, f SearchFilter) ([]Search, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Search{}
	for _, x := range s.searches {
		if (f.By == "" || x.By == f.By) && (f.CaseID == "" || x.CaseID == f.CaseID) && (f.Before == 0 || x.Created < f.Before) {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return cut(out, f.Limit), nil
}

// Contacts implements Store.
func (s *FileStore) Contacts(context.Context) (map[string]Contact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Contact, len(s.contacts))
	for k, v := range s.contacts {
		out[k] = v
	}
	return out, nil
}

// Contact implements Store.
func (s *FileStore) Contact(_ context.Context, user string) (*Contact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contacts[user]
	if !ok {
		return nil, ErrNotFound
	}
	return &c, nil
}

// FindContacts implements Store.
func (s *FileStore) FindContacts(_ context.Context, q string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q = strings.ToLower(q)
	out := []string{}
	for n, c := range s.contacts {
		if len(out) < 200 && strings.Contains(strings.ToLower(c.Name+"\n"+c.Phone+"\n"+c.Email+"\n"+c.ID+"\n"+c.Address), q) {
			out = append(out, n)
		}
	}
	return out, nil
}

// PutContacts implements Store.
func (s *FileStore) PutContacts(_ context.Context, c map[string]*Contact) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]Contact, len(s.contacts)+len(c))
	for k, v := range s.contacts {
		next[k] = v
	}
	for k, v := range c {
		if v == nil {
			delete(next, k)
		} else {
			next[k] = *v
		}
	}
	if err := write(filepath.Join(s.dir, "contacts.json"), next); err != nil {
		return err
	}
	s.contacts = next
	return nil
}

// Settings implements Store.
func (s *FileStore) Settings(context.Context) (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v Settings
	err := read(filepath.Join(s.dir, "settings.json"), &v)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return v, err
}

// PutSettings implements Store.
func (s *FileStore) PutSettings(_ context.Context, v Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return write(filepath.Join(s.dir, "settings.json"), v)
}
