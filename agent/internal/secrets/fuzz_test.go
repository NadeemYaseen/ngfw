package secrets

import (
	"path/filepath"
	"testing"
)

// FuzzRef: secret references come from configuration documents, which may be uploaded or pushed
// by Central. Any reference the store accepts must name a file directly inside the store
// directory, never a path outside it or a nested one.
func FuzzRef(f *testing.F) {
	for _, s := range []string{"secret://admin-password", "secret://../etc/shadow", "secret://a/b", "secret://.", "secret://a\x00b", "secret://" + string(make([]byte, 70)), "plain"} {
		f.Add(s)
	}
	dir := f.TempDir()
	st, err := Open(dir)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, ref string) {
		id, ok := ParseRef(ref)
		p, perr := st.path(id)
		if ok != (perr == nil) {
			t.Fatalf("ParseRef ok=%v but path err=%v for %q", ok, perr, id)
		}
		if !ok {
			return
		}
		if filepath.Dir(p) != filepath.Clean(dir) || filepath.Base(p) != id {
			t.Fatalf("ref %q resolves to %q outside %q", ref, p, dir)
		}
		if Ref(id) != ref {
			t.Fatalf("round trip %q -> %q", ref, Ref(id))
		}
	})
}
