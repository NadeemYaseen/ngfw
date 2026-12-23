package updater

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFeedsInstaller(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "download")
	var got []string
	inst := Feeds{Dir: filepath.Join(dir, "feeds", "update"), OnInstalled: func(n string) { got = append(got, n) }}
	ctx := context.Background()

	if err := os.WriteFile(src, []byte("# c2\n198.51.100.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Install(ctx, src, Target{Path: "feeds/c2.txt"}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(inst.Dir, "c2.txt")); err != nil || string(b) != "# c2\n198.51.100.7\n" || len(got) != 1 || got[0] != "c2" {
		t.Fatalf("installed %q %v %v", b, err, got)
	}
	// A list that does not parse never replaces the copy.
	if err := os.WriteFile(src, []byte("<html>error</html>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Install(ctx, src, Target{Path: "feeds/c2.txt"}); err == nil {
		t.Fatal("an unparsable feed was installed")
	}
	for _, bad := range []string{"feeds/c2.csv", "feeds/.txt", "feeds/.hidden.txt"} {
		if _, err := inst.Install(ctx, src, Target{Path: bad}); err == nil {
			t.Fatalf("target %s accepted", bad)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(inst.Dir, "c2.txt")); string(b) != "# c2\n198.51.100.7\n" {
		t.Fatalf("copy replaced: %q", b)
	}
}
