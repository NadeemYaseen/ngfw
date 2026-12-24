package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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

func tarGz(t *testing.T, name, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// TestURLCategoryInstaller: feeds/urlcat/<category>.tar.gz goes to the URL category manager,
// checked with its reader; only used categories are wanted.
func TestURLCategoryInstaller(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "download")
	var got []string
	inst := Feeds{Dir: filepath.Join(dir, "feeds"), URLCategories: &URLCategories{
		Dir: filepath.Join(dir, "urlcat"), Wants: func(c string) bool { return c == "gambling" },
		OnInstalled: func(c string) { got = append(got, c) },
	}}
	ctx := context.Background()
	if !inst.Wants("feeds/c2.txt") || !inst.Wants("feeds/urlcat/gambling.tar.gz") || inst.Wants("feeds/urlcat/adult.tar.gz") || inst.Wants("feeds/urlcat/x/y.tar.gz") {
		t.Fatal("Wants")
	}
	if (Feeds{}).Wants("feeds/urlcat/gambling.tar.gz") {
		t.Fatal("wanted without a URL category manager")
	}
	if err := os.WriteFile(src, tarGz(t, "gambling/domains", "casino.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Install(ctx, src, Target{Path: "feeds/urlcat/gambling.tar.gz"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "urlcat", "gambling.tar.gz")); err != nil || len(got) != 1 || got[0] != "gambling" {
		t.Fatalf("not installed: %v %v", err, got)
	}
	// Not a UT1 list, or empty: refused, the copy stays.
	for _, body := range [][]byte{[]byte("not gzip"), tarGz(t, "gambling/domains", "")} {
		if err := os.WriteFile(src, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := inst.Install(ctx, src, Target{Path: "feeds/urlcat/gambling.tar.gz"}); err == nil {
			t.Fatal("bad list installed")
		}
	}
	for _, bad := range []string{"feeds/urlcat/.tar.gz", "feeds/urlcat/a/b.tar.gz", "feeds/urlcat/x.tgz"} {
		if _, err := inst.Install(ctx, src, Target{Path: bad}); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
	if _, err := (Feeds{Dir: dir}).Install(ctx, src, Target{Path: "feeds/urlcat/gambling.tar.gz"}); err == nil {
		t.Fatal("installed without a URL category manager")
	}
}

func TestRulesetsInstaller(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "download")
	var got []string
	inst := Rulesets{Dir: filepath.Join(dir, "update"), Want: func(n string) bool { return n == "et-open" }, OnInstalled: func(n string) { got = append(got, n) }}
	ctx := context.Background()
	if !inst.Wants("rulesets/et-open.tar.gz") || !inst.Wants("rulesets/et-open.rules") || inst.Wants("rulesets/other.tar.gz") || inst.Wants("rulesets/et-open.zip") {
		t.Fatal("Wants")
	}
	_ = os.WriteFile(src, tarGz(t, "rules/emerging-malware.rules", "alert tcp any any -> any any (msg:\"m\"; sid:1; rev:1;)\n"), 0o600)
	if _, err := inst.Install(ctx, src, Target{Path: "rulesets/et-open.tar.gz"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "update", "et-open")); err != nil || len(got) != 1 {
		t.Fatalf("not installed: %v %v", err, got)
	}
	_ = os.WriteFile(src, []byte("<html>maintenance</html>"), 0o600)
	if _, err := inst.Install(ctx, src, Target{Path: "rulesets/et-open.rules"}); err == nil {
		t.Fatal("a page that is not rules was installed")
	}
	for _, bad := range []string{"rulesets/.rules", "rulesets/a/b.rules", "rulesets/x.txt"} {
		if _, err := inst.Install(ctx, src, Target{Path: bad}); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}
