package rulefeed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

func TestCheck(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		"rules/emerging-malware.rules": "alert tcp any any -> any any (msg:\"m\"; sid:1; rev:1;)\n# alert tcp any any -> any any (msg:\"off\"; sid:2; rev:1;)\n",
		"rules/LICENSE":                "BSD",
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	if n, err := Check("et", buf.Bytes()); err != nil || n != 2 {
		t.Fatalf("archive: %d %v", n, err)
	}
	if lic := Licenses(buf.Bytes()); len(lic) != 1 || lic[0].Name != "LICENSE" {
		t.Fatalf("licences %+v", lic)
	}
	if n, err := Check("x", []byte("drop ip any any -> any any (msg:\"x\"; sid:9;)\n")); err != nil || n != 1 {
		t.Fatalf("plain: %d %v", n, err)
	}
	for _, bad := range []string{"", "# sid: only a comment\n", "<html>\x00</html>"} {
		if _, err := Check("x", []byte(bad)); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
