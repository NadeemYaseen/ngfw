package release

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeS3 answers the single-part object calls minio-go makes for small objects: HEAD bucket,
// PUT, HEAD and GET object. It checks no signatures; TestS3StoreLive runs against a real store.
type fakeS3 struct {
	mu   sync.Mutex
	objs map[string][]byte
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if bucket != "artefacts" {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `<Error><Code>NoSuchBucket</Code></Error>`)
		return
	}
	if key == "" {
		w.WriteHeader(http.StatusOK)
		return
	}
	switch r.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
			b = decodeAWSChunked(b)
		}
		f.objs[key] = b
		w.Header().Set("ETag", `"x"`)
	case http.MethodHead, http.MethodGet:
		b, ok := f.objs[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
			}
			return
		}
		w.Header().Set("ETag", `"x"`)
		w.Header().Set("Last-Modified", "Sun, 27 Dec 2026 10:00:00 GMT")
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(b)
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// decodeAWSChunked strips the signed chunk framing of a streaming upload:
// "<hex size>;chunk-signature=<sig>\r\n<data>\r\n", ending with a chunk of size 0.
func decodeAWSChunked(b []byte) []byte {
	var out []byte
	for {
		line, rest, ok := bytes.Cut(b, []byte("\r\n"))
		if !ok {
			return out
		}
		hexSize, _, _ := bytes.Cut(line, []byte(";"))
		n, err := strconv.ParseInt(string(hexSize), 16, 64)
		if err != nil || n == 0 || int64(len(rest)) < n {
			return out
		}
		out = append(out, rest[:n]...)
		b = bytes.TrimPrefix(rest[n:], []byte("\r\n"))
	}
}

func spoolFile(t *testing.T, dir string, data []byte) (string, string) {
	t.Helper()
	sum := sha256.Sum256(data)
	p := filepath.Join(dir, "spool-"+hex.EncodeToString(sum[:4]))
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sum[:]), p
}

// testBlobStore is the contract every store meets.
func testBlobStore(t *testing.T, bs BlobStore, size int) {
	ctx := context.Background()
	data := make([]byte, size)
	_, _ = rand.Read(data)
	sum, p := spoolFile(t, t.TempDir(), data)
	if _, err := bs.Size(ctx, sum); !errors.Is(err, ErrNotFound) {
		t.Fatalf("size of a missing blob: %v", err)
	}
	if _, err := bs.Open(ctx, sum); !errors.Is(err, ErrNotFound) {
		t.Fatalf("open a missing blob: %v", err)
	}
	if err := bs.Put(ctx, sum, p, int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if n, err := bs.Size(ctx, sum); err != nil || n != int64(len(data)) {
		t.Fatalf("size: %d %v", n, err)
	}
	r, err := bs.Open(ctx, sum)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read back %d bytes, %v", len(got), err)
	}
}

func TestFSStore(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "sha256"), 0o750)
	testBlobStore(t, FSStore{Dir: dir}, 4096)
}

func TestS3Store(t *testing.T) {
	srv := httptest.NewServer(&fakeS3{objs: map[string][]byte{}})
	defer srv.Close()
	st, err := NewS3Store(S3Config{Endpoint: srv.URL, Bucket: "artefacts", Prefix: "gencore", Region: "us-east-1", AccessKey: "k", SecretKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	testBlobStore(t, st, 4096)
	if st.key("ab") != "gencore/sha256/ab" {
		t.Fatalf("key: %s", st.key("ab"))
	}
	missing, _ := NewS3Store(S3Config{Endpoint: srv.URL, Bucket: "nope", Region: "us-east-1", AccessKey: "k", SecretKey: "s"})
	if err := missing.Check(context.Background()); err == nil {
		t.Fatal("missing bucket accepted")
	}
	for _, bad := range []S3Config{{Endpoint: "s3.example.com", Bucket: "b"}, {Endpoint: "https://s3.example.com/path", Bucket: "b"}, {Endpoint: "https://s3.example.com"}} {
		if _, err := NewS3Store(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// TestS3StoreLive runs the contract against a real S3-compatible store, with an object large
// enough for a multipart upload: GENCORE_S3_TEST_ENDPOINT, _BUCKET, _ACCESS_KEY, _SECRET_KEY.
func TestS3StoreLive(t *testing.T) {
	ep := os.Getenv("GENCORE_S3_TEST_ENDPOINT")
	if ep == "" {
		t.Skip("GENCORE_S3_TEST_ENDPOINT not set")
	}
	st, err := NewS3Store(S3Config{Endpoint: ep, Bucket: os.Getenv("GENCORE_S3_TEST_BUCKET"), Prefix: "test-" + strconv.Itoa(os.Getpid()),
		Region: "us-east-1", AccessKey: os.Getenv("GENCORE_S3_TEST_ACCESS_KEY"), SecretKey: os.Getenv("GENCORE_S3_TEST_SECRET_KEY")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	testBlobStore(t, st, 4096)
	testBlobStore(t, st, 20<<20)
}
