package release

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// BlobStore keeps artefacts by their SHA-256 (ADR-0022 §4, ADR-0163). Content reaches a store
// only after its hash was checked; a store never sees an unverified upload.
type BlobStore interface {
	// Size is the stored size of a blob; ErrNotFound when there is none.
	Size(ctx context.Context, sum string) (int64, error)
	// Put stores the verified file at path, of length n, under sum. The file is the caller's
	// spool file: a store may move it.
	Put(ctx context.Context, sum, path string, n int64) error
	// Open reads a blob.
	Open(ctx context.Context, sum string) (io.ReadCloser, error)
	// SpoolDir is where uploads are written while their hash is checked.
	SpoolDir() string
}

// FSStore is a directory shared by the replicas: <dir>/sha256/<hex>.
type FSStore struct{ Dir string }

func (f FSStore) path(sum string) string { return filepath.Join(f.Dir, "sha256", sum) }

// SpoolDir is next to the blobs, so a verified upload is renamed into place.
func (f FSStore) SpoolDir() string { return filepath.Join(f.Dir, "sha256") }

func (f FSStore) Size(_ context.Context, sum string) (int64, error) {
	fi, err := os.Stat(f.path(sum))
	if errors.Is(err, fs.ErrNotExist) || (err == nil && !fi.Mode().IsRegular()) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func (f FSStore) Put(_ context.Context, sum, path string, _ int64) error {
	if err := os.Chmod(path, 0o640); err != nil {
		return err
	}
	return os.Rename(path, f.path(sum))
}

func (f FSStore) Open(_ context.Context, sum string) (io.ReadCloser, error) {
	r, err := os.Open(f.path(sum))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	return r, err
}

// S3Config selects an S3-compatible bucket.
type S3Config struct {
	// Endpoint is the service URL, e.g. https://s3.eu-west-1.amazonaws.com or http://minio:9000.
	Endpoint string
	Bucket   string
	// Prefix is prepended to object keys ("" or ending in "/").
	Prefix string
	Region string
	// AccessKey and SecretKey, when empty, come from the environment (AWS_ACCESS_KEY_ID and
	// AWS_SECRET_ACCESS_KEY, or MINIO_*), the AWS credentials file, or the instance's IAM role.
	AccessKey, SecretKey string
	// SpoolDir holds uploads while their hash is checked (default: the system temp directory).
	SpoolDir string
}

// S3Store keeps blobs as objects <prefix>sha256/<hex>.
type S3Store struct {
	c      *minio.Client
	bucket string
	prefix string
	spool  string
}

// NewS3Store connects to an S3-compatible store; it does not contact it.
func NewS3Store(cfg S3Config) (*S3Store, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("release: S3 endpoint %q: want https://host[:port] or http://host[:port]", cfg.Endpoint)
	}
	if cfg.Bucket == "" {
		return nil, errors.New("release: S3 bucket is required")
	}
	if cfg.Prefix != "" && !strings.HasSuffix(cfg.Prefix, "/") {
		cfg.Prefix += "/"
	}
	var creds *credentials.Credentials
	if cfg.AccessKey != "" {
		creds = credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, "")
	} else {
		creds = credentials.NewChainCredentials([]credentials.Provider{
			&credentials.EnvAWS{}, &credentials.EnvMinio{}, &credentials.FileAWSCredentials{}, &credentials.IAM{},
		})
	}
	c, err := minio.New(u.Host, &minio.Options{Creds: creds, Secure: u.Scheme == "https", Region: cfg.Region})
	if err != nil {
		return nil, err
	}
	spool := cfg.SpoolDir
	if spool == "" {
		spool = os.TempDir()
	}
	return &S3Store{c: c, bucket: cfg.Bucket, prefix: cfg.Prefix, spool: spool}, nil
}

func (s *S3Store) key(sum string) string { return s.prefix + "sha256/" + sum }

func (s *S3Store) SpoolDir() string { return s.spool }

func (s *S3Store) Size(ctx context.Context, sum string) (int64, error) {
	oi, err := s.c.StatObject(ctx, s.bucket, s.key(sum), minio.StatObjectOptions{})
	if err != nil {
		if minio.ToErrorResponse(err).StatusCode == 404 {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return oi.Size, nil
}

func (s *S3Store) Put(ctx context.Context, sum, path string, n int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = s.c.PutObject(ctx, s.bucket, s.key(sum), f, n, minio.PutObjectOptions{ContentType: "application/octet-stream"})
	return err
}

func (s *S3Store) Open(ctx context.Context, sum string) (io.ReadCloser, error) {
	o, err := s.c.GetObject(ctx, s.bucket, s.key(sum), minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	// GetObject is lazy: the first Stat finds a missing object.
	if _, err := o.Stat(); err != nil {
		_ = o.Close()
		if minio.ToErrorResponse(err).StatusCode == 404 {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return o, nil
}

// Check confirms the bucket exists and the credentials reach it.
func (s *S3Store) Check(ctx context.Context) error {
	ok, err := s.c.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("release: S3 bucket %s: %w", s.bucket, err)
	}
	if !ok {
		return fmt.Errorf("release: S3 bucket %s does not exist", s.bucket)
	}
	return nil
}
