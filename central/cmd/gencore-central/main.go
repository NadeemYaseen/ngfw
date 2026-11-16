// Command gencore-central runs Gencore Central (CEN-01).
//
//	gencore-central serve          migrate the database and serve the API
//	gencore-central migrate        apply pending migrations and exit
//	gencore-central create-token   issue an API token (bootstrap: the first admin token)
//	gencore-central openapi        print the OpenAPI document
//	gencore-central version
//
// Configuration comes from the environment (12-factor, for compose and Helm):
//
//	GENCORE_CENTRAL_DB_URL       PostgreSQL URL (or GENCORE_CENTRAL_DB_URL_FILE)
//	GENCORE_CENTRAL_LISTEN       listen address (default :8080)
//	GENCORE_CENTRAL_TLS_CERT/KEY serve HTTPS when both are set (otherwise TLS terminates at the ingress)
//	GENCORE_CENTRAL_LOG_LEVEL    debug | info | warn | error
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gencore/ngfw/central/internal/api"
	"github.com/gencore/ngfw/central/internal/db"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/migrations"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: gencore-central serve|migrate|create-token|openapi|version")
		return 2
	}
	log := newLogger(stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version)
	case "openapi":
		var doc []byte
		doc, err = api.New(nil, log, version).OpenAPI()
		if err == nil {
			_, err = stdout.Write(doc)
		}
	case "migrate":
		err = withDB(ctx, log, func(*store.Store) error { return nil })
	case "create-token":
		fs := flag.NewFlagSet("create-token", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "bootstrap-admin", "token name")
		role := fs.String("role", "admin", "auditor | operator | admin")
		ttl := fs.Duration("ttl", 0, "lifetime (0 = no expiry)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		err = withDB(ctx, log, func(s *store.Store) error {
			tok, secret, err := s.CreateToken(ctx, *name, *role, "cli", *ttl)
			if err != nil {
				return err
			}
			_, _ = s.AppendAudit(ctx, store.AuditEntry{Actor: "cli", Method: "local", Action: "tokens.create", Target: tok.ID, Result: "success"})
			fmt.Fprintln(stdout, secret)
			return nil
		})
	case "serve":
		err = withDB(ctx, log, func(s *store.Store) error { return serve(ctx, log, s) })
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		return 2
	}
	if err != nil {
		log.Error("gencore-central failed", "err", err)
		return 1
	}
	return 0
}

func newLogger(w io.Writer) *slog.Logger {
	var level slog.Level
	if err := level.UnmarshalText([]byte(env("GENCORE_CENTRAL_LOG_LEVEL", "info"))); err != nil {
		level = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func dbURL() (string, error) {
	if f := os.Getenv("GENCORE_CENTRAL_DB_URL_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if u := os.Getenv("GENCORE_CENTRAL_DB_URL"); u != "" {
		return u, nil
	}
	return "", errors.New("GENCORE_CENTRAL_DB_URL or GENCORE_CENTRAL_DB_URL_FILE is required")
}

// withDB opens the pool, applies migrations and runs fn.
func withDB(ctx context.Context, log *slog.Logger, fn func(*store.Store) error) error {
	url, err := dbURL()
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	migs, err := db.Load(migrations.Postgres, "postgres")
	if err != nil {
		return err
	}
	if _, err := db.Migrate(ctx, pool, migs, log); err != nil {
		return err
	}
	return fn(store.New(pool))
}

func serve(ctx context.Context, log *slog.Logger, s *store.Store) error {
	if n, err := s.CountTokens(ctx); err == nil && n == 0 {
		log.Warn("no API tokens exist; create the first admin token with `gencore-central create-token`")
	}
	srv := &http.Server{
		Addr:              env("GENCORE_CENTRAL_LISTEN", ":8080"),
		Handler:           api.New(s, log, version),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	cert, key := os.Getenv("GENCORE_CENTRAL_TLS_CERT"), os.Getenv("GENCORE_CENTRAL_TLS_KEY")
	errc := make(chan error, 1)
	go func() {
		log.Info("serving", "addr", srv.Addr, "tls", cert != "", "version", version)
		if cert != "" && key != "" {
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			errc <- srv.ListenAndServeTLS(cert, key)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return srv.Shutdown(shut)
}
