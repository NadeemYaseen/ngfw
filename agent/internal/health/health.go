// Package health serves liveness, readiness, version and Prometheus metrics endpoints.
package health

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/gencore/ngfw/agent/internal/version"
)

// CheckFunc reports readiness of one subsystem; a nil error means ready.
type CheckFunc func(ctx context.Context) error

// Registry stores named readiness checks.
type Registry struct {
	mu     sync.RWMutex
	checks map[string]CheckFunc
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{checks: map[string]CheckFunc{}} }

// Register adds or replaces a readiness check.
func (r *Registry) Register(name string, fn CheckFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = fn
}

// Result is the readiness status of one check.
type Result struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Run evaluates all checks (sorted by name) with a per-check timeout. The bool is true when all pass.
func (r *Registry) Run(ctx context.Context, timeout time.Duration) ([]Result, bool) {
	r.mu.RLock()
	names := make([]string, 0, len(r.checks))
	for n := range r.checks {
		names = append(names, n)
	}
	sort.Strings(names)
	fns := make([]CheckFunc, len(names))
	for i, n := range names {
		fns[i] = r.checks[n]
	}
	r.mu.RUnlock()

	results := make([]Result, len(names))
	allOK := true
	for i, fn := range fns {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		err := fn(cctx)
		cancel()
		results[i] = Result{Name: names[i], OK: err == nil}
		if err != nil {
			results[i].Error = err.Error()
			allOK = false
		}
	}
	return results, allOK
}

// Server is the HTTP server for operational endpoints.
type Server struct {
	addr     string
	log      *slog.Logger
	reg      *Registry
	prom     *prometheus.Registry
	srv      *http.Server
	timeout  time.Duration
	listener net.Listener
}

// Option customises the server.
type Option func(*Server)

// WithCheckTimeout sets the per-check timeout for /readyz (default 2s).
func WithCheckTimeout(d time.Duration) Option { return func(s *Server) { s.timeout = d } }

// New builds a server. prom may be nil, in which case a new registry with Go and process
// collectors is created.
func New(addr string, log *slog.Logger, reg *Registry, prom *prometheus.Registry, opts ...Option) *Server {
	if prom == nil {
		prom = prometheus.NewRegistry()
		prom.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	}
	s := &Server{addr: addr, log: log, reg: reg, prom: prom, timeout: 2 * time.Second}
	for _, o := range opts {
		o(s)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /version", s.handleVersion)
	mux.Handle("GET /metrics", promhttp.HandlerFor(prom, promhttp.HandlerOpts{}))
	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s
}

// Handler exposes the mux (used by tests).
func (s *Server) Handler() http.Handler { return s.srv.Handler }

// Prometheus returns the metrics registry so subsystems can register collectors.
func (s *Server) Prometheus() *prometheus.Registry { return s.prom }

// Listen binds the address; call before Serve so bind errors surface early.
func (s *Server) Listen() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.listener = ln
	return nil
}

// Addr returns the bound address (useful when addr used port 0).
func (s *Server) Addr() string {
	if s.listener == nil {
		return s.addr
	}
	return s.listener.Addr().String()
}

// Serve blocks serving requests until ctx is cancelled, then shuts down gracefully.
func (s *Server) Serve(ctx context.Context) error {
	if s.listener == nil {
		if err := s.Listen(); err != nil {
			return err
		}
	}
	errCh := make(chan error, 1)
	go func() { errCh <- s.srv.Serve(s.listener) }()
	s.log.Info("health server listening", "addr", s.Addr())
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	results, ok := s.reg.Run(r.Context(), s.timeout)
	code := http.StatusOK
	status := "ready"
	if !ok {
		code = http.StatusServiceUnavailable
		status = "not_ready"
	}
	writeJSON(w, code, map[string]any{"status": status, "checks": results})
}

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, version.Get())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
