package api

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/ingest"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/openapi"
)

// IngestResult reports how many rows were accepted.
type IngestResult struct {
	Rows int `json:"rows"`
}

func (s *Server) telemetryRoutes() []Route {
	tables := make([]string, 0, len(ingest.Tables))
	for t := range ingest.Tables {
		tables = append(tables, t)
	}
	sort.Strings(tables) // stable OpenAPI document
	return []Route{
		{Method: "POST", Path: enroll.PathTelemetry + "/{table}", ID: "device.telemetry", Tag: "device-channel",
			Summary: "Ingest one JSONEachRow batch (optionally gzip); rows are stamped with the caller's device id (ADR-0020)", MinRole: RoleDevice,
			Params:  []openapi.Param{{Name: "table", In: "path", Description: "Telemetry table", Schema: map[string]any{"type": "string", "enum": tables}}},
			Request: "", Response: IngestResult{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if s.ingest == nil {
					return nil, errf(http.StatusServiceUnavailable, "telemetry.unavailable", "Central has no telemetry store configured")
				}
				gz := strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip")
				n, err := s.ingest.Ingest(r.Context(), principal(r.Context()).TokenID, r.PathValue("table"), r.Body, gz)
				switch {
				case err == nil:
					s.touchTelemetry(r, principal(r.Context()).TokenID)
					return IngestResult{Rows: n}, nil
				case errors.Is(err, ingest.ErrTable):
					return nil, errf(http.StatusNotFound, "telemetry.table", "%v", err)
				case errors.Is(err, ingest.ErrBusy):
					w.Header().Set("Retry-After", "1")
					return nil, errf(http.StatusTooManyRequests, "telemetry.busy", "%v", err)
				case errors.Is(err, ingest.ErrUnavailable):
					w.Header().Set("Retry-After", "5")
					return nil, errf(http.StatusServiceUnavailable, "telemetry.unavailable", "%v", err)
				case errors.Is(err, ingest.ErrTooLarge):
					return nil, errf(http.StatusRequestEntityTooLarge, "telemetry.too_large", "%v", err)
				case errors.Is(err, ingest.ErrIdentity):
					s.log.Warn("telemetry batch names another device", "device", principal(r.Context()).TokenID, "table", r.PathValue("table"))
					return nil, errf(http.StatusUnprocessableEntity, "telemetry.identity", "%v", err)
				default:
					return nil, errf(http.StatusUnprocessableEntity, "telemetry.rejected", "%v", err)
				}
			}},
	}
}

// touchTelemetry marks the device as gateway-fed for the correlator, at most once a minute per
// device and replica (the store throttles across replicas).
func (s *Server) touchTelemetry(r *http.Request, deviceID string) {
	now := time.Now()
	if last, ok := s.touched.Load(deviceID); ok && now.Sub(last.(time.Time)) < time.Minute {
		return
	}
	s.touched.Store(deviceID, now)
	if err := s.b.TouchTelemetry(r.Context(), deviceID); err != nil {
		s.log.Warn("record telemetry activity", "device", deviceID, "err", err)
	}
}
