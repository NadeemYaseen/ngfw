// Package ipdrhost runs the IPDR service (ADR-0183) in Central: over the records of every
// appliance and router of a tenant, with cases and searches in PostgreSQL.
package ipdrhost

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/gencore/ngfw/central/internal/chmigrate"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/ipdr"
)

const keyAAD = "ipdr/signing-key"

// Options are what the service needs.
type Options struct {
	Store   *store.Store
	Box     *seal.Box
	Query   ipdr.Querier
	Version string
	Logger  *slog.Logger
	// Attention adds warnings about the tenant's routers (nil: none).
	Attention func(ctx context.Context) []ipdr.Attention
}

// New creates the service. Evidence is signed by a key that is made once and kept sealed.
func New(ctx context.Context, o Options) (*ipdr.Service, error) {
	if o.Box == nil {
		return nil, errors.New("IPDR needs Central's secrets key (GENCORE_CENTRAL_SECRETS_KEY_FILE) to protect the key that signs evidence")
	}
	sealed, err := o.Store.IPDRSigningKey(ctx, func() (string, error) {
		k, err := ipdr.NewSigningKey()
		if err != nil {
			return "", err
		}
		return o.Box.Seal(k, keyAAD)
	})
	if err != nil {
		return nil, err
	}
	key, err := o.Box.Open(sealed, keyAAD)
	if err != nil {
		return nil, fmt.Errorf("IPDR signing key: %w", err)
	}
	signer, err := ipdr.NewSigner(key)
	if err != nil {
		return nil, err
	}
	st := o.Store.IPDR()
	return ipdr.New(ipdr.Host{
		Engine: &ipdr.Engine{Q: o.Query}, Store: st, Signer: signer, Version: o.Version, Logger: o.Logger,
		Name:  func() string { return "Gencore Central" },
		Scope: func(ctx context.Context) (ipdr.Scope, error) { return Scope(ctx, o.Store) },
		Realm: func(ctx context.Context) string { s, _ := tenancy.From(ctx); return s.Tenant },
		Users: st.Users, Attention: o.Attention,
	}), nil
}

// Scope is every appliance and router of the context's tenant.
func Scope(ctx context.Context, s *store.Store) (ipdr.Scope, error) {
	names, former, err := s.IPDRSources(ctx)
	if err != nil {
		return ipdr.Scope{}, err
	}
	sc := ipdr.Scope{Devices: make([]string, 0, len(names)), Names: names, Former: former}
	for id := range names {
		sc.Devices = append(sc.Devices, id)
	}
	sort.Strings(sc.Devices)
	return sc, nil
}

// tables are what answers are given from, with the time their retention counts from.
var tables = map[string]string{
	"nat_events": "ts", "sessions": "start_ts", "logins": "last_seen", "nat_blocks": "updated_at", "nat_mappings": "updated_at", "ipdr_gaps": "end_ts",
}

var reTTLDays = regexp.MustCompile(`TTL .*?toIntervalDay\((\d+)\)`)

// Retain keeps the records IPDR answers from for at least days. It never shortens.
func Retain(ctx context.Context, cfg chmigrate.Config, q ipdr.Querier, days int) error {
	var rows []struct {
		Name   string `json:"name"`
		Engine string `json:"engine_full"`
	}
	if err := q.Query(ctx, `SELECT name, engine_full FROM system.tables WHERE database IN ('gencore', 'gencore_local') AND engine_full LIKE '%TTL%'`, nil, &rows); err != nil {
		return err
	}
	for _, r := range rows {
		col, ok := tables[r.Name]
		m := reTTLDays.FindStringSubmatch(r.Engine)
		if !ok || m == nil {
			continue
		}
		if have, err := strconv.Atoi(m[1]); err != nil || have >= days {
			continue
		}
		if err := chmigrate.Exec(ctx, cfg, fmt.Sprintf("ALTER TABLE gencore.%s MODIFY TTL toDateTime(%s) + INTERVAL %d DAY", r.Name, col, days)); err != nil {
			return fmt.Errorf("retention of %s: %w", r.Name, err)
		}
	}
	return nil
}

// maxDays is the longest retention that can be set.
const maxDays = 3650

// ParseDays reads the retention setting; "" is 0, the tables' own periods.
func ParseDays(v string) (int, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > maxDays {
		return 0, fmt.Errorf("GENCORE_CENTRAL_IPDR_DAYS: 1 to %d days, got %q", maxDays, v)
	}
	return n, nil
}

// QueryTimeout bounds one query of a search.
const QueryTimeout = 25 * time.Minute
