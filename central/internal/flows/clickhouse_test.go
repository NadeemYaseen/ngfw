package flows

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/chmigrate"
	"github.com/gencore/ngfw/central/internal/ingest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/chtest"
)

func chQuery(t *testing.T, base, sql string) string {
	t.Helper()
	resp, err := http.Post(base+"/?"+url.Values{"query": {sql}}.Encode(), "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("%s\n-> %s", sql, b)
	}
	return strings.TrimSpace(string(b))
}

// TestStoreInClickHouse needs GENCORE_CH_URL (it recreates gencore): the rows the collector
// makes fit gencore.ext_flows, and the hourly interface rollup counts them.
func TestStoreInClickHouse(t *testing.T) {
	base := strings.TrimRight(os.Getenv("GENCORE_CH_URL"), "/")
	if base == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, base)
	ctx := tenancy.Default(context.Background())
	chQuery(t, base, "DROP DATABASE IF EXISTS gencore SYNC")
	if _, err := chmigrate.Migrate(ctx, chmigrate.Config{URL: base}, migrations.ClickHouse, "clickhouse", nil); err != nil {
		t.Fatal(err)
	}
	gw, err := ingest.New(ingest.Config{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	st := &fakeStore{sources: []store.FlowSource{{ID: "r1", Addresses: []string{"192.0.2.1"}, Enabled: true,
		Interfaces: map[string]string{"3": "lan0", "7": "wan0", "11": "dmz"}}}}
	c := testCollector(t, st, gw)
	from := netip.MustParseAddrPort("192.0.2.1:2055")
	rows := append(c.Handle(netflowV5(100), from, "netflow"), c.Handle(ipfix(50), from, "netflow")...)
	rows = append(rows, c.Handle(sflowPacket(256), from, "sflow")...)
	if len(rows) != 3 {
		t.Fatalf("%d rows", len(rows))
	}
	c.enqueue(rows)
	var batch strings.Builder
	for range len(rows) {
		batch.Write(<-c.queue)
		batch.WriteByte('\n')
	}
	if err := gw.Insert(ctx, Table, []byte(batch.String())); err != nil {
		t.Fatal(err)
	}
	if got := chQuery(t, base, "SELECT flow_type, sampling_rate, bytes, in_if_name, out_if_name, toString(src_addr), ip_version FROM gencore.ext_flows ORDER BY flow_type FORMAT TSV"); got !=
		"ipfix\t50\t10000\tdmz\t\t::ffff:192.0.2.10\t4\n"+
			"netflow5\t100\t150000\tlan0\twan0\t::ffff:10.0.0.5\t4\n"+
			"sflow5\t256\t256000\t\t\t::ffff:10.9.0.1\t4" {
		t.Fatalf("ext_flows:\n%s", got)
	}
	// lan0 (3) took 150000 in, wan0 (7) sent it out; dmz (11) took 10000 in.
	if got := chQuery(t, base, "SELECT if_index, if_name, sum(bytes_in), sum(bytes_out) FROM gencore.ext_interface_1h WHERE source_id = 'r1' GROUP BY if_index, if_name ORDER BY if_index FORMAT TSV"); got !=
		"3\tlan0\t150000\t0\n5\t\t256000\t0\n7\twan0\t0\t150000\n9\t\t0\t256000\n11\tdmz\t10000\t0\n12\t\t0\t10000" {
		t.Fatalf("ext_interface_1h:\n%s", got)
	}
}
