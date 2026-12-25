package vppmetrics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

// TestLiveExporter reads a running VPP's stats segment (TEL-01): the dev VPP of tools/vpp-dev,
// whose stats socket sits beside its API socket (GENCORE_VPP_SOCKET).
func TestLiveExporter(t *testing.T) {
	api := os.Getenv("GENCORE_VPP_SOCKET")
	if api == "" {
		t.Skip("GENCORE_VPP_SOCKET not set")
	}
	stats := vppconn.NewStats(filepath.Join(filepath.Dir(api), "stats.sock"))
	defer stats.Close()
	e := New(Options{Source: stats})
	if n := testutil.CollectAndCount(e, "gencore_vpp_stats_up"); n != 1 {
		t.Fatalf("stats_up: %d series", n)
	}
	up := `
# HELP gencore_vpp_stats_up 1 when the VPP stats segment could be read.
# TYPE gencore_vpp_stats_up gauge
gencore_vpp_stats_up 1
`
	if err := testutil.CollectAndCompare(e, strings.NewReader(up), "gencore_vpp_stats_up"); err != nil {
		t.Fatalf("the stats segment could not be read: %v", err)
	}
	for _, name := range []string{"gencore_vpp_interface_rx_packets_total", "gencore_vpp_buffer_pool_available", "gencore_vpp_errors_total"} {
		if n := testutil.CollectAndCount(e, name); n == 0 {
			t.Errorf("no %s series", name)
		}
	}
}
