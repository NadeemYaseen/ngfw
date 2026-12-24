package integration

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// TestTelemetryGatewayEndToEnd needs GENCORE_PG_URL and GENCORE_CH_URL.
func TestTelemetryGatewayEndToEnd(t *testing.T) {
	chBase := chURL(t)
	applySchema(t, chBase)
	c, devAddr, caFP := startCentral(t, "GENCORE_CENTRAL_CLICKHOUSE_URL="+chBase, "GENCORE_CENTRAL_CLICKHOUSE_CLUSTER="+os.Getenv("GENCORE_CH_CLUSTER"))
	ctx := context.Background()
	quiet := slog.New(slog.DiscardHandler)
	var tok struct{ Secret string }
	c.call(t, "POST", "/api/v1/enrollment-tokens", `{"name":"auto","ttl_hours":1,"auto_approve":true}`, &tok)
	dataDir := t.TempDir()
	deviceID := "6f1c2a3e-1b2c-4d5e-8f90-0000000000cc"
	if err := central.Enroll(ctx, central.EnrollOptions{DataDir: dataDir, URL: "https://" + devAddr, Token: tok.Secret, CAFingerprint: caFP, DeviceID: deviceID, Logger: quiet}); err != nil {
		t.Fatal(err)
	}
	cl, err := central.Open(dataDir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	sink := cl.TelemetrySink()
	if err := sink.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	rows := `{"ts":"` + now + `","metric":"cpu","value":12.5}` + "\n" + `{"ts":"` + now + `","device_id":"` + deviceID + `","metric":"mem","value":40}` + "\n"
	if err := sink.Write(ctx, "device_health", []byte(rows), 2); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Only this device's rows: agents of earlier tests in the package may still be sending
	// their health through Central. The row without a device_id was stamped with this device.
	got := exec(t, chBase, "SELECT count() FROM gencore.device_health WHERE device_id = '"+deviceID+"'")
	if strings.TrimSpace(got) != "2" {
		t.Fatalf("rows in ClickHouse: %q", got)
	}

	// A batch naming another device is refused and not retried; nothing is written.
	spoof := `{"ts":"` + now + `","device_id":"6f1c2a3e-1b2c-4d5e-8f90-0000000000dd","metric":"cpu","value":1}` + "\n"
	err = sink.Write(ctx, "device_health", []byte(spoof), 1)
	var se *telemetry.SinkError
	if !errors.As(err, &se) || se.Retryable || se.Status != 422 {
		t.Fatalf("spoofed batch: %v", err)
	}
	// Derived tables are not writable by devices.
	if err := sink.Write(ctx, "sessions", []byte(`{"a":1}`+"\n"), 1); !errors.As(err, &se) || se.Retryable || se.Status != 404 {
		t.Fatalf("derived table: %v", err)
	}
	if got := exec(t, chBase, "SELECT count() FROM gencore.device_health WHERE device_id IN ('"+deviceID+"', '6f1c2a3e-1b2c-4d5e-8f90-0000000000dd')"); strings.TrimSpace(got) != "2" {
		t.Fatalf("rows after refused batches: %q", got)
	}
}
