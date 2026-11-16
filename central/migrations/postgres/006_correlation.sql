-- Correlation in Central for devices that send telemetry through the ingest gateway
-- (CEN-06 step 2, ADR-0020 §5).

ALTER TABLE devices ADD COLUMN telemetry_at timestamptz;  -- last batch through the gateway (throttled)

CREATE TABLE correlation_state (
    device_id  uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    watermark  timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
