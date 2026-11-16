-- Device enrolment and identity (CEN-02, ADR-0015).

ALTER TABLE enrollment_tokens ADD COLUMN auto_approve boolean NOT NULL DEFAULT false;

ALTER TABLE devices
    ADD COLUMN hostname         text NOT NULL DEFAULT '',
    ADD COLUMN pending_csr      text,                 -- set while awaiting approval
    ADD COLUMN cert_pem         text,
    ADD COLUMN cert_serial      text UNIQUE,          -- current certificate (hex serial)
    ADD COLUMN prev_cert_serial text,                 -- accepted until the current one is first used
    ADD COLUMN cert_not_after   timestamptz,
    ADD COLUMN enrolled_at      timestamptz,
    ADD COLUMN enrolled_via     uuid REFERENCES enrollment_tokens(id) ON DELETE SET NULL,
    ADD COLUMN health           jsonb NOT NULL DEFAULT '{}'::jsonb;

-- Issuance history; kept when a device is deleted.
CREATE TABLE device_certificates (
    serial     text PRIMARY KEY,
    device_id  uuid NOT NULL,
    reason     text NOT NULL CHECK (reason IN ('enroll', 'approve', 'renew')),
    not_after  timestamptz NOT NULL,
    issued_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX device_certificates_device_idx ON device_certificates (device_id);
