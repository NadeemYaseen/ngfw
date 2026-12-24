-- HA pair state as the device last reported it (AGT-10, ADR-0122): role, state, peer, sync.
-- NULL: standalone, or an agent that predates HA reporting.
ALTER TABLE devices ADD COLUMN ha jsonb
    CHECK (ha IS NULL OR jsonb_typeof(ha) = 'object');
