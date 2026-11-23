-- ADR-0023: the appliance's local override, as last reported by a heartbeat (NULL = off).
ALTER TABLE devices ADD COLUMN local_override jsonb
    CHECK (local_override IS NULL OR jsonb_typeof(local_override) = 'object');
