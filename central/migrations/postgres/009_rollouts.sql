-- Staged rollouts of TUF targets (CEN-05, ADR-0022 §5).

CREATE TABLE rollouts (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name                text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    target              text NOT NULL CHECK (length(target) BETWEEN 3 AND 220),
    class               text NOT NULL CHECK (class IN ('os', 'rulesets', 'feeds', 'geoip')),
    version             text NOT NULL,
    group_id            uuid REFERENCES device_groups(id) ON DELETE CASCADE,
    -- [{"percent": 5, "soak_minutes": 60}, ...], percentages strictly increasing, last = 100
    stages              jsonb NOT NULL CHECK (jsonb_typeof(stages) = 'array'),
    max_failures        integer NOT NULL DEFAULT 0 CHECK (max_failures >= 0),
    max_failure_percent integer NOT NULL DEFAULT 0 CHECK (max_failure_percent BETWEEN 0 AND 100),
    -- {"days": [1,2,3], "start": "02:00", "duration_minutes": 180, "time_zone": "Europe/Berlin"} or NULL
    maintenance_window  jsonb CHECK (maintenance_window IS NULL OR jsonb_typeof(maintenance_window) = 'object'),
    allow_downgrade     boolean NOT NULL DEFAULT false,
    reboot              boolean NOT NULL DEFAULT true,
    status              text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'paused', 'completed', 'cancelled')),
    stage               integer NOT NULL DEFAULT 0 CHECK (stage >= 0),
    stage_started_at    timestamptz NOT NULL DEFAULT now(),
    status_reason       text NOT NULL DEFAULT '',
    created_by          text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
-- One active rollout per artefact class, so a device never gets two competing offers.
CREATE UNIQUE INDEX rollouts_one_active_per_class ON rollouts (class) WHERE status IN ('running', 'paused');

-- Last status each device reported for a rollout.
CREATE TABLE rollout_devices (
    rollout_id     uuid NOT NULL REFERENCES rollouts(id) ON DELETE CASCADE,
    device_id      uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    state          text NOT NULL CHECK (state IN ('downloading', 'installing', 'installed', 'failed', 'rejected')),
    detail         text NOT NULL DEFAULT '' CHECK (length(detail) <= 1024),
    version        text NOT NULL DEFAULT '',
    reboot_pending boolean NOT NULL DEFAULT false,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rollout_id, device_id)
);

-- Installed versions per class, from heartbeats (fleet view).
ALTER TABLE devices ADD COLUMN installed jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(installed) = 'object');
