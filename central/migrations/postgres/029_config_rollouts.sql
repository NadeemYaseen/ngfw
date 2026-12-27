-- Staged configuration rollouts to a device group (CEN-04, ADR-0160): the group's devices get
-- the deploy stage by stage (a stable share of the devices per stage), each stage waits until
-- its devices applied or failed and then soaks, and too many failures pause the rollout.

CREATE TABLE config_rollouts (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    group_id            uuid NOT NULL,
    name                text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    message             text NOT NULL CHECK (length(message) BETWEEN 1 AND 512),
    -- [{"percent": 10, "soak_minutes": 30}, ...], percentages strictly increasing, last = 100
    stages              jsonb NOT NULL CHECK (jsonb_typeof(stages) = 'array'),
    max_failures        integer NOT NULL DEFAULT 0 CHECK (max_failures >= 0),
    max_failure_percent integer NOT NULL DEFAULT 0 CHECK (max_failure_percent BETWEEN 0 AND 100),
    maintenance_window  jsonb CHECK (maintenance_window IS NULL OR jsonb_typeof(maintenance_window) = 'object'),
    status              text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'paused', 'completed', 'cancelled')),
    stage               integer NOT NULL DEFAULT 0 CHECK (stage >= 0),
    stage_started_at    timestamptz NOT NULL DEFAULT now(),
    status_reason       text NOT NULL DEFAULT '' CHECK (length(status_reason) <= 512),
    created_by          text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE CASCADE
);
-- One active rollout per group: a device never gets two competing deploys.
CREATE UNIQUE INDEX config_rollouts_one_active_per_group ON config_rollouts (group_id) WHERE status IN ('running', 'paused');
CREATE INDEX config_rollouts_tenant_idx ON config_rollouts (tenant_id, created_at DESC);

-- The version each device got from a rollout ('deployed'), or why it got none ('invalid': its
-- configuration did not compile or validate). Whether it applied is read from the device.
CREATE TABLE config_rollout_devices (
    rollout_id  uuid NOT NULL REFERENCES config_rollouts(id) ON DELETE CASCADE,
    device_id   uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    stage       integer NOT NULL CHECK (stage >= 0),
    version     integer NOT NULL DEFAULT 0 CHECK (version >= 0),
    state       text NOT NULL CHECK (state IN ('deployed', 'invalid')),
    detail      text NOT NULL DEFAULT '' CHECK (length(detail) <= 1024),
    deployed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rollout_id, device_id)
);

ALTER TABLE config_rollouts ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_rollouts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON config_rollouts USING (gencore_row_visible(tenant_id)) WITH CHECK (gencore_row_visible(tenant_id));
ALTER TABLE config_rollout_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_rollout_devices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON config_rollout_devices USING (device_id IN (SELECT id FROM devices)) WITH CHECK (device_id IN (SELECT id FROM devices));
