-- Device wake notifications (AGT-07, ADR-0157). A change to what a device should fetch notifies
-- channel gencore_device_wake with the device's id, or '*' when it may concern every device.
-- Every Central replica listens and wakes the agents whose long-poll it holds, so a deploy made
-- on one replica reaches a device connected to another, whatever code path made the change.

CREATE FUNCTION gencore_wake_device() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('gencore_device_wake', NEW.id::text);
    RETURN NULL;
END $$;

CREATE FUNCTION gencore_wake_assigned() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM pg_notify('gencore_device_wake', OLD.device_id::text);
    ELSE
        PERFORM pg_notify('gencore_device_wake', NEW.device_id::text);
    END IF;
    RETURN NULL;
END $$;

CREATE FUNCTION gencore_wake_all() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('gencore_device_wake', '*');
    RETURN NULL;
END $$;

-- A new desired configuration (deploys to a device or a group bump desired_version).
CREATE TRIGGER devices_wake AFTER UPDATE OF desired_version ON devices
    FOR EACH ROW WHEN (OLD.desired_version IS DISTINCT FROM NEW.desired_version)
    EXECUTE FUNCTION gencore_wake_device();

-- A licence assigned, moved or removed.
CREATE TRIGGER license_assignments_wake AFTER INSERT OR UPDATE OR DELETE ON license_assignments
    FOR EACH ROW EXECUTE FUNCTION gencore_wake_assigned();

-- A licence file replaced, a Central secret changed, a rollout started, advanced, paused or
-- ended: the devices concerned are not cheap to find here, and a woken device that has nothing
-- new only sends a heartbeat early.
CREATE TRIGGER licenses_wake AFTER UPDATE ON licenses
    FOR EACH STATEMENT EXECUTE FUNCTION gencore_wake_all();
CREATE TRIGGER central_secrets_wake AFTER INSERT OR UPDATE OR DELETE ON central_secrets
    FOR EACH STATEMENT EXECUTE FUNCTION gencore_wake_all();
CREATE TRIGGER rollouts_wake AFTER INSERT OR UPDATE OF status, stage ON rollouts
    FOR EACH STATEMENT EXECUTE FUNCTION gencore_wake_all();
