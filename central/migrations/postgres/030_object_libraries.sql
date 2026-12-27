-- Shared object libraries (CEN-04, ADR-0161): address, service and application objects and
-- schedules kept once per tenant and used by any number of policy packages.
CREATE TABLE object_libraries (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name        text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 512),
    document    jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    revision    integer NOT NULL DEFAULT 1,
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

-- The libraries a package uses, in order. A library in use cannot be deleted.
CREATE TABLE policy_package_libraries (
    tenant_id  uuid NOT NULL,
    package_id uuid NOT NULL,
    library_id uuid NOT NULL,
    position   integer NOT NULL CHECK (position >= 0),
    PRIMARY KEY (package_id, library_id),
    UNIQUE (package_id, position),
    FOREIGN KEY (tenant_id, package_id) REFERENCES policy_packages (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, library_id) REFERENCES object_libraries (tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX policy_package_libraries_library_idx ON policy_package_libraries (library_id);

ALTER TABLE object_libraries ENABLE ROW LEVEL SECURITY;
ALTER TABLE object_libraries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON object_libraries USING (gencore_row_visible(tenant_id)) WITH CHECK (gencore_row_visible(tenant_id));
ALTER TABLE policy_package_libraries ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_package_libraries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policy_package_libraries USING (gencore_row_visible(tenant_id)) WITH CHECK (gencore_row_visible(tenant_id));
