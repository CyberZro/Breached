-- Apply as bz_migrator in a new database owned by bz_migrator.
BEGIN;
CREATE SCHEMA desk AUTHORIZATION bz_migrator;
REVOKE ALL ON SCHEMA desk FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
GRANT USAGE ON SCHEMA desk TO bz_api, bz_worker, bz_policy;

CREATE TABLE desk.organizations (
    org_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (btrim(name) <> '')
);

CREATE TABLE desk.principals (
    principal_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer text NOT NULL CHECK (btrim(issuer) <> ''),
    subject text NOT NULL CHECK (btrim(subject) <> ''),
    active boolean NOT NULL DEFAULT true,
    UNIQUE (issuer, subject)
);

CREATE TABLE desk.memberships (
    org_id uuid NOT NULL REFERENCES desk.organizations,
    principal_id uuid NOT NULL REFERENCES desk.principals,
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (org_id, principal_id)
);

CREATE TABLE desk.assets (
    org_id uuid NOT NULL REFERENCES desk.organizations,
    asset_id uuid NOT NULL DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('domain', 'mailbox', 'alias', 'forwarding_destination', 'service')),
    display_value text NOT NULL CHECK (btrim(display_value) <> ''),
    PRIMARY KEY (org_id, asset_id)
);

CREATE TABLE desk.scope_verifications (
    org_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    verification_id uuid NOT NULL DEFAULT gen_random_uuid(),
    verified_by uuid NOT NULL,
    basis text NOT NULL CHECK (btrim(basis) <> ''),
    valid_from timestamptz(3) NOT NULL,
    expires_at timestamptz(3) NOT NULL,
    revoked_at timestamptz(3),
    PRIMARY KEY (org_id, asset_id, verification_id),
    FOREIGN KEY (org_id, asset_id) REFERENCES desk.assets,
    FOREIGN KEY (org_id, verified_by) REFERENCES desk.memberships,
    CHECK (isfinite(valid_from) AND isfinite(expires_at) AND valid_from < expires_at)
);

CREATE TABLE desk.scope_grants (
    org_id uuid NOT NULL,
    grant_id uuid NOT NULL DEFAULT gen_random_uuid(),
    principal_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    verification_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('read_case', 'view_evidence', 'act_on_case', 'export_case')),
    granted_by uuid NOT NULL,
    valid_from timestamptz(3) NOT NULL,
    expires_at timestamptz(3) NOT NULL,
    revoked_at timestamptz(3),
    PRIMARY KEY (org_id, grant_id),
    FOREIGN KEY (org_id, principal_id) REFERENCES desk.memberships,
    FOREIGN KEY (org_id, granted_by) REFERENCES desk.memberships,
    FOREIGN KEY (org_id, asset_id, verification_id) REFERENCES desk.scope_verifications,
    CHECK (isfinite(valid_from) AND isfinite(expires_at) AND valid_from < expires_at)
);
CREATE INDEX scope_grants_lookup ON desk.scope_grants (org_id, principal_id, asset_id, action)
    WHERE revoked_at IS NULL;

CREATE TABLE desk.source_connections (
    org_id uuid NOT NULL REFERENCES desk.organizations,
    connection_id uuid NOT NULL DEFAULT gen_random_uuid(),
    source_key text NOT NULL CHECK (btrim(source_key) <> ''),
    PRIMARY KEY (org_id, connection_id)
);

CREATE TABLE desk.cases (
    org_id uuid NOT NULL,
    case_id uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id uuid NOT NULL,
    version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    PRIMARY KEY (org_id, case_id),
    UNIQUE (org_id, asset_id, case_id),
    FOREIGN KEY (org_id, asset_id) REFERENCES desk.assets
);

CREATE TABLE desk.observations (
    org_id uuid NOT NULL,
    observation_id uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id uuid NOT NULL,
    connection_id uuid NOT NULL,
    source_event_key text CHECK (btrim(source_event_key) <> ''),
    assertion text NOT NULL CHECK (btrim(assertion) <> ''),
    source_time_raw text CHECK (btrim(source_time_raw) <> ''),
    event_at timestamptz(3) CHECK (isfinite(event_at)),
    time_precision text NOT NULL,
    collected_at timestamptz(3) NOT NULL CHECK (isfinite(collected_at)),
    ingested_at timestamptz(3) NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(ingested_at)),
    PRIMARY KEY (org_id, observation_id),
    UNIQUE (org_id, asset_id, observation_id),
    UNIQUE (org_id, connection_id, source_event_key),
    FOREIGN KEY (org_id, asset_id) REFERENCES desk.assets,
    FOREIGN KEY (org_id, connection_id) REFERENCES desk.source_connections,
    CHECK (time_precision <> 'second' OR date_trunc('second', event_at) = event_at),
    CHECK (
        (time_precision IN ('millisecond', 'second') AND event_at IS NOT NULL AND source_time_raw IS NOT NULL)
        OR (time_precision IN ('date', 'month', 'unknown_zone') AND event_at IS NULL AND source_time_raw IS NOT NULL)
        OR (time_precision = 'unknown' AND event_at IS NULL)
    )
);

CREATE TABLE desk.case_evidence (
    org_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    case_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    PRIMARY KEY (org_id, asset_id, case_id, observation_id),
    FOREIGN KEY (org_id, asset_id, case_id) REFERENCES desk.cases (org_id, asset_id, case_id),
    FOREIGN KEY (org_id, asset_id, observation_id) REFERENCES desk.observations (org_id, asset_id, observation_id)
);

ALTER TABLE desk.organizations ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.principals ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.memberships ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.assets ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.scope_verifications ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.scope_grants ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.source_connections ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.cases ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.observations ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE desk.case_evidence ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

-- Only a non-login policy evaluator can read the required authorization columns.
GRANT SELECT (principal_id, active) ON desk.principals TO bz_policy;
GRANT SELECT (org_id, principal_id, active) ON desk.memberships TO bz_policy;
GRANT SELECT (org_id, principal_id, asset_id, verification_id, action, revoked_at, valid_from, expires_at)
    ON desk.scope_grants TO bz_policy;
GRANT SELECT (org_id, asset_id, verification_id, revoked_at, valid_from, expires_at)
    ON desk.scope_verifications TO bz_policy;
CREATE POLICY policy_read ON desk.principals FOR SELECT TO bz_policy USING (true);
CREATE POLICY policy_read ON desk.memberships FOR SELECT TO bz_policy USING (true);
CREATE POLICY policy_read ON desk.scope_grants FOR SELECT TO bz_policy USING (true);
CREATE POLICY policy_read ON desk.scope_verifications FOR SELECT TO bz_policy USING (true);

CREATE FUNCTION desk.permitted(requested_org uuid, requested_asset uuid, requested_action text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM desk.scope_grants g
        JOIN desk.memberships m ON (m.org_id, m.principal_id) = (g.org_id, g.principal_id)
        JOIN desk.principals p ON p.principal_id = m.principal_id
        JOIN desk.scope_verifications v ON (v.org_id, v.asset_id, v.verification_id)
                                         = (g.org_id, g.asset_id, g.verification_id)
        WHERE g.org_id = requested_org AND g.asset_id = requested_asset AND g.action = requested_action
          AND g.org_id = nullif(current_setting('desk.org_id', true), '')::uuid
          AND g.principal_id = nullif(current_setting('desk.principal_id', true), '')::uuid
          AND m.active AND p.active
          AND g.revoked_at IS NULL AND g.valid_from <= statement_timestamp() AND statement_timestamp() < g.expires_at
          AND v.revoked_at IS NULL AND v.valid_from <= statement_timestamp() AND statement_timestamp() < v.expires_at
    )
$$;
REVOKE ALL ON FUNCTION desk.permitted(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION desk.permitted(uuid, uuid, text) TO bz_api, bz_worker;
GRANT CREATE ON SCHEMA desk TO bz_policy;
ALTER FUNCTION desk.permitted(uuid, uuid, text) OWNER TO bz_policy;
REVOKE CREATE ON SCHEMA desk FROM bz_policy;

CREATE POLICY visible_assets ON desk.assets FOR SELECT TO bz_api, bz_worker
    USING (desk.permitted(org_id, asset_id, 'read_case') OR desk.permitted(org_id, asset_id, 'view_evidence'));
CREATE POLICY visible_cases ON desk.cases FOR SELECT TO bz_api, bz_worker
    USING (desk.permitted(org_id, asset_id, 'read_case'));
CREATE POLICY visible_observations ON desk.observations FOR SELECT TO bz_api, bz_worker
    USING (desk.permitted(org_id, asset_id, 'view_evidence'));
CREATE POLICY visible_evidence_links ON desk.case_evidence FOR SELECT TO bz_api, bz_worker
    USING (desk.permitted(org_id, asset_id, 'read_case') AND desk.permitted(org_id, asset_id, 'view_evidence'));
GRANT SELECT ON desk.assets, desk.cases, desk.observations, desk.case_evidence TO bz_api, bz_worker;
COMMIT;
