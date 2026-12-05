BEGIN;
ALTER TABLE desk.principals ADD COLUMN display_name text;
ALTER TABLE desk.cases
  ADD COLUMN workflow_ready boolean NOT NULL DEFAULT false,
  ADD COLUMN state text NOT NULL DEFAULT 'triage' CHECK (state IN ('triage','investigating','impact_review')),
  ADD COLUMN rule_authorization text NOT NULL DEFAULT 'unknown' CHECK (rule_authorization IN ('unknown','owner_reports_unauthorized')),
  ADD COLUMN mitigation text NOT NULL DEFAULT 'unverified' CHECK (mitigation IN ('unverified','reported_pending_verification','verified_absent_on_checked_surface')),
  ADD COLUMN accepted_owner uuid, ADD COLUMN offered_to uuid,
  ADD COLUMN reopened boolean NOT NULL DEFAULT false, ADD COLUMN needs_recheck boolean NOT NULL DEFAULT false,
  ADD COLUMN reported_at timestamptz(3), ADD COLUMN verified_at timestamptz(3),
  ADD COLUMN updated_at timestamptz(3) NOT NULL DEFAULT statement_timestamp(),
  ADD FOREIGN KEY (org_id,accepted_owner) REFERENCES desk.memberships,
  ADD FOREIGN KEY (org_id,offered_to) REFERENCES desk.memberships;
ALTER TABLE desk.observations ADD COLUMN details jsonb NOT NULL DEFAULT '{}', ADD COLUMN policy_version text;

CREATE TABLE desk.source_scopes (
  org_id uuid NOT NULL, asset_id uuid NOT NULL, connection_id uuid NOT NULL, policy_version text NOT NULL,
  family text NOT NULL CHECK (family IN ('synthetic_hostinger','manual_reviewed')),
  intake boolean NOT NULL DEFAULT false, recheck boolean NOT NULL DEFAULT false, export_allowed boolean NOT NULL DEFAULT false,
  PRIMARY KEY (org_id,asset_id,connection_id,policy_version),
  FOREIGN KEY (org_id,asset_id) REFERENCES desk.assets,
  FOREIGN KEY (org_id,connection_id) REFERENCES desk.source_connections
);
ALTER TABLE desk.observations ADD FOREIGN KEY (org_id,asset_id,connection_id,policy_version) REFERENCES desk.source_scopes;
CREATE TABLE desk.case_rules (
  org_id uuid NOT NULL, asset_id uuid NOT NULL, case_id uuid NOT NULL,
  destination text NOT NULL, connection_id uuid NOT NULL, policy_version text NOT NULL,
  PRIMARY KEY (org_id,case_id), UNIQUE (org_id,asset_id,destination),
  FOREIGN KEY (org_id,asset_id,case_id) REFERENCES desk.cases (org_id,asset_id,case_id),
  FOREIGN KEY (org_id,asset_id,connection_id,policy_version) REFERENCES desk.source_scopes
);
CREATE TABLE desk.occurrences (
  org_id uuid NOT NULL, asset_id uuid NOT NULL, case_id uuid NOT NULL, occurrence_id uuid NOT NULL DEFAULT gen_random_uuid(),
  creation_id uuid NOT NULL, opened_at timestamptz(3) NOT NULL, closed_at timestamptz(3),
  PRIMARY KEY(org_id,occurrence_id), UNIQUE(org_id,creation_id),
  FOREIGN KEY(org_id,asset_id,case_id,creation_id) REFERENCES desk.case_evidence,
  CHECK(closed_at IS NULL OR closed_at >= opened_at)
);
CREATE UNIQUE INDEX one_open_occurrence ON desk.occurrences(org_id,case_id) WHERE closed_at IS NULL;
CREATE TABLE desk.case_events (
  org_id uuid NOT NULL, asset_id uuid NOT NULL, case_id uuid NOT NULL,
  version bigint NOT NULL, kind text NOT NULL, principal_id uuid NOT NULL,
  happened_at timestamptz(3) NOT NULL, recorded_at timestamptz(3) NOT NULL DEFAULT statement_timestamp(),
  details jsonb NOT NULL DEFAULT '{}', PRIMARY KEY(org_id,case_id,version),
  FOREIGN KEY(org_id,asset_id,case_id) REFERENCES desk.cases(org_id,asset_id,case_id),
  FOREIGN KEY(org_id,principal_id) REFERENCES desk.memberships
);
CREATE TABLE desk.verifications (
  org_id uuid NOT NULL, asset_id uuid NOT NULL, case_id uuid NOT NULL, version bigint NOT NULL,
  checked_asset uuid NOT NULL, verifier uuid NOT NULL, outcome text NOT NULL CHECK(outcome IN ('absent','present','indeterminate','unsupported')),
  reason text NOT NULL, evidence jsonb NOT NULL,
  PRIMARY KEY(org_id,case_id,version), FOREIGN KEY(org_id,case_id,version) REFERENCES desk.case_events,
  FOREIGN KEY(org_id,asset_id,case_id) REFERENCES desk.cases(org_id,asset_id,case_id),
  FOREIGN KEY(org_id,checked_asset) REFERENCES desk.assets, FOREIGN KEY(org_id,verifier) REFERENCES desk.memberships
);
CREATE TABLE desk.observation_revisions (
  org_id uuid NOT NULL, asset_id uuid NOT NULL, observation_id uuid NOT NULL, revision_id uuid NOT NULL DEFAULT gen_random_uuid(),
  proposed jsonb NOT NULL, recorded_at timestamptz(3) NOT NULL DEFAULT statement_timestamp(),
  PRIMARY KEY(org_id,revision_id), FOREIGN KEY(org_id,asset_id,observation_id) REFERENCES desk.observations(org_id,asset_id,observation_id)
);
CREATE TABLE desk.export_jobs (
  org_id uuid NOT NULL, asset_id uuid NOT NULL, case_id uuid NOT NULL, export_id uuid NOT NULL DEFAULT gen_random_uuid(),
  requester uuid NOT NULL, request_key uuid NOT NULL, format text NOT NULL CHECK(format IN ('technical','executive')),
  connection_id uuid NOT NULL, policy_version text NOT NULL,
  status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','ready','denied','review')),
  generation bigint NOT NULL DEFAULT 0, lease_until timestamptz(3), created_at timestamptz(3) NOT NULL DEFAULT statement_timestamp(),
  expires_at timestamptz(3) NOT NULL DEFAULT (statement_timestamp()+interval '30 minutes'),
  snapshot jsonb NOT NULL, artifact jsonb,
  PRIMARY KEY(org_id,export_id), UNIQUE(org_id,requester,request_key),
  FOREIGN KEY(org_id,asset_id,case_id) REFERENCES desk.cases(org_id,asset_id,case_id),
  FOREIGN KEY(org_id,requester) REFERENCES desk.memberships,
  FOREIGN KEY(org_id,asset_id,connection_id,policy_version) REFERENCES desk.source_scopes,
  CHECK((status='ready') = (artifact IS NOT NULL))
);
CREATE INDEX export_dispatch ON desk.export_jobs(status,created_at) WHERE status IN ('queued','running');

GRANT SELECT(issuer,subject,display_name) ON desk.principals TO bz_policy;
CREATE FUNCTION desk.resolve_operator(iss text, sub text, org uuid)
RETURNS TABLE(org_id uuid, principal_id uuid, label text) LANGUAGE sql STABLE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
 SELECT m.org_id,p.principal_id,coalesce(p.display_name,p.subject)
 FROM desk.principals p JOIN desk.memberships m USING(principal_id)
 WHERE p.active AND m.active AND p.issuer=iss AND p.subject=sub AND (org IS NULL OR m.org_id=org)
 LIMIT 2
$$;
CREATE FUNCTION desk.responders(org uuid, asset uuid)
RETURNS TABLE(principal_id uuid,label text) LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT p.principal_id,coalesce(p.display_name,p.subject)
 FROM desk.scope_grants g JOIN desk.principals p USING(principal_id)
 JOIN desk.memberships m USING(org_id,principal_id)
 JOIN desk.scope_verifications v USING(org_id,asset_id,verification_id)
 WHERE desk.permitted(org,asset,'read_case') AND g.org_id=org AND g.asset_id=asset AND g.action IN ('read_case','view_evidence','act_on_case')
 AND p.active AND m.active AND g.revoked_at IS NULL AND v.revoked_at IS NULL
 AND g.valid_from<=statement_timestamp() AND g.expires_at>statement_timestamp()
 AND v.valid_from<=statement_timestamp() AND v.expires_at>statement_timestamp()
 GROUP BY p.principal_id,p.display_name,p.subject HAVING count(DISTINCT g.action)=3
$$;

ALTER TABLE desk.source_scopes ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY source_read ON desk.source_scopes FOR SELECT TO bz_api,bz_worker
USING (desk.permitted(org_id,asset_id,'view_evidence'));
GRANT SELECT ON desk.source_scopes TO bz_api,bz_worker;
CREATE FUNCTION desk.can_record(org uuid, asset uuid) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
 SELECT desk.permitted(org,asset,'read_case') AND desk.permitted(org,asset,'view_evidence') AND desk.permitted(org,asset,'act_on_case')
$$;
GRANT EXECUTE ON FUNCTION desk.can_record(uuid,uuid) TO bz_api;

CREATE POLICY open_case ON desk.cases FOR INSERT TO bz_api WITH CHECK(desk.can_record(org_id,asset_id));
CREATE POLICY change_case ON desk.cases FOR UPDATE TO bz_api USING(desk.can_record(org_id,asset_id)) WITH CHECK(desk.can_record(org_id,asset_id));
CREATE POLICY append_observation ON desk.observations FOR INSERT TO bz_api WITH CHECK(desk.can_record(org_id,asset_id));
CREATE POLICY attach_evidence ON desk.case_evidence FOR INSERT TO bz_api WITH CHECK(desk.can_record(org_id,asset_id));
GRANT INSERT ON desk.cases,desk.observations,desk.case_evidence TO bz_api;
GRANT UPDATE(version,state,rule_authorization,mitigation,accepted_owner,offered_to,reopened,needs_recheck,reported_at,verified_at,updated_at) ON desk.cases TO bz_api;

DO $$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['case_rules','occurrences','case_events','verifications','observation_revisions'] LOOP
   EXECUTE format('ALTER TABLE desk.%I ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY',rel);
   EXECUTE format('CREATE POLICY scoped_read ON desk.%I FOR SELECT TO bz_api,bz_worker USING (desk.permitted(org_id,asset_id,''read_case'') AND desk.permitted(org_id,asset_id,''view_evidence''))',rel);
   EXECUTE format('CREATE POLICY scoped_insert ON desk.%I FOR INSERT TO bz_api WITH CHECK (desk.can_record(org_id,asset_id))',rel);
   EXECUTE format('GRANT SELECT ON desk.%I TO bz_api,bz_worker',rel);
   EXECUTE format('GRANT INSERT ON desk.%I TO bz_api',rel);
 END LOOP;
END $$;
-- A wrong-mailbox check may be retained, but its raw details require access to BOTH scopes.
CREATE POLICY checked_asset_read ON desk.verifications AS RESTRICTIVE FOR SELECT TO bz_api,bz_worker
 USING(desk.permitted(org_id,checked_asset,'view_evidence'));
CREATE POLICY checked_asset_write ON desk.verifications AS RESTRICTIVE FOR INSERT TO bz_api
 WITH CHECK(desk.permitted(org_id,checked_asset,'act_on_case') AND desk.permitted(org_id,checked_asset,'view_evidence'));
CREATE POLICY close_occurrence ON desk.occurrences FOR UPDATE TO bz_api USING(desk.can_record(org_id,asset_id)) WITH CHECK(desk.can_record(org_id,asset_id));
GRANT UPDATE(closed_at) ON desk.occurrences TO bz_api;

ALTER TABLE desk.export_jobs ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE FUNCTION desk.can_export(org uuid, asset uuid, actor uuid, conn uuid, policy text) RETURNS boolean LANGUAGE sql STABLE
SET search_path=pg_catalog,pg_temp AS $$
 SELECT actor=nullif(current_setting('desk.principal_id',true),'')::uuid
 AND desk.permitted(org,asset,'read_case') AND desk.permitted(org,asset,'view_evidence') AND desk.permitted(org,asset,'export_case')
 AND EXISTS(SELECT 1 FROM desk.source_scopes s WHERE (s.org_id,s.asset_id,s.connection_id,s.policy_version)=(org,asset,conn,policy) AND s.export_allowed)
$$;
GRANT EXECUTE ON FUNCTION desk.can_export(uuid,uuid,uuid,uuid,text) TO bz_api,bz_worker;
CREATE POLICY read_export ON desk.export_jobs FOR SELECT TO bz_api,bz_worker USING(expires_at>statement_timestamp() AND desk.can_export(org_id,asset_id,requester,connection_id,policy_version));
CREATE POLICY queue_export ON desk.export_jobs FOR INSERT TO bz_api WITH CHECK(desk.can_export(org_id,asset_id,requester,connection_id,policy_version));
CREATE POLICY render_export ON desk.export_jobs FOR UPDATE TO bz_worker USING(expires_at>statement_timestamp() AND desk.can_export(org_id,asset_id,requester,connection_id,policy_version)) WITH CHECK(desk.can_export(org_id,asset_id,requester,connection_id,policy_version));
GRANT SELECT ON desk.export_jobs TO bz_api,bz_worker;
GRANT INSERT(org_id,asset_id,case_id,requester,request_key,format,connection_id,policy_version,snapshot) ON desk.export_jobs TO bz_api;
GRANT UPDATE(status,artifact) ON desk.export_jobs TO bz_worker;

-- The dispatcher can lease metadata across tenants. It cannot read a snapshot or rendered artifact.
GRANT SELECT(org_id,export_id,requester,status,generation,lease_until,created_at,expires_at) ON desk.export_jobs TO bz_policy;
GRANT UPDATE(status,generation,lease_until) ON desk.export_jobs TO bz_policy;
CREATE POLICY dispatch_read ON desk.export_jobs FOR SELECT TO bz_policy USING(true);
CREATE POLICY dispatch_update ON desk.export_jobs FOR UPDATE TO bz_policy USING(true) WITH CHECK(true);
CREATE FUNCTION desk.claim_export() RETURNS TABLE(org uuid,actor uuid,job uuid,lease bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 UPDATE desk.export_jobs SET status='review' WHERE status IN ('queued','running') AND
 (expires_at<=statement_timestamp() OR (generation>=4 AND lease_until<=statement_timestamp()));
 RETURN QUERY WITH candidate AS (
   SELECT j.org_id,j.export_id FROM desk.export_jobs j WHERE j.expires_at>statement_timestamp() AND j.generation<4 AND
   (j.status='queued' OR (j.status='running' AND j.lease_until<=statement_timestamp()))
   ORDER BY j.created_at,j.export_id LIMIT 1 FOR UPDATE SKIP LOCKED)
 UPDATE desk.export_jobs j SET status='running',generation=j.generation+1,lease_until=statement_timestamp()+interval '30 seconds'
 FROM candidate c WHERE (j.org_id,j.export_id)=(c.org_id,c.export_id) RETURNING j.org_id,j.requester,j.export_id,j.generation;
END $$;
CREATE FUNCTION desk.deny_export(org uuid, job uuid, lease bigint) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 UPDATE desk.export_jobs SET status='denied' WHERE org_id=org AND export_id=job AND generation=lease AND status='running' AND lease_until>statement_timestamp()
$$;
GRANT EXECUTE ON FUNCTION desk.resolve_operator(text,text,uuid),desk.responders(uuid,uuid) TO bz_api;
CREATE FUNCTION desk.utc(value timestamptz) RETURNS text LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
 SELECT to_char(value AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
$$;
GRANT EXECUTE ON FUNCTION desk.utc(timestamptz) TO bz_api,bz_worker;
GRANT EXECUTE ON FUNCTION desk.claim_export(),desk.deny_export(uuid,uuid,bigint) TO bz_worker;
GRANT CREATE ON SCHEMA desk TO bz_policy;
ALTER FUNCTION desk.resolve_operator(text,text,uuid) OWNER TO bz_policy;
ALTER FUNCTION desk.responders(uuid,uuid) OWNER TO bz_policy;
ALTER FUNCTION desk.claim_export() OWNER TO bz_policy;
ALTER FUNCTION desk.deny_export(uuid,uuid,bigint) OWNER TO bz_policy;
REVOKE CREATE ON SCHEMA desk FROM bz_policy;
COMMIT;
