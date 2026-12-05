\ir ../fixtures/scope.sql
UPDATE desk.principals p SET display_name = actor->>'name'
FROM fixture, jsonb_array_elements(doc->'principals') actor WHERE p.principal_id=pg_temp.fid(actor->>'ref');
INSERT INTO desk.source_scopes(org_id,asset_id,connection_id,policy_version,family,intake,recheck,export_allowed)
SELECT a.org_id,a.asset_id,c.connection_id,'fixture-v1','synthetic_hostinger',true,true,true
FROM desk.assets a JOIN desk.source_connections c USING(org_id) WHERE a.kind='mailbox';
-- The control responder retains the manifest's read-only scope. Provision a separate authorized B collector.
INSERT INTO desk.scope_grants(org_id,principal_id,asset_id,verification_id,action,granted_by,valid_from,expires_at)
SELECT v.org_id,pg_temp.fid('founder_b'),v.asset_id,v.verification_id,p.action,v.verified_by,v.valid_from,v.expires_at
FROM desk.scope_verifications v CROSS JOIN (VALUES ('read_case'),('view_evidence'),('act_on_case')) p(action)
WHERE v.asset_id=pg_temp.fid('mailbox_b');
-- A second, explicitly approved test surface exercises manual import identities.
WITH manual AS (
 INSERT INTO desk.source_connections(org_id,source_key) VALUES(pg_temp.fid('org_b'),'manual_reviewed') RETURNING org_id,connection_id
)
INSERT INTO desk.source_scopes(org_id,asset_id,connection_id,policy_version,family,intake,recheck,export_allowed)
SELECT org_id,pg_temp.fid('mailbox_b'),connection_id,'manual-v1','manual_reviewed',true,true,false FROM manual;
