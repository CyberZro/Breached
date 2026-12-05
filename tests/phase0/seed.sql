-- Executed only by the bootstrap login inside the disposable cluster.
CREATE TEMP TABLE fixture AS SELECT :'fixture'::jsonb AS doc;
CREATE FUNCTION pg_temp.fid(ref text) RETURNS uuid LANGUAGE sql STABLE
AS $$ SELECT (doc->'ids'->>ref)::uuid FROM pg_temp.fixture $$;

INSERT INTO desk.organizations (org_id, name)
SELECT pg_temp.fid(ref), ref FROM fixture, jsonb_array_elements_text(doc->'organizations') AS org(ref);

INSERT INTO desk.principals (principal_id, issuer, subject)
SELECT pg_temp.fid(p->>'ref'), 'https://issuer.example.test', p->>'ref'
FROM fixture, jsonb_array_elements(doc->'principals') AS principals(p);

INSERT INTO desk.memberships (org_id, principal_id)
SELECT pg_temp.fid(p->>'organization'), pg_temp.fid(p->>'ref')
FROM fixture, jsonb_array_elements(doc->'principals') AS principals(p);

INSERT INTO desk.assets (org_id, asset_id, kind, display_value)
SELECT pg_temp.fid(a->>'organization'), pg_temp.fid(a->>'ref'), a->>'kind', a->>'value'
FROM fixture, jsonb_array_elements(doc->'assets') AS assets(a);

INSERT INTO desk.scope_verifications
    (org_id, asset_id, verified_by, basis, valid_from, expires_at)
SELECT org_id, asset_id,
       CASE org_id WHEN pg_temp.fid('org_a') THEN pg_temp.fid('founder_a') ELSE pg_temp.fid('founder_b') END,
       'synthetic_scope_attestation', statement_timestamp() - interval '1 day', statement_timestamp() + interval '1 day'
FROM desk.assets;

INSERT INTO desk.scope_grants
    (org_id, principal_id, asset_id, verification_id, action, granted_by, valid_from, expires_at)
SELECT v.org_id, pg_temp.fid(g->>'principal'), v.asset_id, v.verification_id, actions.action,
       v.verified_by, v.valid_from, v.expires_at
FROM fixture
CROSS JOIN LATERAL jsonb_array_elements(doc->'grants') AS grants(g)
CROSS JOIN LATERAL jsonb_array_elements_text(g->'actions') AS actions(action)
JOIN desk.scope_verifications v ON v.asset_id = pg_temp.fid(g->>'asset');

INSERT INTO desk.source_connections (org_id, connection_id, source_key)
VALUES (pg_temp.fid('org_a'), pg_temp.fid('connection_a'), 'synthetic_hostinger'),
       (pg_temp.fid('org_b'), pg_temp.fid('connection_b'), 'synthetic_hostinger');

INSERT INTO desk.cases (org_id, asset_id, case_id)
VALUES (pg_temp.fid('org_a'), pg_temp.fid('mailbox_a'), pg_temp.fid('case_a')),
       (pg_temp.fid('org_a'), pg_temp.fid('restricted_a'), pg_temp.fid('restricted_case')),
       (pg_temp.fid('org_b'), pg_temp.fid('mailbox_b'), pg_temp.fid('case_b'));

-- The SQL suite preloads three visibility controls. It does not simulate case transitions.
WITH controls(org, asset, observation, connection, use_fixture_key) AS (VALUES
    ('org_a','mailbox_a','observation_a','connection_a',true),
    ('org_a','restricted_a','restricted_observation','connection_a',false),
    ('org_b','mailbox_b','observation_b','connection_b',true)
), event AS (
    SELECT step->'input' AS body FROM fixture, jsonb_array_elements(doc->'steps') AS steps(step)
    WHERE step->>'name' = 'intake'
)
INSERT INTO desk.observations (org_id, asset_id, observation_id, connection_id, source_event_key,
                               assertion, source_time_raw, event_at, time_precision, collected_at, ingested_at)
SELECT pg_temp.fid(org), pg_temp.fid(asset), pg_temp.fid(observation), pg_temp.fid(connection),
       CASE WHEN use_fixture_key THEN body->>'event_key' ELSE 'private-control-001' END,
       'forwarder_created', body->>'event_at', (body->>'event_at')::timestamptz, 'millisecond',
       (body->>'observed_at')::timestamptz, (body->>'ingested_at')::timestamptz
FROM controls CROSS JOIN event;

INSERT INTO desk.case_evidence (org_id, asset_id, case_id, observation_id)
SELECT c.org_id, c.asset_id, c.case_id, o.observation_id
FROM desk.cases c JOIN desk.observations o USING (org_id, asset_id);
