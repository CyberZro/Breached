\ir ../fixtures/scope.sql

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
