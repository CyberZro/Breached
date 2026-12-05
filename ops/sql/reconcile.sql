-- Launched only by tools/recovery.py against the reviewed, isolated target.
BEGIN;
SELECT pg_advisory_xact_lock(279611950, 2);
DO $reconcile$
DECLARE
    entry jsonb;
    target_org uuid;
    target_case uuid;
BEGIN
    IF pg_is_in_recovery() OR EXISTS (
        SELECT 1 FROM pg_roles WHERE rolcanlogin AND NOT rolsuper AND
        (pg_has_role(oid, 'bz_api', 'MEMBER') OR pg_has_role(oid, 'bz_worker', 'MEMBER'))
    ) THEN
        RAISE EXCEPTION 'promote the isolated recovery target and disable all application logins before reconciliation';
    END IF;

    -- Old versions and previously issued artifacts cannot be reissued after recovery.
    DELETE FROM desk.export_jobs;

    FOR entry IN SELECT value FROM jsonb_array_elements($ledger$LEDGER_JSON$ledger$) LOOP
        target_org := (entry->>'org')::uuid;
        CASE entry->>'kind'
        WHEN 'offboard' THEN
            UPDATE desk.principals SET active=false WHERE principal_id=(entry->>'principal')::uuid;
        WHEN 'revoke_membership' THEN
            UPDATE desk.memberships SET active=false
                WHERE org_id=target_org AND principal_id=(entry->>'principal')::uuid;
        WHEN 'revoke_grant' THEN
            UPDATE desk.scope_grants SET revoked_at=coalesce(revoked_at,statement_timestamp())
                WHERE org_id=target_org AND grant_id=(entry->>'grant')::uuid;
        WHEN 'revoke_verification' THEN
            UPDATE desk.scope_verifications SET revoked_at=coalesce(revoked_at,statement_timestamp())
                WHERE org_id=target_org AND asset_id=(entry->>'asset')::uuid
                  AND verification_id=(entry->>'verification')::uuid;
        WHEN 'erase_case' THEN
            target_case := (entry->>'case')::uuid;
            CREATE TEMP TABLE IF NOT EXISTS recovery_observations (id uuid PRIMARY KEY) ON COMMIT DROP;
            TRUNCATE recovery_observations;
            INSERT INTO recovery_observations
                SELECT observation_id FROM desk.case_evidence WHERE org_id=target_org AND case_id=target_case;
            DELETE FROM desk.verifications WHERE org_id=target_org AND case_id=target_case;
            DELETE FROM desk.case_events WHERE org_id=target_org AND case_id=target_case;
            DELETE FROM desk.occurrences WHERE org_id=target_org AND case_id=target_case;
            DELETE FROM desk.case_rules WHERE org_id=target_org AND case_id=target_case;
            DELETE FROM desk.case_evidence WHERE org_id=target_org AND case_id=target_case;
            DELETE FROM desk.cases WHERE org_id=target_org AND case_id=target_case;
            DELETE FROM recovery_observations WHERE EXISTS (
                SELECT 1 FROM desk.case_evidence WHERE org_id=target_org AND observation_id=id
            );
            DELETE FROM desk.observation_revisions WHERE org_id=target_org AND observation_id IN (SELECT id FROM recovery_observations);
            DELETE FROM desk.observations WHERE org_id=target_org AND observation_id IN (SELECT id FROM recovery_observations);
        END CASE;
    END LOOP;
END
$reconcile$;
COMMIT;
