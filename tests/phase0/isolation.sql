-- This entire file runs on ONE real unprivileged database connection. Both logins run it.
CREATE FUNCTION pg_temp.check_gate(ok boolean, label text) RETURNS text LANGUAGE plpgsql AS $$
BEGIN
    IF ok IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'failed gate: %', label;
    END IF;
    RETURN 'PASS ' || label;
END $$;
SELECT pg_backend_pid() AS original_pid \gset

SELECT pg_temp.check_gate(session_user = :'login' AND current_user = session_user, 'actual runtime login');
SELECT pg_temp.check_gate((
    SELECT count(*) = 2 AND bool_and(NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication))
    FROM pg_roles WHERE rolname IN (current_user, :'runtime_role')
), 'runtime privileges');
SELECT pg_temp.check_gate(NOT pg_has_role(current_user, 'bz_migrator', 'MEMBER')
                      AND NOT pg_has_role(current_user, 'bz_policy', 'MEMBER'), 'privileged role separation');
SELECT pg_temp.check_gate((
    SELECT count(*) >= 10 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity
                                       AND pg_get_userbyid(c.relowner) = 'bz_migrator')
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'desk' AND c.relkind = 'r'
), 'migration ownership and forced row security');
SELECT pg_temp.check_gate(row_security_active('desk.cases') AND row_security_active('desk.observations'),
                          'effective row security');
SELECT pg_temp.check_gate((
    SELECT r.rolname = 'bz_policy' AND NOT (r.rolcanlogin OR r.rolsuper OR r.rolbypassrls)
       AND p.prosecdef AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp']
       AND NOT has_schema_privilege(r.oid, 'desk', 'CREATE')
       AND NOT has_table_privilege(r.oid, 'desk.scope_grants', 'UPDATE')
       AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) acl
                       WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE')
    FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
    WHERE p.oid = 'desk.permitted(uuid,uuid,text)'::regprocedure
), 'restricted owner, search path and execute grants on policy function');
SELECT pg_temp.check_gate(NOT has_table_privilege(current_user, 'desk.scope_grants', 'SELECT')
                      AND NOT has_table_privilege(current_user, 'desk.scope_verifications', 'UPDATE')
                      AND NOT has_table_privilege(current_user, 'desk.case_evidence', 'INSERT')
                      AND NOT has_table_privilege(current_user, 'desk.observations', 'TRUNCATE')
                      AND NOT has_schema_privilege(current_user, 'desk', 'CREATE'), 'administrative boundary');
SELECT pg_temp.check_gate((SELECT count(*) = 0 FROM desk.cases)
                      AND (SELECT count(*) = 0 FROM desk.observations), 'absent context denies rows');

BEGIN;
SET LOCAL desk.org_id = :'org_a';
SELECT pg_temp.check_gate((SELECT count(*) = 0 FROM desk.assets), 'tenant alone confers no scope');
SET LOCAL desk.principal_id = :'responder_a';
SELECT pg_temp.check_gate((SELECT count(*) = 1 AND bool_and(case_id = :'case_a'::uuid) FROM desk.cases),
                          'tenant A authorized cases and counts');
SELECT pg_temp.check_gate((SELECT count(*) = 2 AND bool_and(asset_id IN (:'mailbox_a', :'comparison_a')) FROM desk.assets),
                          'explicit asset scope');
SELECT pg_temp.check_gate((SELECT count(*) = 1 AND bool_and(observation_id = :'observation_a'::uuid)
                           FROM desk.observations), 'authorized evidence');
SELECT pg_temp.check_gate((SELECT count(*) = 1 FROM desk.case_evidence)
                      AND NOT EXISTS (SELECT FROM desk.cases WHERE case_id IN (:'case_b', :'restricted_case'))
                      AND NOT EXISTS (SELECT FROM desk.observations WHERE observation_id = :'observation_b'),
                          'guessed identifiers and evidence link counts');
COMMIT;
SELECT pg_temp.check_gate((SELECT count(*) = 0 FROM desk.cases), 'context cleared after commit');

BEGIN;
SET LOCAL desk.org_id = :'org_a';
SET LOCAL desk.principal_id = :'responder_b';
SELECT pg_temp.check_gate((SELECT count(*) = 2 FROM desk.cases) AND
                          (SELECT count(*) = 1 FROM desk.observations) AND
                          (SELECT count(*) = 1 FROM desk.case_evidence), 'same-tenant case and evidence rights differ');
SELECT pg_temp.check_gate(NOT desk.permitted(:'org_a', :'mailbox_a', 'export_case')
                      AND desk.permitted(:'org_a', :'mailbox_a', 'read_case'), 'export requires a separate grant');
ROLLBACK;
SELECT pg_temp.check_gate((SELECT count(*) = 0 FROM desk.case_evidence), 'context cleared after rollback');

BEGIN;
SET LOCAL desk.org_id = :'org_b';
SET LOCAL desk.principal_id = :'responder_a';
SELECT pg_temp.check_gate((SELECT count(*) = 0 FROM desk.assets)
                      AND (SELECT count(*) = 0 FROM desk.cases), 'mismatched tenant and principal denied');
SET LOCAL desk.principal_id = :'control_responder';
SELECT pg_temp.check_gate((SELECT count(*) = 1 AND bool_and(case_id = :'case_b'::uuid) FROM desk.cases)
                      AND (SELECT count(*) = 1 AND bool_and(observation_id = :'observation_b'::uuid)
                           FROM desk.observations), 'tenant B independently scoped on reused connection');
SELECT pg_temp.check_gate(pg_backend_pid() = :original_pid, 'one connection across scope changes');
COMMIT;
