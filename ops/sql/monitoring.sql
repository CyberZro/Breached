-- Install as cluster administrator in the dedicated application database.
-- Create a separate LOGIN and grant bz_monitor; never reuse the runtime logins.
BEGIN;
CREATE ROLE bz_monitor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA desk TO bz_monitor;
GRANT SELECT(collected_at) ON desk.observations TO bz_policy;
GRANT SELECT(outcome) ON desk.verifications TO bz_policy;
CREATE POLICY monitor_observations ON desk.observations FOR SELECT TO bz_policy USING (true);
CREATE POLICY monitor_verifications ON desk.verifications FOR SELECT TO bz_policy USING (true);
CREATE FUNCTION desk.operational_metrics()
RETURNS TABLE (metric text, value double precision)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT 'oldest_export_queue_seconds', coalesce(extract(epoch FROM statement_timestamp()-min(created_at)),0)::double precision
    FROM desk.export_jobs WHERE status='queued'
    UNION ALL SELECT 'export_jobs_denied', count(*)::double precision FROM desk.export_jobs WHERE status='denied'
    UNION ALL SELECT 'export_jobs_in_review', count(*)::double precision FROM desk.export_jobs WHERE status='review'
    UNION ALL SELECT 'failed_verifications', count(*)::double precision FROM desk.verifications WHERE outcome IN ('indeterminate','unsupported')
    UNION ALL SELECT 'latest_observation_age_seconds', extract(epoch FROM statement_timestamp()-max(collected_at))::double precision
    FROM desk.observations HAVING count(*)>0
$$;
REVOKE ALL ON FUNCTION desk.operational_metrics() FROM PUBLIC;
GRANT CREATE ON SCHEMA desk TO bz_policy;
ALTER FUNCTION desk.operational_metrics() OWNER TO bz_policy;
REVOKE CREATE ON SCHEMA desk FROM bz_policy;
GRANT EXECUTE ON FUNCTION desk.operational_metrics() TO bz_monitor;
COMMIT;
