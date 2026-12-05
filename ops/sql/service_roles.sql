-- Run as the DBA in the dedicated application database after the bootstrap and schemas.
BEGIN;
CREATE ROLE desk_api LOGIN INHERIT;
CREATE ROLE desk_worker LOGIN INHERIT;
CREATE ROLE desk_backup LOGIN REPLICATION;
CREATE ROLE desk_monitor LOGIN INHERIT;
GRANT bz_api TO desk_api;
GRANT bz_worker TO desk_worker;
GRANT bz_monitor TO desk_monitor;
REVOKE CONNECT ON DATABASE breach_desk FROM PUBLIC;
GRANT CONNECT ON DATABASE breach_desk TO desk_api,desk_worker,desk_backup,desk_monitor;
COMMIT;
