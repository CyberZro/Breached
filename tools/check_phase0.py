"""Run the Phase 0 gate using a new local PostgreSQL cluster and synthetic data."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests/phase0"
FIXTURE = ROOT / "eval/fixtures/hostinger-forwarder/BZ-001.json"
BOOT = "gate_bootstrap"
LOGINS = {"gate_api": "bz_api", "gate_worker": "bz_worker"}


def run(args, *, env=None, sql=None, error=None):
    result = subprocess.run(args, input=sql, text=True, capture_output=True, env=env)
    if error:
        if result.returncode == 0 or f"{error}:" not in result.stderr:
            raise RuntimeError(f"expected SQLSTATE {error}, exit {result.returncode}\n{result.stderr}")
    elif result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exit {result.returncode}\n{result.stderr}\n{result.stdout}")
    return result.stdout.strip()


def bindir():
    if os.environ.get("PG_BINDIR"):
        directory = Path(os.environ["PG_BINDIR"]).resolve()
    elif shutil.which("pg_config"):
        directory = Path(run(["pg_config", "--bindir"]))
    elif shutil.which("initdb"):
        directory = Path(shutil.which("initdb")).parent
    else:
        raise RuntimeError("Install native PostgreSQL 17 server/client tools or set PG_BINDIR.")
    versions = {}
    for name in ("initdb", "pg_ctl", "postgres", "psql"):
        version = run([directory / name, "--version"])
        if "(PostgreSQL) 17." not in version:
            raise RuntimeError(f"expected PostgreSQL 17, found {version}")
        versions[name] = version
    print(versions["postgres"], versions["psql"], sep="\n")
    return directory


class Database:
    def __init__(self, binaries, socket, fixture):
        self.psql = binaries / "psql"
        self.ids = fixture["ids"]
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        self.env.update(PGHOST=str(socket), PGPORT="55432", PGCONNECT_TIMEOUT="5", PGTZ="UTC", LC_ALL="C")

    def query(self, sql="", *, user=BOOT, db="phase0", file=None, variables=None, error=None):
        args = [self.psql, "-X", "-w", "-qAt", "-U", user, "-d", db,
                "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        for key, value in (variables or {}).items():
            args.extend(["-v", f"{key}={value}"])
        if file:
            # SET ROLE and the migration file must execute on the same connection.
            if sql:
                args.extend(["-c", sql])
            args.extend(["-f", file])
            sql = None
        return run(args, sql=sql, env=self.env, error=error)


def check_constraints(db):
    tests = [
        ("foreign-tenant evidence link", "23503",
         "INSERT INTO desk.case_evidence VALUES (:'org_a', :'mailbox_a', :'case_a', :'observation_b')"),
        ("same-tenant wrong-asset evidence link", "23503",
         "INSERT INTO desk.case_evidence VALUES (:'org_a', :'mailbox_a', :'case_a', :'restricted_observation')"),
        ("foreign-tenant source connection", "23503",
         "UPDATE desk.observations SET connection_id = :'connection_b' WHERE observation_id = :'observation_a'"),
        ("duplicate event key on same connection", "23505",
         "UPDATE desk.observations SET source_event_key = 'creation-001' WHERE observation_id = :'restricted_observation'"),
        ("invented instant for month precision", "23514",
         "UPDATE desk.observations SET time_precision = 'month' WHERE observation_id = :'observation_a'"),
        ("fractional instant with second precision", "23514",
         "UPDATE desk.observations SET time_precision = 'second', event_at = event_at + interval '1 ms' "
         "WHERE observation_id = :'observation_a'"),
    ]
    for label, state, sql in tests:
        db.query(sql, variables=db.ids, error=state)
        print(f"PASS {label} (SQLSTATE {state})")
    independent = db.query("SELECT count(DISTINCT org_id) FROM desk.observations WHERE source_event_key = 'creation-001'")
    if independent != "2":
        raise RuntimeError("independent source keys were merged across organizations")
    print("PASS independent tenants use the same fixture event key")
    for precision, raw in (("month", "2026-01"), ("date", "2026-01-15"), ("unknown_zone", "15 Jan 10:00")):
        stored = db.query("""
            BEGIN;
            UPDATE desk.observations SET time_precision = :'precision', source_time_raw = :'raw', event_at = NULL
            WHERE observation_id = :'observation_a'
            RETURNING time_precision, source_time_raw, event_at IS NULL;
            ROLLBACK;
        """, variables={**db.ids, "precision": precision, "raw": raw})
        if stored != f"{precision}|{raw}|t":
            raise RuntimeError(f"lost original {precision} timestamp")
        print(f"PASS original {precision} value preserved without an invented instant")


def check_authority_changes(db):
    target = "WHERE org_id = :'org_a' AND asset_id = :'mailbox_a'"
    grant = target + " AND principal_id = :'responder_a' AND action = 'read_case'"
    person = "WHERE principal_id = :'responder_a'"
    member = person + " AND org_id = :'org_a'"
    # Recheck in a new request after each committed change. Restore only this synthetic row.
    changes = [
        ("action revoked", "scope_grants", grant, "revoked_at = now()", "revoked_at = NULL", "0|1|0"),
        ("action expired", "scope_grants", grant, "expires_at = now() - interval '1 second'",
         "expires_at = now() + interval '1 day'", "0|1|0"),
        ("future action grant", "scope_grants", grant, "valid_from = now() + interval '1 hour'",
         "valid_from = now() - interval '1 day'", "0|1|0"),
        ("scope verification withdrawn", "scope_verifications", target, "revoked_at = now()", "revoked_at = NULL", "0|0|0"),
        ("scope verification expired", "scope_verifications", target, "expires_at = now() - interval '1 second'",
         "expires_at = now() + interval '1 day'", "0|0|0"),
        ("membership disabled", "memberships", member, "active = false", "active = true", "0|0|0"),
        ("principal offboarded", "principals", person, "active = false", "active = true", "0|0|0"),
    ]
    request = """
        BEGIN;
        SET LOCAL desk.org_id = :'org_a';
        SET LOCAL desk.principal_id = :'responder_a';
        SELECT (SELECT count(*) FROM desk.cases), (SELECT count(*) FROM desk.observations),
               (SELECT count(*) FROM desk.case_evidence);
        COMMIT;
    """
    for label, table, where, change, restore, expected in changes:
        db.query(f"UPDATE desk.{table} SET {change} {where}", variables=db.ids)
        for login in LOGINS:
            actual = db.query(request, variables=db.ids, user=login)
            if actual != expected:
                raise RuntimeError(f"{label}, {login}: expected {expected}, got {actual}")
        db.query(f"UPDATE desk.{table} SET {restore} {where}", variables=db.ids)
        print(f"PASS {label} on subsequent API and worker requests")


def foundation(db):
    db.query(file=ROOT / "db/bootstrap.sql", db="postgres")
    db.query("CREATE DATABASE phase0 OWNER bz_migrator", db="postgres")
    db.query("""
        CREATE ROLE gate_migration LOGIN;
        GRANT bz_migrator TO gate_migration;
        CREATE ROLE gate_api LOGIN;
        GRANT bz_api TO gate_api;
        CREATE ROLE gate_worker LOGIN;
        GRANT bz_worker TO gate_worker;
    """)
    db.query("SET ROLE bz_migrator", file=ROOT / "db/migrations/0001_foundation.sql", user="gate_migration")
    print("PASS migration on clean native database as non-superuser owner")


def check_database(db, fixture):
    foundation(db)
    db.query(file=TESTS / "seed.sql", variables={"fixture": json.dumps(fixture, separators=(",", ":"))})
    for login, role in LOGINS.items():
        print(f"Database login {login}")
        print(db.query(file=TESTS / "isolation.sql", user=login,
                       variables={**db.ids, "login": login, "runtime_role": role}))
        db.query("UPDATE desk.scope_grants SET revoked_at = NULL", user=login, error="42501")
        db.query("SET ROLE bz_policy", user=login, error="42501")
        print("PASS grant mutation and policy-role assumption denied (SQLSTATE 42501)")
    check_constraints(db)
    check_authority_changes(db)


@contextmanager
def private_cluster(binaries, fixture):
    base = Path(tempfile.mkdtemp(prefix="bz-phase0-", dir="/tmp"))
    socket = base / "socket"
    data = base / "data"
    ctl = [binaries / "pg_ctl", "-D", data, "-w", "-t", "30"]
    try:
        socket.mkdir(mode=0o700)
        db = Database(binaries, socket, fixture)
        run([binaries / "initdb", "-D", data, "-U", BOOT, "--auth-local=trust", "--auth-host=reject",
             "--no-locale", "--encoding=UTF8"], env=db.env)
        opts = shlex.join(["-k", str(socket), "-p", "55432", "-c", "listen_addresses=",
                           "-c", "unix_socket_permissions=0700"])
        run([*ctl, "-l", base / "postgres.log", "-o", opts, "start"], env=db.env)
        if (db.query("SHOW listen_addresses", db="postgres") != "" or
                db.query("SHOW unix_socket_directories", db="postgres") != str(socket) or
                any(path.stat().st_mode & 0o077 for path in (base, socket, socket / ".s.PGSQL.55432"))):
            raise RuntimeError("test server is outside its private socket boundary")
        print("PASS private Unix socket, TCP disabled")
        yield db
    finally:
        # If shutdown fails, preserve data and the log; never remove a live server directory.
        if (data / "postmaster.pid").exists():
            try:
                run([*ctl, "-m", "fast", "stop"])
            except (OSError, RuntimeError):
                print(f"Cluster cleanup needs review at {base}", file=sys.stderr)
                raise
        shutil.rmtree(base)


def main():
    if os.geteuid() == 0:
        raise RuntimeError("Run as an unprivileged OS user. initdb cannot run as root.")
    print(f"Python {sys.version.split()[0]}", flush=True)
    subprocess.run([sys.executable, TESTS / "test_fixture.py"], check=True)
    fixture = json.loads(FIXTURE.read_text())
    binaries = bindir()
    with private_cluster(binaries, fixture) as db:
        check_database(db, fixture)
    print("PASS Phase 0 local gate")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.exit(f"FAIL {exc}")
