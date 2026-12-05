"""Exercise the release verifier, local monitoring and native encrypted PITR."""

from contextlib import contextmanager
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, build_opener

import check_phase0 as foundation
from check_phase1 import port, process, wait_origin
from local_keys import make_key, token
from refresh_access_keys import normalized, publish

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "https://fixture-team.cloudflareaccess.com"
RECOVERY = [sys.executable, ROOT / "tools/recovery.py"]


def expect(condition, message):
    if not condition:
        raise RuntimeError(message)


def req(origin, route, headers=None):
    from urllib.request import Request

    op = build_opener(ProxyHandler({}))
    try:
        with op.open(
            Request(origin + route, headers=headers or {}), timeout=5
        ) as response:
            return response.status, response.read()
    except HTTPError as exc:
        return exc.code, exc.read()


def release_checks(db, scratch):
    fixture = db.ids
    user = fixture["responder_a"]
    db.query(
        f"UPDATE desk.principals SET issuer='{ISSUER}' WHERE principal_id='{user}'"
    )
    cache = scratch / "access.json"
    old, _, first = make_key(scratch, "old")
    new, _, second = make_key(scratch, "new")
    certs = lambda *keys: normalized(ISSUER, {"keys": list(keys)})
    publish(cache, certs(first))
    try:
        certs(first, first)
    except ValueError:
        pass
    else:
        raise RuntimeError("duplicate key IDs accepted")
    path = scratch / "metrics.sock"
    origin = "http://127.0.0.1:" + str(port())
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    env = {
        **db.env,
        "AI_ENABLED": "false",
        "DESK_WEB": str(ROOT / "web/out"),
        "DESK_LISTEN": origin.removeprefix("http://"),
        "DESK_ORIGIN": origin,
        "DESK_DATABASE": f"host={db.env['PGHOST']} port={db.env['PGPORT']} dbname=phase0 user=gate_api",
        "DESK_METRICS_SOCKET": str(path),
        "ACCESS_ISSUER": ISSUER,
        "ACCESS_AUDIENCE": "bz002",
        "ACCESS_KEYSET_FILE": str(cache),
    }
    now = int(time.time())
    sub = db.query(f"SELECT subject FROM desk.principals WHERE principal_id='{user}'")
    claims = {"iss": ISSUER, "aud": "bz002", "sub": sub, "iat": now, "exp": now + 900}
    headers = lambda key, kid, **extra: {
        "Cf-Access-Jwt-Assertion": token(key, kid, claims | extra)
    }
    a, b = headers(old, "old"), headers(new, "new")
    with process(target / "release/breach-api", env, scratch / "release.log") as api:
        wait_origin(origin, api)
        for route in ("/queue/", "/api/v1/queue", "/api/v1/exports/" + user):
            expect(
                req(
                    origin,
                    route,
                    {"Cf-Access-Authenticated-User-Email": "mailbox@example.test"},
                )[0]
                == 401,
                "an unsigned identity or alternate path bypassed Access",
            )
        expect(req(origin, "/api/v1/me", a)[0] == 200, "current key failed")
        expect(
            req(origin, "/api/v1/me", a | {"Host": "alternate.example.test"})[0] == 403,
            "valid assertion accepted at an alternate host",
        )
        expect(req(origin, "/api/v1/me", b)[0] == 401, "unpublished key accepted")
        expect(
            req(origin, "/api/v1/me", headers(old, "old", iat=now + 60))[0] == 401,
            "future iat accepted",
        )
        expect(
            req(origin, "/api/v1/me", headers(old, "old", nbf=now + 60))[0] == 401,
            "future nbf accepted",
        )
        expect(
            req(origin, "/api/v1/me", headers(old, "old", sub="unlisted"))[0] == 403,
            "unknown staff accepted",
        )
        publish(cache, certs(first, second))
        expect(
            req(origin, "/api/v1/me", a)[0] == req(origin, "/api/v1/me", b)[0] == 200,
            "overlap failed",
        )
        publish(cache, certs(second))
        expect(req(origin, "/api/v1/me", a)[0] == 401, "retired key accepted")
        expect(req(origin, "/api/v1/me", b)[0] == 200, "replacement key failed")
        publish(
            cache,
            {"issuer": "https://elsewhere.cloudflareaccess.com", "keys": [second]},
        )
        expect(req(origin, "/api/v1/me", b)[0] == 503, "foreign cache accepted")
        publish(cache, certs(second))
        os.utime(cache, (now - 601, now - 601))
        expect(req(origin, "/api/v1/me", b)[0] == 503, "stale keyset accepted")
        cache.unlink()
        expect(
            req(origin, "/api/v1/me", b)[0] == 503, "missing keyset did not fail closed"
        )
        publish(cache, certs(second))
        db.query(f"UPDATE desk.principals SET active=false WHERE principal_id='{user}'")
        expect(
            req(origin, "/api/v1/me", b)[0] == 403,
            "active signed session survived offboarding",
        )
        db.query(f"UPDATE desk.principals SET active=true WHERE principal_id='{user}'")
        expect(
            req(origin, "/metrics", b)[0] == 404,
            "metrics exposed through authenticated origin",
        )
        expect(path.stat().st_mode & 0o777 == 0o600, "metrics socket permissions")

        class Local(http.client.HTTPConnection):
            def connect(self):
                import socket

                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.settimeout(5)
                self.sock.connect(str(path))

        connection = Local("localhost", timeout=5)
        try:
            connection.request("GET", "/metrics")
            response = connection.getresponse()
            data = response.read().decode()
            expect(
                response.status == 200
                and "breach_desk_http_duration_seconds_count" in data
                and "5xx" in data
                and user not in data,
                "local aggregate metrics failed",
            )
        finally:
            connection.close()
    print(
        "PASS release origin key overlap, retirement, stale cache, time claims, offboarding and alternate paths"
    )
    print("PASS Unix-only HTTP metrics without actor or route labels")


def worker_restart(db, scratch, values):
    db.query(
        """CREATE FUNCTION desk.test_delay_artifact() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_sleep(30); RETURN NEW; END $$;
        CREATE TRIGGER delay_artifact BEFORE UPDATE OF artifact ON desk.export_jobs
        FOR EACH ROW EXECUTE FUNCTION desk.test_delay_artifact();
        INSERT INTO desk.export_jobs(org_id, asset_id, case_id, requester, request_key,
                    format, connection_id, policy_version, snapshot)
            VALUES(:'org_a',:'mailbox_a',:'case_a',:'responder_a',gen_random_uuid(),'technical',
                   :'connection_a','fixture-v1','{}');""",
        variables=values,
    )
    binary = (
        Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
        / "release/breach-worker"
    )
    env = {
        **db.env,
        "AI_ENABLED": "false",
        "DESK_DATABASE": f"host={db.env['PGHOST']} port={db.env['PGPORT']} dbname=phase0 user=gate_worker",
    }

    def wait_for(expected):
        for _ in range(100):
            if (
                db.query(
                    "SELECT status,generation,artifact IS NOT NULL FROM desk.export_jobs"
                )
                == expected
            ):
                return
            time.sleep(0.05)
        raise RuntimeError("worker did not reach its expected durable state")

    with process(binary, env, scratch / "worker-before.log") as worker:
        wait_for("running|1|f")
        for _ in range(100):
            if (
                db.query(
                    "SELECT count(*) FROM pg_stat_activity WHERE usename='gate_worker' AND wait_event='PgSleep'"
                )
                == "1"
            ):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("worker did not reach the delayed artifact write")
        worker.kill()
        worker.wait(timeout=5)
    db.query(
        "SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE usename='gate_worker' AND datname='phase0'"
    )
    db.query("""DROP TRIGGER delay_artifact ON desk.export_jobs;
        DROP FUNCTION desk.test_delay_artifact();
        UPDATE desk.export_jobs SET lease_until=now()-interval '1 second';""")
    with process(binary, env, scratch / "worker-after.log"):
        wait_for("ready|2|t")
    print("PASS native worker restart reclaimed an interrupted job after lease expiry")


def ops(*args, fail=False):
    result = subprocess.run([*RECOVERY, *args], text=True, capture_output=True)
    expect(
        (result.returncode != 0) == fail,
        f"unexpected recovery command result: {args[0]}\n{result.stderr}\n{result.stdout}",
    )
    return result.stdout


def db_args(pg, socket, user=foundation.BOOT):
    return [
        "--pg-bindir",
        pg,
        "--socket",
        socket,
        "--port",
        "55432",
        "--user",
        user,
        "--database",
        "phase0",
    ]


@contextmanager
def isolated(pg, target, scratch, fixture, restore_command):
    socket = scratch / "restored-socket"
    socket.mkdir(mode=0o700)
    hba = scratch / "recovery-hba.conf"
    hba.write_text(
        f"local all {foundation.BOOT} trust\nlocal all all reject\nhost all all all reject\n"
    )
    (target / "recovery.signal").touch()
    ctl = [pg / "pg_ctl", "-D", target, "-w", "-t", "30"]
    options = shlex.join(
        [
            "-k",
            str(socket),
            "-p",
            "55432",
            "-c",
            "listen_addresses=",
            "-c",
            "unix_socket_permissions=0700",
            "-c",
            f"hba_file={hba}",
            "-c",
            "archive_mode=off",
            "-c",
            "archive_command=",
            "-c",
            f"restore_command={restore_command}",
            "-c",
            "recovery_target_name=before_controls",
            "-c",
            "recovery_target_action=promote",
        ]
    )
    try:
        foundation.run([*ctl, "-l", scratch / "restore.log", "-o", options, "start"])
        db = foundation.Database(pg, socket, fixture)
        for _ in range(100):
            if db.query("SELECT pg_is_in_recovery()") == "f":
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("restore did not promote at the named recovery target")
        yield db
    except Exception:
        if (scratch / "restore.log").is_file():
            print((scratch / "restore.log").read_text()[-6000:], file=sys.stderr)
        raise
    finally:
        if (target / "postmaster.pid").exists():
            foundation.run([*ctl, "-m", "fast", "stop"])


def recovery_checks(db, pg, scratch, fixture):
    ids = db.ids
    certificate, private = scratch / "backup.crt", scratch / "backup.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-subj",
            "/CN=Synthetic Restore",
            "-keyout",
            private,
            "-out",
            certificate,
            "-days",
            "1",
        ],
        check=True,
        capture_output=True,
    )
    archive = scratch / "archive"
    archive.mkdir(mode=0o700)
    ctl = [
        pg / "pg_ctl",
        "-D",
        Path(db.env["PGHOST"]).parent / "data",
        "-w",
        "-t",
        "30",
    ]
    archive_command = (
        shlex.join(
            [
                *map(str, RECOVERY),
                "archive-wal",
                "--archive",
                str(archive),
                "--certificate",
                str(certificate),
            ]
        )
        + ' --source "%p" "%f"'
    )
    db.query(
        f"""ALTER SYSTEM SET archive_mode = 'on';
        ALTER SYSTEM SET archive_timeout = '60s';
        ALTER SYSTEM SET archive_command = '{archive_command}';
        """,
        db="postgres",
    )
    foundation.run(
        [*ctl, "restart", "-l", Path(db.env["PGHOST"]).parent / "postgres.log"]
    )
    baseline = scratch / "base.cms"
    output = ops(
        "backup",
        *db_args(pg, db.env["PGHOST"]),
        "--scratch",
        scratch,
        "--certificate",
        certificate,
        "--output",
        baseline,
    )
    expected = output.strip().splitlines()[-1].split()[-1]
    expect(
        expected == sha256(baseline.read_bytes()).hexdigest(), "incorrect backup digest"
    )
    db.query(
        """UPDATE desk.organizations SET name='Recovered WAL marker' WHERE org_id=:'org_a';""",
        variables=ids,
    )
    db.query("SELECT pg_create_restore_point('before_controls')")
    segment = db.query("SELECT pg_walfile_name(pg_current_wal_insert_lsn())")
    db.query("SELECT pg_switch_wal()")
    for _ in range(100):
        if (archive / (segment + ".cms")).exists():
            break
        time.sleep(0.1)
    expect(
        (archive / (segment + ".cms")).is_file(), "restore point WAL was not archived"
    )

    grant = db.query(
        """SELECT grant_id FROM desk.scope_grants WHERE org_id=:'org_a'
        AND principal_id=:'responder_a' AND action='view_evidence' AND asset_id=:'mailbox_a'""",
        variables=ids,
    )
    records = [
        {"kind": "revoke_grant", "org": ids["org_a"], "grant": grant},
        {"kind": "offboard", "principal": ids["responder_a"]},
        {"kind": "erase_case", "org": ids["org_a"], "case": ids["restricted_case"]},
    ]
    ledger = scratch / "independent-ledger.json"
    ledger.write_text(json.dumps(records))
    ledger_hash = sha256(ledger.read_bytes()).hexdigest()
    db.query(
        """BEGIN;
        UPDATE desk.scope_grants SET revoked_at=now() WHERE org_id=:'org_a' AND grant_id=:'grant';
        UPDATE desk.principals SET active=false WHERE principal_id=:'responder_a';
        DELETE FROM desk.case_evidence WHERE org_id=:'org_a' AND case_id=:'restricted_case';
        DELETE FROM desk.cases WHERE org_id=:'org_a' AND case_id=:'restricted_case';
        DELETE FROM desk.observations WHERE org_id=:'org_a' AND observation_id=:'restricted_observation';
        COMMIT;""",
        variables={**ids, "grant": grant},
    )

    changed = scratch / "changed.cms"
    damaged = bytearray(baseline.read_bytes())
    damaged[-32] ^= 1
    changed.write_bytes(damaged)
    target = scratch / "restored-data"
    unpack = [
        "unpack",
        "--pg-bindir",
        pg,
        "--data",
        target,
        "--certificate",
        certificate,
        "--private-key",
        private,
    ]
    ops(*unpack, "--backup", changed, "--sha256", expected, fail=True)
    ops(
        *unpack, "--backup", changed, "--sha256", sha256(damaged).hexdigest(), fail=True
    )
    expect(not target.exists(), "corrupt ciphertext reached the restore target")
    ops(*unpack, "--backup", baseline, "--sha256", expected)
    restore_command = (
        shlex.join(
            [
                *map(str, RECOVERY),
                "restore-wal",
                "--archive",
                str(archive),
                "--certificate",
                str(certificate),
                "--private-key",
                str(private),
            ]
        )
        + ' --output "%p" "%f"'
    )
    with isolated(pg, target, scratch, fixture, restore_command) as restored:
        values = {**ids, "grant": grant}
        measure = """SELECT
            (SELECT name FROM desk.organizations WHERE org_id=:'org_a'),
            (SELECT active FROM desk.principals WHERE principal_id=:'responder_a'),
            (SELECT revoked_at IS NULL FROM desk.scope_grants WHERE org_id=:'org_a' AND grant_id=:'grant'),
            (SELECT count(*) FROM desk.cases WHERE org_id=:'org_a' AND case_id=:'restricted_case'),
            (SELECT count(*) FROM desk.observations WHERE org_id=:'org_a' AND observation_id=:'restricted_observation'),
            (SELECT count(*) FROM desk.cases WHERE org_id=:'org_b'),
            (SELECT count(*) FROM desk.export_jobs),
            pg_is_in_recovery();"""
        expect(
            restored.query(measure, variables=values)
            == "Recovered WAL marker|t|t|1|1|1|1|f",
            "recovery did not reach the named point preceding changes",
        )
        args = [
            "reconcile",
            *db_args(pg, restored.env["PGHOST"]),
            "--data",
            target,
            "--ledger",
            ledger,
        ]
        ops(*args, "--sha256", ledger_hash, fail=True)
        restarted = restored.query(
            "ALTER ROLE gate_api NOLOGIN; ALTER ROLE gate_worker NOLOGIN;"
        )
        expect(not restarted, "unexpected role output")
        ops(*args, "--sha256", "0" * 64, fail=True)
        expect(
            restored.query(measure, variables=values)
            == "Recovered WAL marker|t|t|1|1|1|1|f",
            "reconciliation with invalid ledger changed the database",
        )
        for _ in range(2):
            ops(*args, "--sha256", ledger_hash)
            expect(
                restored.query(measure, variables=values)
                == "Recovered WAL marker|f|f|0|0|1|0|f",
                "revocation, erasure, export invalidation, tenant control or retry failed",
            )
    print(
        "PASS encrypted base backup and archived WAL reached the named PostgreSQL recovery target"
    )
    print(
        "PASS tampered ciphertext, wrong ledger digest and runtime logins blocked recovery actions"
    )
    print(
        "PASS isolated replay preserved offboarding, grant revocation and case erasure on repeat"
    )


def main():
    fixture = json.loads(foundation.FIXTURE.read_text())
    pg = foundation.bindir()
    with (
        tempfile.TemporaryDirectory(prefix="bz-phase2-") as work,
        foundation.private_cluster(pg, fixture) as db,
    ):
        scratch = Path(work)
        foundation.foundation(db)
        variables = {"fixture": json.dumps(fixture), **db.ids}
        db.query(file=foundation.TESTS / "seed.sql", variables=variables)
        db.query(
            "SET ROLE bz_migrator",
            file=ROOT / "db/migrations/0002_incident_workflow.sql",
            user="gate_migration",
        )
        db.query(
            """INSERT INTO desk.source_scopes(org_id,asset_id,connection_id,policy_version,family,intake,recheck,export_allowed)
            VALUES (:'org_a',:'mailbox_a',:'connection_a','fixture-v1','synthetic_hostinger',true,true,true);""",
            variables=variables,
        )
        db.query(file=ROOT / "ops/sql/monitoring.sql")
        db.query("CREATE ROLE gate_monitor LOGIN; GRANT bz_monitor TO gate_monitor;")
        expect(
            "latest_observation_age_seconds"
            in db.query(
                "SELECT * FROM desk.operational_metrics()", user="gate_monitor"
            ),
            "monitor could not read aggregated evidence age",
        )
        db.query("SELECT * FROM desk.observations", user="gate_monitor", error="42501")
        db.query(
            "SELECT * FROM desk.operational_metrics()", user="gate_api", error="42501"
        )
        print("PASS database monitoring role can read aggregates only")
        release_checks(db, scratch)
        worker_restart(db, scratch, variables)
        started = time.monotonic()
        recovery_checks(db, pg, scratch, fixture)
        print(
            f"Local encrypted backup and isolated recovery drill elapsed {time.monotonic() - started:.1f} s"
        )
    print("PASS Phase 2 local staff-access and recovery gate")


if __name__ == "__main__":
    main()
