"""Verify the staging checks against real local sockets, PostgreSQL and a TLS edge fixture."""

from argparse import Namespace
from contextlib import redirect_stdout
import http.server
import io
import json
import os
from pathlib import Path
import shlex
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import time
from unittest.mock import patch

import check_phase0 as foundation
from check_phase1 import port, process, wait_origin
from check_phase2 import db_args, ops
import check_staging as staging
from local_keys import make_key
from refresh_access_keys import publish

ROOT = Path(__file__).resolve().parents[1]
HOST = "desk.example.test"
ISSUER = "https://fixture-team.cloudflareaccess.com"


def verify(value, reason):
    if not value:
        raise RuntimeError(reason)


def signature_pair(scratch):
    certificate, private = scratch / "cert.pem", scratch / "cert.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-subj",
            "/CN=Synthetic staging",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            private,
            "-out",
            certificate,
            "-days",
            "1",
        ],
        capture_output=True,
        check=True,
    )
    return certificate, private


def read_report(gate, args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        status = gate(args)
    return status, json.loads(buf.getvalue())


def result(report, name):
    return next(row["result"] for row in report["checks"] if row["check"] == name)


def edge_checks(scratch, certificate, private):
    requests = []
    state = {"variant": "normal"}

    class Fixture(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            requests.append(self.path)
            if (
                self.path == staging.PROTECTED_ROUTES["download"]
                and state["variant"] == "public"
            ):
                self.send_response(200)
            else:
                self.send_response(302)
                login = (
                    ISSUER
                    if state["variant"] != "other-team"
                    else "https://alternate.cloudflareaccess.com"
                )
                self.send_header(
                    "Location",
                    f"{login}/cdn-cgi/access/login/{HOST}?state=synthetic-redaction-canary",
                )
            self.send_header("Content-Length", "0")
            self.end_headers()

    probe = staging.probe
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, private)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            args = Namespace(hostname=HOST, issuer=ISSUER)

            def local(_host, _port, route, **kwargs):
                return probe("127.0.0.1", server.server_port, route, **kwargs)

            with patch.object(staging, "probe", side_effect=local):
                with patch.dict(os.environ, {"SSL_CERT_FILE": str(certificate)}):
                    status, report = read_report(staging.edge_gate, args)
                    verify(status == 0 and len(report["checks"]) == 4, report)
                    state["variant"] = "public"
                    status, report = read_report(staging.edge_gate, args)
                    verify(
                        status == 1
                        and result(report, "access_challenge_download") == "fail",
                        report,
                    )
                    state["variant"] = "other-team"
                    status, report = read_report(staging.edge_gate, args)
                    verify(
                        status == 1
                        and all(c["result"] == "fail" for c in report["checks"]),
                        report,
                    )
                    verify(
                        "synthetic-redaction-canary" not in json.dumps(report),
                        "challenge query leaked",
                    )
                status, report = read_report(staging.edge_gate, args)
                verify(
                    status == 1
                    and all(c["result"] == "unavailable" for c in report["checks"]),
                    report,
                )
            verify(
                requests == list(staging.PROTECTED_ROUTES.values()) * 3,
                "probe followed an edge redirect",
            )
        finally:
            server.shutdown()
            thread.join()
    print(
        "PASS TLS edge fixture protects four routes and rejects a public download, wrong Access team and untrusted TLS"
    )
    print(
        "PASS edge checks never followed challenges or emitted their query parameters"
    )


def seed_archive(pg, db, archive, scratch, certificate):
    # Fixtures use the same encrypted WAL archiver as the native operator configuration.
    source = (
        shlex.join(
            [
                sys.executable,
                str(ROOT / "tools/recovery.py"),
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
        f"ALTER SYSTEM SET archive_mode='on'; ALTER SYSTEM SET archive_command='{source}';",
        db="postgres",
    )
    home = Path(db.env["PGHOST"]).parent
    foundation.run(
        [
            pg / "pg_ctl",
            "-D",
            home / "data",
            "-w",
            "-t",
            "30",
            "restart",
            "-l",
            home / "postgres.log",
        ]
    )
    db.query(
        "SELECT pg_create_restore_point('staging_fixture'); SELECT pg_switch_wal();",
        db="postgres",
    )
    for _ in range(150):
        if (
            db.query(
                "SELECT last_archived_time IS NOT NULL FROM pg_stat_archiver",
                db="postgres",
            )
            == "t"
        ):
            return
        time.sleep(0.1)
    raise RuntimeError("native WAL archive timed out")


def host_checks(scratch, pg, certificate, fixture):
    with foundation.private_cluster(pg, fixture) as db:
        foundation.foundation(db)
        db.query("ALTER DATABASE phase0 RENAME TO breach_desk", db="postgres")
        db.query(
            "SET ROLE bz_migrator",
            user="gate_migration",
            db="breach_desk",
            file=ROOT / "db/migrations/0002_incident_workflow.sql",
        )
        db.query(file=ROOT / "ops/sql/monitoring.sql", db="breach_desk")
        db.query(file=ROOT / "ops/sql/service_roles.sql", db="breach_desk")
        archives, backups = scratch / "wal", scratch / "backups"
        archives.mkdir(mode=0o700)
        backups.mkdir(mode=0o700)
        seed_archive(pg, db, archives, scratch, certificate)
        database_options = db_args(pg, db.env["PGHOST"])
        database_options[-1] = "breach_desk"
        ops(
            "backup",
            *database_options,
            "--certificate",
            certificate,
            "--scratch",
            scratch,
            "--output",
            backups / "breach-desk-fixture.cms",
        )
        _, _, jwk = make_key(scratch, "staging")
        keyset = scratch / "access.json"
        publish(keyset, {"issuer": ISSUER, "keys": [jwk]})
        origin_port = port()
        origin = f"http://127.0.0.1:{origin_port}"
        metrics = scratch / "metrics.sock"
        target = (
            Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
            / "release"
        )
        dsn = (
            f"host={db.env['PGHOST']} port={db.env['PGPORT']} dbname=breach_desk user="
        )
        env = {
            **db.env,
            "AI_ENABLED": "false",
            "DESK_WEB": str(ROOT / "web/out"),
            "DESK_LISTEN": f"127.0.0.1:{origin_port}",
            "DESK_ORIGIN": origin,
            "ACCESS_ISSUER": ISSUER,
            "ACCESS_AUDIENCE": "staging-fixture",
            "ACCESS_KEYSET_FILE": str(keyset),
            "DESK_METRICS_SOCKET": str(metrics),
        }
        args = Namespace(
            hostname=HOST,
            issuer=ISSUER,
            origin_port=origin_port,
            pg_port=55432,
            pg_socket=Path(db.env["PGHOST"]),
            pg_bindir=pg,
            keyset=keyset,
            metrics_socket=metrics,
            backup_dir=backups,
            backup_max_age_hours=36,
        )
        with process(
            target / "breach-api",
            {**env, "DESK_DATABASE": dsn + "desk_api"},
            scratch / "api.log",
        ) as api:
            wait_origin(origin, api)
            with process(
                target / "breach-worker",
                {**env, "DESK_DATABASE": dsn + "desk_worker"},
                scratch / "worker.log",
            ) as worker:
                failed = set()

                def units(name, kind):
                    if kind == "timer":
                        return {
                            "ActiveState": "inactive" if name in failed else "active"
                        }
                    return {
                        "ActiveState": "active",
                        "User": staging.SERVICE_USERS[name],
                        "MainPID": str(
                            {"api": api.pid, "worker": worker.pid, "tunnel": 1}.get(
                                name, 0
                            )
                        ),
                        "Result": "success",
                        "ExecMainStartTimestampMonotonic": "1",
                    }

                with patch.object(staging, "unit_state", side_effect=units):
                    status, report = read_report(staging.host_gate, args)
                    verify(status == 0, report)
                    os.utime(keyset, (time.time() - 601, time.time() - 601))
                    failed.add("backup")
                    status, report = read_report(staging.host_gate, args)
                    verify(
                        status == 1
                        and result(report, "access_key_cache_fresh") == "fail"
                        and result(report, "backup_timer") == "fail",
                        report,
                    )
                    verify(worker.poll() is None, "native worker exited")
    print(
        "PASS local host checks used the release API, worker, Unix metrics socket, native PostgreSQL and encrypted artifacts"
    )
    print(
        "PASS host checks failed on a stale Access key cache and an inactive backup timer"
    )
    print(
        "Fixture service-state values were simulated. systemd and live Cloudflare were not exercised."
    )


def main():
    fixture = json.loads(foundation.FIXTURE.read_text())
    pg = foundation.bindir()
    with tempfile.TemporaryDirectory(prefix="bz-staging-") as temp:
        scratch = Path(temp)
        certificate, private = signature_pair(scratch)
        edge_checks(scratch, certificate, private)
        host_checks(scratch, pg, certificate, fixture)
    print("PASS staging verification fixture")


if __name__ == "__main__":
    main()
