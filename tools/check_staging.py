"""Run read-only Breach Desk staging checks from the origin host or an external machine."""

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket as unix_socket
import ssl
import stat
import subprocess
import time
from urllib.parse import urlsplit

from refresh_access_keys import MAX_BYTES, TEAM, normalized

PROTECTED_ROUTES = {
    "shell": "/",
    "queue": "/queue/",
    "api": "/api/v1/me",
    "download": "/api/v1/exports/00000000-0000-4000-8000-000000000000",
}

MONITOR_QUERY = """
BEGIN READ ONLY;
SELECT json_build_object(
    'private_socket', inet_server_addr() IS NULL
        AND current_setting('listen_addresses') = '',
    'monitor_scoped', pg_has_role(current_user, 'bz_monitor', 'USAGE')
        AND has_function_privilege(current_user, 'desk.operational_metrics()', 'EXECUTE')
        AND NOT has_any_column_privilege(current_user, 'desk.observations', 'SELECT')
        AND NOT has_any_column_privilege(current_user, 'desk.cases', 'SELECT')
        AND NOT has_any_column_privilege(current_user, 'desk.export_jobs', 'SELECT')
        AND NOT pg_has_role(current_user, 'bz_api', 'MEMBER')
        AND NOT pg_has_role(current_user, 'bz_worker', 'MEMBER')
        AND NOT pg_has_role(current_user, 'bz_policy', 'MEMBER')
        AND NOT pg_has_role(current_user, 'bz_migrator', 'MEMBER')
        AND NOT (SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls
                 FROM pg_roles WHERE rolname=current_user),
    'archive_working', current_setting('archive_mode') = 'on'
        AND last_archived_time IS NOT NULL
        AND (last_failed_time IS NULL OR last_failed_time <= last_archived_time)
) FROM pg_stat_archiver;
COMMIT;
"""

SERVICE_USERS = {
    "api": "breach-api",
    "worker": "breach-worker",
    "tunnel": "breach-tunnel",
    "access-keys": "breach-keys",
    "backup": "breach-backup",
}

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def hostname(value):
    if (
        len(value) > 253
        or "." not in value
        or not all(LABEL.fullmatch(p) for p in value.split("."))
    ):
        raise argparse.ArgumentTypeError(
            "enter one lowercase DNS hostname without a scheme, port or path"
        )
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise argparse.ArgumentTypeError("use the approved staging DNS hostname")


def issuer(value):
    if not TEAM.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "enter the exact HTTPS Cloudflare Access team issuer"
        )
    return value


def port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("port outside 1–65535")
    return number


def command(args):
    # Explicit CLI connection settings must also win over inherited libpq overrides.
    env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    return subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
        timeout=8,
        env={**env, "LC_ALL": "C"},
    ).stdout


def probe(host, port_number, route, *, tls, authority):
    connection = (
        http.client.HTTPSConnection(
            host, port_number, timeout=5, context=ssl.create_default_context()
        )
        if tls
        else http.client.HTTPConnection(host, port_number, timeout=5)
    )
    try:
        connection.request(
            "GET",
            route,
            headers={
                "Host": authority,
                "User-Agent": "BreachDesk-Staging/1",
                "Accept": "text/html",
            },
        )
        response = connection.getresponse()
        return response.status, response.headers
    finally:
        connection.close()


def edge_challenge(status, location, target, team_issuer):
    if status not in (302, 303, 307, 308) or not location:
        return False
    try:
        candidate = urlsplit(location)
        expected = urlsplit(team_issuer)
        return (
            candidate.scheme == "https"
            and candidate.netloc == expected.netloc
            and candidate.path == "/cdn-cgi/access/login/" + target
            and not candidate.fragment
        )
    except ValueError:
        return False


def origin_denial(status, headers):
    return status == 401 and any(
        value.strip().lower() == "no-store"
        for value in headers.get("Cache-Control", "").split(",")
    )


def metrics_ready(path):
    info = path.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_mode & 0o077
        or path.parent.stat().st_mode & 0o077
    ):
        return False

    class LocalConnection(http.client.HTTPConnection):
        def connect(self):
            self.sock = unix_socket.socket(unix_socket.AF_UNIX)
            self.sock.settimeout(self.timeout)
            self.sock.connect(str(path))

    connection = LocalConnection("localhost", timeout=5)
    try:
        connection.request("GET", "/metrics")
        response = connection.getresponse()
        return (
            response.status == 200
            and b"breach_desk_http_duration_seconds_count " in response.read(8192)
        )
    finally:
        connection.close()


def keyset_ready(path, team, now):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o022
            or not 0 <= now - info.st_mtime < 600
            or not 0 < info.st_size <= MAX_BYTES
        ):
            return False
        raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return False
        envelope = json.loads(raw)
    return envelope.get("issuer") == team and bool(normalized(team, envelope)["keys"])


def backup_recent(directory, now, max_age_hours):
    for path in directory.glob("breach-desk-*.cms"):
        item = path.lstat()
        if (
            stat.S_ISREG(item.st_mode)
            and item.st_size > 0
            and item.st_mode & 0o077 == 0
            and 0 <= now - item.st_mtime <= max_age_hours * 3600
        ):
            return True
    return False


def unit_state(service, kind):
    properties = [
        "ActiveState",
        "User",
        "MainPID",
        "Result",
        "ExecMainStartTimestampMonotonic",
    ]
    output = command(
        [
            "systemctl",
            "show",
            "--no-pager",
            *[f"--property={p}" for p in properties],
            f"breach-desk-{service}.{kind}",
        ]
    )
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def active_service(props, user):
    return (
        props.get("ActiveState") == "active"
        and props.get("User") == user
        and int(props.get("MainPID") or "0") > 0
    )


def completed_service(props, user):
    return (
        props.get("Result") == "success"
        and props.get("User") == user
        and int(props.get("ExecMainStartTimestampMonotonic") or "0") > 0
    )


def tcp_listeners(output):
    endpoints = defaultdict(set)
    for line in output.splitlines():
        _, _, _, local, _, *process = line.split(maxsplit=5)
        for found in re.findall(r"\bpid=(\d+)\b", process[0] if process else ""):
            endpoints[int(found)].add(local)
    return endpoints


def postgres_checks(
    bindir, socket, pg_port, database="breach_desk", pg_user="desk_monitor", run_as=None
):
    if not socket.is_absolute() or not socket.is_dir():
        return {}
    args = [
        str(bindir / "psql"),
        "-XqwAt",
        "-v",
        "ON_ERROR_STOP=1",
        "--host",
        str(socket),
        "--port",
        str(pg_port),
        "--dbname",
        database,
        "--username",
        pg_user,
        "--command",
        MONITOR_QUERY,
    ]
    if run_as:
        args = ["runuser", "--user", run_as, "--", *args]
    return json.loads(command(args))


class Report:
    def __init__(self, mode, target):
        self.mode = mode
        self.target = target
        self.checks = []

    def check(self, name, test):
        try:
            outcome = "pass" if test() else "fail"
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            http.client.HTTPException,
            subprocess.SubprocessError,
        ):
            outcome = "unavailable"
        self.checks.append({"check": name, "result": outcome})
        return outcome == "pass"

    def finish(self):
        passed = all(item["result"] == "pass" for item in self.checks)
        print(
            json.dumps(
                {
                    "mode": self.mode,
                    "target": self.target,
                    "observed_at": datetime.now(timezone.utc).isoformat(
                        timespec="seconds"
                    ),
                    "result": "pass" if passed else "fail",
                    "checks": self.checks,
                },
                indent=2,
            )
        )
        return 0 if passed else 1


def edge_gate(args):
    report = Report("edge", args.hostname)
    for name, route in PROTECTED_ROUTES.items():

        def protected(path=route):
            status, headers = probe(
                args.hostname, 443, path, tls=True, authority=args.hostname
            )
            return edge_challenge(
                status, headers.get("Location"), args.hostname, args.issuer
            )

        report.check(f"access_challenge_{name}", protected)
    return report.finish()


def host_gate(args):
    report = Report("host", args.hostname)
    units = {}
    for name, user in SERVICE_USERS.items():

        def service(unit=name, account=user):
            props = unit_state(unit, "service")
            units[unit] = props
            check = (
                active_service
                if unit in ("api", "worker", "tunnel")
                else completed_service
            )
            return check(props, account)

        report.check(f"{name}_service", service)
    for name in ("access-keys", "backup"):
        report.check(
            f"{name}_timer",
            lambda n=name: unit_state(n, "timer").get("ActiveState") == "active",
        )

    def bound():
        api = int(units["api"]["MainPID"])
        worker = int(units["worker"]["MainPID"])
        listeners = tcp_listeners(command(["ss", "-H", "-lntp"]))
        return (
            api > 0
            and worker > 0
            and listeners[api] == {f"127.0.0.1:{args.origin_port}"}
            and not listeners[worker]
        )

    report.check("api_loopback_worker_no_tcp_listener", bound)
    report.check("private_metrics_socket", lambda: metrics_ready(args.metrics_socket))
    report.check(
        "access_key_cache_fresh",
        lambda: keyset_ready(args.keyset, args.issuer, time.time()),
    )
    report.check(
        "local_encrypted_backup_recent",
        lambda: backup_recent(args.backup_dir, time.time(), args.backup_max_age_hours),
    )
    for name, route in PROTECTED_ROUTES.items():
        report.check(
            f"unsigned_origin_{name}",
            lambda path=route: origin_denial(
                *probe(
                    "127.0.0.1",
                    args.origin_port,
                    path,
                    tls=False,
                    authority=args.hostname,
                )
            ),
        )

    pg = {}

    def read_pg():
        pg.update(
            postgres_checks(
                args.pg_bindir,
                args.pg_socket,
                args.pg_port,
                run_as="breach-monitor" if os.geteuid() == 0 else None,
            )
        )
        return bool(pg)

    report.check("postgres_monitor_connection", read_pg)
    for name in ("private_socket", "monitor_scoped", "archive_working"):
        report.check(f"postgres_{name}", lambda key=name: pg[key] is True)
    return report.finish()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode, handler in (("edge", edge_gate), ("host", host_gate)):
        sub = modes.add_parser(mode)
        sub.set_defaults(handler=handler)
        sub.add_argument("--hostname", required=True, type=hostname)
        sub.add_argument("--issuer", required=True, type=issuer)
        if mode == "host":
            sub.add_argument("--origin-port", type=port, default=3137)
            sub.add_argument("--pg-port", type=port, default=5432)
            sub.add_argument(
                "--pg-bindir", type=Path, default=Path("/usr/lib/postgresql/17/bin")
            )
            sub.add_argument("--pg-socket", type=Path, default=Path("/run/postgresql"))
            sub.add_argument(
                "--keyset",
                type=Path,
                default=Path("/var/lib/breach-desk-keys/access.json"),
            )
            sub.add_argument(
                "--metrics-socket",
                type=Path,
                default=Path("/run/breach-desk-api/metrics.sock"),
            )
            sub.add_argument(
                "--backup-dir", type=Path, default=Path("/var/lib/breach-desk-backup")
            )
            sub.add_argument("--backup-max-age-hours", type=int, default=36)
    args = parser.parse_args()
    if args.mode == "host" and args.backup_max_age_hours < 1:
        parser.error("backup age must be at least one hour")
    raise SystemExit(args.handler(args))


if __name__ == "__main__":
    main()
