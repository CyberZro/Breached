"""Run BZ-001 with two native origins, a separate worker, disposable PostgreSQL and Chromium."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, build_opener

import check_phase0 as foundation

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/phase1"))
from local_gateway import gateway


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def process(binary, env, log):
    with log.open("w+") as stream:
        proc = subprocess.Popen([binary], env=env, stdout=stream, stderr=stream)
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if proc.returncode not in (0, -15):
                stream.seek(0)
                print(stream.read()[-1500:], file=sys.stderr)


def wait_origin(url, proc):
    local = build_opener(ProxyHandler({}))
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError("origin exited before readiness")
        try:
            local.open(url + "/api/v1/me", timeout=1).close()
        except HTTPError as exc:
            if exc.code == 401:
                return
            raise
        except URLError:
            time.sleep(0.05)
    raise RuntimeError("origin readiness timed out")


def check_upgrade(db, fixture):
    legacy = "phase0_upgrade"
    db.query("CREATE DATABASE phase0_upgrade OWNER bz_migrator", db="postgres")
    db.query(
        "SET ROLE bz_migrator",
        file=ROOT / "db/migrations/0001_foundation.sql",
        user="gate_migration",
        db=legacy,
    )
    db.query(
        file=foundation.TESTS / "seed.sql",
        variables={"fixture": json.dumps(fixture)},
        db=legacy,
    )
    db.query(
        "SET ROLE bz_migrator",
        file=ROOT / "db/migrations/0002_incident_workflow.sql",
        user="gate_migration",
        db=legacy,
    )
    counts = db.query(
        """SELECT (SELECT count(*) FROM desk.cases WHERE NOT workflow_ready),
        (SELECT count(*) FROM desk.observations WHERE policy_version IS NULL),
        (SELECT count(*) FROM desk.case_evidence), (SELECT count(*) FROM desk.case_rules)""",
        db=legacy,
    )
    if counts != "3|3|3|0":
        raise RuntimeError("Phase 0 upgrade lost evidence or inferred rule identity")
    print(
        "PASS populated Phase 0 migration preserves historical cases, evidence and links"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--prepared",
        action="store_true",
        help="use the installed web dependencies and existing release build",
    )
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        help="save this run's synthetic JSON downloads and browser image",
    )
    args = parser.parse_args()
    if os.environ.get("AI_ENABLED", "false") != "false":
        raise RuntimeError("run the gate with AI_ENABLED=false")
    if not args.prepared:
        subprocess.run(
            ["cargo", "build", "--locked", "--release", "--bins", "--examples"],
            cwd=ROOT,
            check=True,
        )
        subprocess.run(
            ["npm", "ci", "--no-audit", "--no-fund"], cwd=ROOT / "web", check=True
        )
        subprocess.run(
            ["npm", "run", "build"],
            cwd=ROOT / "web",
            env={**os.environ, "NEXT_TELEMETRY_DISABLED": "1"},
            check=True,
        )
    pg = foundation.bindir()
    subprocess.run(["node", "web/scripts/openapi.mjs", "--check"], cwd=ROOT, check=True)
    target = (
        Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "release"
    )
    fixture = json.loads(foundation.FIXTURE.read_text())
    chrome = os.environ.get("CHROMIUM_BIN") or shutil.which("chromium")
    if not chrome:
        raise RuntimeError("set CHROMIUM_BIN to a native Chromium executable")
    print(subprocess.check_output([chrome, "--version"], text=True).strip(), flush=True)
    with (
        tempfile.TemporaryDirectory(prefix="bz001-") as scratch,
        foundation.private_cluster(pg, fixture) as db,
    ):
        work = Path(scratch)
        clock = work / "evidence-clock"
        clock.write_text(fixture["steps"][1]["input"]["ingested_at"])
        foundation.foundation(db)
        check_upgrade(db, fixture)
        db.query(
            "SET ROLE bz_migrator",
            file=ROOT / "db/migrations/0002_incident_workflow.sql",
            user="gate_migration",
        )
        db.query(
            file=ROOT / "tests/phase1/scope.sql",
            variables={"fixture": json.dumps(fixture)},
        )
        if db.query("SELECT count(*) FROM desk.cases") != "0":
            raise RuntimeError("Phase 1 must start with an empty work queue")
        private, public = work / "test.pem", work / "test.pub"
        subprocess.run(
            [
                "openssl",
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                private,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True
        )
        dsn = (
            "host="
            + db.env["PGHOST"]
            + " port="
            + db.env["PGPORT"]
            + " dbname=phase0 user="
        )
        base = {
            **db.env,
            "AI_ENABLED": "false",
            "DESK_WEB": str(ROOT / "web/out"),
            "DESK_DATABASE": dsn + "gate_api",
        }
        url = "http://127.0.0.1:" + str(port())
        upstream = port()
        origin = {
            **base,
            "DESK_LISTEN": "127.0.0.1:" + str(upstream),
            "DESK_ORIGIN": url,
            "TEST_PUBLIC_KEY": str(public),
            "TEST_CLOCK_FILE": str(clock),
        }
        with ExitStack() as stack:
            api = stack.enter_context(
                process(target / "examples/bz001-origin", origin, work / "api.log")
            )
            wait_origin("http://127.0.0.1:" + str(upstream), api)
            trace = work / "synthetic-api.jsonl"
            stack.enter_context(gateway(int(url.rsplit(":", 1)[1]), upstream, trace))
            wait_origin(url, api)
            prod_url = "http://127.0.0.1:" + str(port())
            prod_env = {
                **base,
                "DESK_LISTEN": prod_url.split("//")[1],
                "DESK_ORIGIN": prod_url,
                "ACCESS_ISSUER": "https://fixture-team.cloudflareaccess.com",
                "ACCESS_AUDIENCE": "bz001",
                "ACCESS_PUBLIC_KEY_FILE": str(public),
            }
            release = stack.enter_context(
                process(target / "breach-api", prod_env, work / "release.log")
            )
            wait_origin(prod_url, release)
            worker = stack.enter_context(
                process(
                    target / "breach-worker",
                    {**base, "DESK_DATABASE": dsn + "gate_worker"},
                    work / "worker.log",
                )
            )
            test_env = {
                **db.env,
                "DESK_ORIGIN": url,
                "PHASE1_DIRECT": "http://127.0.0.1:" + str(upstream),
                "PHASE1_RELEASE": prod_url,
                "TEST_PRIVATE_KEY": str(private),
                "PHASE1_PSQL": str(pg / "psql"),
                "CHROMIUM_BIN": chrome,
                "AI_ENABLED": "false",
                "PHASE1_WORKER_PID": str(worker.pid),
                "TEST_CLOCK_FILE": str(clock),
                "PHASE1_TRACE": str(trace),
            }
            if args.evidence_dir:
                evidence = args.evidence_dir.resolve()
                evidence.mkdir(parents=True, exist_ok=True)
                test_env.update(
                    PHASE1_SCREENSHOT=str(evidence / "handoff-mobile.png"),
                    PHASE1_EVIDENCE_DIR=str(evidence),
                )
            try:
                subprocess.run(
                    ["node", "tests/bz001.mjs"],
                    cwd=ROOT / "web",
                    env=test_env,
                    check=True,
                    timeout=240,
                )
                if worker.poll() is not None:
                    raise RuntimeError("worker exited during the scenario")
            except Exception:
                for name in ("api", "worker", "release"):
                    print(
                        name,
                        (work / (name + ".log")).read_text()[-1800:],
                        file=sys.stderr,
                    )
                raise
            reports = db.query(
                "SELECT count(*) FROM desk.export_jobs WHERE status='ready' AND generation>=1 AND artifact IS NOT NULL"
            )
            if reports != "2":
                raise RuntimeError("expected two completed native worker exports")
    print("PASS Phase 1 browser / API / PostgreSQL / worker / export gate")


if __name__ == "__main__":
    main()
