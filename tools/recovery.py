"""Build encrypted PostgreSQL backups and reconcile an isolated point-in-time restore."""

import argparse
from contextlib import contextmanager
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
from shutil import copyfileobj
import stat
import subprocess
import tarfile
import tempfile
from uuid import UUID

MARKER = ".breach-desk-isolated-restore"
WAL = re.compile(r"[0-9A-F]{24}(?:\.[0-9A-F]{8}\.backup)?|[0-9A-F]{8}\.history")
ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def temporary_output(destination):
    with tempfile.NamedTemporaryFile(dir=destination.parent) as stream:
        yield Path(stream.name)
        stream.flush()
        os.fsync(stream.fileno())
        os.link(stream.name, destination)
        directory = os.open(destination.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def run(*command):
    subprocess.run(command, check=True)


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, sha256).hexdigest()


def encrypt(plain, output, certificate):
    run(
        "openssl",
        "cms",
        "-encrypt",
        "-binary",
        "-stream",
        "-aes-256-gcm",
        "-outform",
        "DER",
        "-in",
        plain,
        "-out",
        output,
        certificate,
    )


def decrypt(encrypted, output, certificate, private_key):
    run(
        "openssl",
        "cms",
        "-decrypt",
        "-binary",
        "-inform",
        "DER",
        "-in",
        encrypted,
        "-out",
        output,
        "-recip",
        certificate,
        "-inkey",
        private_key,
    )


def database(args, sql):
    if not args.socket.is_absolute() or not stat.S_ISDIR(args.socket.stat().st_mode):
        raise ValueError("PostgreSQL requires an absolute Unix socket directory")
    output = subprocess.run(
        [
            args.pg_bindir / "psql",
            "-XqwAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            args.socket,
            "-p",
            str(args.port),
            "-U",
            args.user,
            "-d",
            args.database,
        ],
        input=sql,
        text=True,
        capture_output=True,
        check=False,
    )
    if output.returncode:
        raise RuntimeError(
            f"psql failed with exit {output.returncode}; transaction stopped"
        )
    return output.stdout.strip()


def backup(args):
    if (
        database(
            args,
            "SELECT count(*) FROM pg_tablespace WHERE spcname NOT IN ('pg_default','pg_global');",
        )
        != "0"
    ):
        raise RuntimeError(
            "backup expects a dedicated cluster without external tablespaces"
        )
    with tempfile.TemporaryDirectory(
        prefix="breach-desk-backup-", dir=args.scratch
    ) as scratch:
        stage = Path(scratch)
        data = stage / "data"
        run(
            args.pg_bindir / "pg_basebackup",
            "-w",
            "-h",
            args.socket,
            "-p",
            str(args.port),
            "-U",
            args.user,
            "-D",
            data,
            "-X",
            "stream",
            "--manifest-checksums=SHA256",
        )
        run(args.pg_bindir / "pg_verifybackup", data)
        with tarfile.open(stage / "backup.tar", "w") as archive:
            archive.add(data, arcname=".")
        with temporary_output(args.output) as output:
            encrypt(stage / "backup.tar", output, args.certificate)
    print(f"sha256 {digest(args.output)}")


def archive_wal(args):
    if not WAL.fullmatch(args.segment):
        raise ValueError("invalid PostgreSQL archive filename")
    output = args.archive / (args.segment + ".cms")
    # PostgreSQL can retry after the previous archive command committed the file.
    if output.is_file():
        return
    try:
        with temporary_output(output) as temporary:
            encrypt(args.source, temporary, args.certificate)
    except FileExistsError:
        if not output.is_file():
            raise


def restore_wal(args):
    if not WAL.fullmatch(args.segment):
        raise ValueError("invalid PostgreSQL archive filename")
    encrypted = args.archive / (args.segment + ".cms")
    if not encrypted.is_file():
        raise SystemExit(1)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as scratch:
        staged = Path(scratch) / "wal"
        decrypt(encrypted, staged, args.certificate, args.private_key)
        os.chmod(staged, 0o600)
        os.replace(staged, args.output)


def data_file(member, destination):
    if not (member.isfile() or member.isdir()):
        raise ValueError("backup contains an unexpected file type")
    return tarfile.data_filter(member, destination)


def unpack(args):
    if not re.fullmatch(r"[a-f0-9]{64}", args.sha256):
        raise ValueError("invalid expected SHA-256")
    if args.data.exists() or args.data.is_symlink():
        raise FileExistsError("restore target must not exist")
    with tempfile.TemporaryDirectory(
        prefix="breach-desk-restore-", dir=args.data.parent
    ) as scratch:
        stage = Path(scratch)
        # Stage and check the same bytes that will be decrypted.
        sealed = stage / "backup.cms"
        with args.backup.open("rb") as source, sealed.open("wb") as dest:
            copyfileobj(source, dest)
        if digest(sealed) != args.sha256:
            raise ValueError("backup digest mismatch")
        plain = stage / "backup.tar"
        decrypt(sealed, plain, args.certificate, args.private_key)
        data = stage / "data"
        data.mkdir(mode=0o700)
        with tarfile.open(plain) as archive:
            archive.extractall(data, filter=data_file)
        run(args.pg_bindir / "pg_verifybackup", data)
        (data / MARKER).touch(mode=0o600, exist_ok=False)
        data.rename(args.data)


def ledger(path, expected_hash):
    raw = path.read_bytes()
    if len(raw) > 1024 * 1024 or sha256(raw).hexdigest() != expected_hash:
        raise ValueError("ledger digest or size invalid")
    entries = json.loads(raw)
    fields = {
        "offboard": ("principal",),
        "revoke_membership": ("org", "principal"),
        "revoke_grant": ("org", "grant"),
        "revoke_verification": ("org", "asset", "verification"),
        "erase_case": ("org", "case"),
    }
    if not isinstance(entries, list):
        raise ValueError("ledger must be an array")
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("kind") not in fields:
            raise ValueError("invalid ledger entry")
        keys = fields[entry["kind"]]
        if entry.keys() != {*keys, "kind"}:
            raise ValueError("invalid ledger fields")
        for key in keys:
            entry[key] = str(UUID(entry[key]))
    return json.dumps(entries, separators=(",", ":"))


def reconcile(args):
    if not (args.data / MARKER).is_file():
        raise ValueError("restore marker required")
    expected_context = f"{args.data.resolve()}||off|{args.socket}"
    actual_context = database(
        args,
        """SELECT current_setting('data_directory'),
        current_setting('listen_addresses'), current_setting('archive_mode'),
        current_setting('unix_socket_directories');""",
    )
    if actual_context != expected_context:
        raise ValueError(
            "database must be the marked socket-only restore with archiving disabled"
        )
    actions = ledger(args.ledger, args.sha256)
    sql = (ROOT / "ops/sql/reconcile.sql").read_text()
    # Only parsed canonical UUIDs and known kinds from the reviewed ledger are interpolated.
    database(args, sql.replace("LEDGER_JSON", actions))
    print("PASS recovery reconciliation committed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def select(command, function, *paths, pg=False, database_options=False):
        options = commands.add_parser(command)
        options.set_defaults(function=function)
        for path in paths:
            options.add_argument(
                "--" + path.replace("_", "-"), type=Path, required=True
            )
        if pg or database_options:
            options.add_argument("--pg-bindir", type=Path, required=True)
        if database_options:
            options.add_argument("--socket", type=Path, required=True)
            options.add_argument("--port", type=int, default=5432)
            options.add_argument("--user", required=True)
            options.add_argument("--database", required=True)
        return options

    select("backup", backup, "scratch", "certificate", "output", database_options=True)
    select("archive-wal", archive_wal, "archive", "source", "certificate").add_argument(
        "segment"
    )
    select(
        "restore-wal", restore_wal, "archive", "output", "certificate", "private_key"
    ).add_argument("segment")
    select(
        "unpack", unpack, "data", "backup", "certificate", "private_key", pg=True
    ).add_argument("--sha256", required=True)
    select(
        "reconcile", reconcile, "data", "ledger", database_options=True
    ).add_argument("--sha256", required=True)
    args = parser.parse_args()
    args.function(args)


if __name__ == "__main__":
    main()
