# Breached
See if you have been breached and take control of your digital footprint.

## Breached · Personal privacy portal

Choose an exposure type to see what it can mean and which recovery steps to take. Check a password privately, explore an email exposure report, or prepare a personal-data deletion request. Visitors can check their own address on Breached once verification mail is configured. [Open the live portal](https://breached.cyberzro.com/) · [Portal and browser checks](docs/consumer-portal.md) · [Mobile view](eval/results/consumer/consumer-mobile.png)

![Breached privacy field guide with the cobalt glass fingerprint and exposure selector](eval/results/consumer/consumer-desktop.png)

## CyberZro Breach Desk · Phase 2

Phase 2 adds rotating Cloudflare Access keys, private-origin deployment templates, local metrics and encrypted PostgreSQL recovery. The local gate tests the release validator, worker restart and recovery to a point before a deletion and an offboarding. See the [acceptance report](docs/phase-2-report.md), [staging guide](ops/README.md) and [recovery runbook](ops/RESTORE.md).

Run the Phase 1 build and test command below first, then run the Phase 2 gate using the same binaries and static export.

```sh
AI_ENABLED=false PG_BINDIR=/usr/lib/postgresql/17/bin python3 tools/check_phase2.py
```

## CyberZro Breach Desk · Phase 1

The staff desk takes a mailbox-forwarder investigation from first observation through accepted ownership, verified removal, handoff and scoped export. The public branch contains synthetic records. The complete BZ-001 run uses a real Chromium browser, the Rust API, native PostgreSQL and a separate export worker with AI disabled. [Acceptance report](docs/phase-1-report.md) · [API contract](docs/openapi.json)

### Reproduce BZ-001

Use an unprivileged Linux account with PostgreSQL 17 server and client tools, Chromium, Python 3.12+, OpenSSL, Rust 1.100.1, Node.js 24 and npm 11. The Rust crypto dependency also needs a native C build toolchain and CMake. The first build needs access to the locked npm and Cargo packages or populated local caches. The scenario itself uses a private Unix socket and loopback HTTP.

From the repository root, adjust the two executable locations for your installation and run this command.

```sh
AI_ENABLED=false PG_BINDIR=/usr/lib/postgresql/17/bin CHROMIUM_BIN=/usr/bin/chromium python3 tools/check_phase1.py
```

The runner builds the release binaries and static site, installs the locked web dependencies, creates a throwaway database and signing key, and starts the origins and worker. Success ends with `PASS Phase 1 browser / API / PostgreSQL / worker / export gate` and exit 0. Append `--evidence-dir /tmp/bz001-evidence` to save both native browser downloads and two screenshots. For a repeat run with the same built sources and installed dependencies, append `--prepared`. The runner stops its processes and removes its databases and keys on exit. A failed database shutdown preserves its directory for inspection.

The technical timeline and executive brief capture the same version of the case at handoff. The subsequent recurrence is recorded in the acceptance report. [Technical timeline](eval/results/BZ-001/technical.json) · [Executive brief](eval/results/BZ-001/executive.json) · [Desktop case](eval/results/BZ-001/case-desktop.png) · [Mobile handoff](eval/results/BZ-001/handoff-mobile.png)

## CyberZro Breach Desk · Phase 0

This review branch contains the database foundation for a private staff incident desk and a synthetic mailbox-forwarder investigation named BZ-001. The executable gate exercises tenant isolation, scoped evidence reads, revocation and evidence integrity on native PostgreSQL.

### Run the local gate

Use an unprivileged Linux account with Python 3.9 or later and the PostgreSQL 17 server and client binaries from the same installation. The verified toolchain was Python 3.12.14 and PostgreSQL 17.12 on Debian 13 amd64. Debian 13 packages the database binaries in `postgresql-17` and `postgresql-client-17`.

From the repository root, run the following command. Adjust `PG_BINDIR` for other native installations.

```sh
PG_BINDIR=/usr/lib/postgresql/17/bin python3 tools/check_phase0.py
```

The runner reads the fixture, creates a new private cluster under `/tmp`, applies the migration, connects as separate API and worker database logins, tests committed revocations, and removes the test cluster. Its connection is a Unix socket in a mode-0700 directory. An existing database URL or service is unnecessary. Success ends with `PASS Phase 0 local gate` and exit 0. An unmet prerequisite, unexpected successful write or failed assertion produces a nonzero exit. If PostgreSQL cannot shut down, the runner prints the retained test directory for inspection.

For a fixture-only review, this command checks the eleven-step contract using the Python standard library.

```sh
python3 tests/phase0/test_fixture.py
```

The Phase 0 gate remains available as a database regression suite. See the [phase plan](docs/plans/phase-0.md), [local verification report](docs/phase-0-report.md) and [BZ-001 fixture](eval/fixtures/hostinger-forwarder/BZ-001.json).
