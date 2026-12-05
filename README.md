# Breached
See if you have been breached and take control of your digital footprint.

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

The branch contains synthetic examples for public review. The browser and API responder journey belongs to Phase 1. Start with the [phase plan](docs/plans/phase-0.md), [local verification report](docs/phase-0-report.md) and [BZ-001 fixture](eval/fixtures/hostinger-forwarder/BZ-001.json).
