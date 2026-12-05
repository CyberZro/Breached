# Phase 0 verification report

**Result — local foundation gate passed.** The migration applied to a clean native PostgreSQL 17.12 database. Both runtime logins saw only their authorized case and evidence rows. PostgreSQL rejected evidence links across tenants and across mailboxes in the same tenant. BZ-001's eleven-step contract is ready for implementation.

| Status | Deliverable |
| --- | --- |
| Implemented and locally verified | Role bootstrap, ten foundation tables with forced row security, asset and action authorization, tenant-qualified evidence links, scoped source keys, source-time precision, synthetic seed and manual check entry point |
| Designed and checked as fixture data | Intake, replay, accepted ownership, contextual evidence, reported removal, rejection of weak checks, verified removal, handoff, redacted export and genuine recurrence |
| Designed for later implementation | Rust/Axum API and worker, same-origin static Next.js UI, assertion validation, versioned intake and real export execution |
| Production verification | Open. The actual email product, access policy, origin, live evidence path and restore drill require operator evidence. |

## Repository and files

The observed base is `CyberZro/Breached` at `79caafdc5ff57952975d92b0bcef1461268321bd5fc8e7c52f0c866ea77c8ce4`. The base contained one README. The operator selected a public synthetic review branch.

| File | Change |
| --- | --- |
| `README.md` | Added branch purpose, native prerequisites, run command, expected result and cleanup behavior to the existing README. |
| `docs/plans/phase-0.md` | Created the gate, schema and identity boundaries, fixture rules and offline plan. |
| `DECISIONS.md` | Created the decisions and plugin-fit assessment. |
| `SECURITY.md` | Created the threat model, test identity design and recovery boundary. |
| `docs/SOURCES.md` | Created the versioned source registry and recorded public documentation examined. |
| `docs/UNVERIFIED.md` | Created the evidence register for account, product, release and recovery questions. |
| `db/bootstrap.sql` | Created the four separated cluster roles. |
| `db/migrations/0001_foundation.sql` | Created transactional schema, constraints, permissions and row policies. |
| `eval/fixtures/hostinger-forwarder/BZ-001.json` | Created the synthetic scenario, identities, evidence, stimuli and expected results. |
| `tests/phase0/test_fixture.py` | Created seven contract checks. |
| `tests/phase0/seed.sql` | Created fixture-derived records and independent database visibility controls. |
| `tests/phase0/isolation.sql` | Created checks that reuse a single real connection across identities and transactions. |
| `tools/check_phase0.py` | Created the isolated native runner, expected-error and committed revocation checks. |
| `docs/phase-0-report.md` | Created this report. |

## Reproduction and observed results

The verification host used Debian 13 amd64, Python 3.12.14, Git 2.56.1 and PostgreSQL server/client 17.12 from Debian packages `17.12-0+deb13u1`. The packages were extracted to a task-local directory after retrieval from signed Debian package indexes. The gate itself needs no network connection.

These commands were run from the repository root.

```sh
python3 tests/phase0/test_fixture.py
PG_BINDIR=/workspace/work/native/root/usr/lib/postgresql/17/bin python3 tools/check_phase0.py
```

Substitute the local PostgreSQL 17 binary directory to reproduce the second command. Both final commands exited 0. The initial pre-migration run stopped at the missing bootstrap file. A later precision regression test failed against the first schema, exposing the defect described below.

| Review | Observed behavior |
| --- | --- |
| Technical | A non-superuser migration owner applied the migration. All ten tables were owned by that role and forced row security. Both runtime logins lacked administrative privileges. Month, date and unknown-zone source values survived without an invented UTC instant. Duplicate keys within a source connection raised `23505`. The same synthetic key was accepted independently in two tenants. |
| Adversarial | Foreign-tenant and wrong-mailbox evidence links raised `23503`, including when attempted by the privileged loader. Unauthorized grant mutation and policy-role assumption raised `42501`. Missing or mismatched context denied reads. Commit and rollback cleared request context. Seven committed changes to grants, membership, principal and scope authority took effect on the next request under both runtime logins. |
| Acceptance | All seven manifest tests passed. The fixture assigns accountability to the original owner until handoff acceptance, keeps message disclosure unknown after verified removal, and requires two occurrences after genuine re-creation. This phase executed database isolation and fixture contracts. A real analyst journey through UI, API, worker and exports is the Phase 1 gate. |

### Revisions from review

1. A source labeled second-precision initially accepted an instant one millisecond past a whole second. The new regression test failed against the initial schema. A database check now rejects the value with `23514`.
2. The wrong-mailbox fixture originally overlapped with a permission failure. It now uses a separately authorized comparison mailbox, so a verifier must check mailbox identity even when the collector has valid access. The out-of-scope variant tests permission denial separately.
3. A negative control in a disposable copy changed the observation policy to accept case-summary permission. The native gate exited 1 at the same-tenant evidence-rights check. The reviewed migration uses distinct evidence permission.

### Publication checks

The staged snapshot passed `git diff --cached --check`. Its 14 text files matched the manifest above, all five relative Markdown links resolved, and both Python files compiled. The five distinct mailbox literals used reserved test or example domains. A targeted scan found no private-key header, common GitHub or AWS token pattern, credential-bearing PostgreSQL URL or production application hostname.

Two concurrent runs of the following command from an export of the staged tree exited 0. Each run created its own cluster and finished with `PASS Phase 0 local gate`.

```sh
AI_ENABLED=false PG_BINDIR=/workspace/work/native/root/usr/lib/postgresql/17/bin python3 tools/check_phase0.py
```

The next development gate is Phase 1. It must execute BZ-001 with AI disabled across the browser, API, database, worker and export path. The production prerequisites and the evidence needed to close them are in the [open evidence register](UNVERIFIED.md).
