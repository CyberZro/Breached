# Phase 2 · Staff access and recovery

**Locally verified on December 5, 2026.** The Phase 2 gate ran on native Linux with PostgreSQL 17.12 and OpenSSL 3.5.7, using synthetic data with AI disabled. The branch starts at Phase 1 commit `9ad5cbd1bbc91e9086397b0318414fd9791968495f6d0988d895d0b86955cabe`. [Phase 2 test output](../eval/results/phase-2/gate.txt) · [Phase 1 regression output](../eval/results/phase-2/bz001-regression.txt)

## Technical review

| Area | Observed result |
| --- | --- |
| Release origin | The real Axum binary validated signed assertions from locally generated keys in the Cloudflare issuer shape. It accepted both keys during overlap and accepted only the replacement after retirement, without restarting. |
| Private deployment | Native `cloudflared` 2026.12.0 validated the ingress template. The approved sample hostname routed to loopback and an unrelated hostname matched the 404 fallback. The systemd units passed syntax verification in user-mode staging with unavailable install paths substituted. They were not started under a host service manager. |
| Worker | The gate killed a native worker during its database artifact update. The job retained its first generation without an artifact. After lease expiry a fresh worker claimed generation two and completed it. |
| Backup and PITR | `pg_basebackup` and `pg_verifybackup` validated a physical base backup. The gate encrypted the backup and WAL, then used the archive to reach a named point in a second PostgreSQL cluster. A marker written after the backup verified actual WAL replay. |
| Release regression | All eleven BZ-001 steps passed again in Chromium, including the native downloads and scope revocation. The Phase 0 database gate also passed. |

## Adversarial review

- The origin rejected unsigned identity headers, alternate hostnames, unlisted local subjects, future issuance and not-before claims, and a valid assertion after local offboarding. An unknown or retired key returned 401. An absent, stale or wrong-issuer key cache returned 503 without authenticating the request.
- The metrics endpoint was absent from the HTTP origin and available from a mode-0600 Unix socket. An independent database role could read aggregates but lacked access to evidence rows. The API role could not call the aggregate function.
- Flipped ciphertext was rejected both by the expected digest and by authenticated decryption when the expected digest matched the damaged bytes. The restore target remained absent. Reconciliation refused to proceed while runtime logins remained enabled and refused an invalid ledger digest without changing the restored state.
- The first drill showed that `pg_ctl -w` could return while the recovered server still accepted only read-only connections. The gate now explicitly waits for promotion at the named recovery target before asserting restored state or applying the ledger.

## Acceptance review

At the selected recovery point the deleted case and its exclusive observation were present, the offboarded user was active, the revoked grant was live and a previously issued export was present. Replaying the external ledger restored the intended state. The user was inactive, the grant revoked, the case and exclusive evidence erased and the old export invalidated. The independent tenant's case survived. A second replay produced the same result. The transcript records elapsed time for the small synthetic drill. It does not establish a production recovery objective.

Run the [Phase 1 build](../README.md) first. Then run this gate with the same Cargo target directory and built web assets.

```sh
AI_ENABLED=false PG_BINDIR=/usr/lib/postgresql/17/bin python3 tools/check_phase2.py
```

Release build, Rust unit tests, Clippy with warnings denied, frontend lint and type checks, formatting, and OpenAPI route validation passed. No dependency changes entered either lockfile.

## Staging remains open

The selected host, real named Cloudflare policy and security-key enrollment, live key refresh, tunnel reachability, backup custody and production-size recovery remain unverified. This phase publishes code, templates and local evidence. The staging and recovery instructions use placeholders and require the target environment and operator authorization before deployment. [Staging guide](../ops/README.md) · [Recovery runbook](../ops/RESTORE.md) · [Open gates](UNVERIFIED.md)
