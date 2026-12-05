# Phase 1 · BZ-001 acceptance report

**Verified, December 4, 2026.** All eleven steps passed on native Chromium and PostgreSQL with `AI_ENABLED=false`. A separate worker produced both files retrieved by the browser. The branch starts at `codex/phase-0-foundation` commit `b0eba260b244b9c15f75fb7b9bb0878d419f2c064133cbd971bc9f3af0547105`. [Gate output](../eval/results/BZ-001/gate.txt) · [Fixture](../eval/fixtures/hostinger-forwarder/BZ-001.json)

## Acceptance review

The scenario starts with two synthetic tenants, explicitly scoped mailbox grants and an empty queue. The collection clock follows the fixture's January 15, 2026 timestamps. Token expiry, grants, job leases and export expiry use the real clock.

| BZ-001 step | Observed through the running system |
| --- | --- |
| 1 · Scope | Authenticated sessions saw only authorized assets. Guessed case and export IDs returned an unavailable response. |
| 2 · Intake | A responder imported a successful creation through the form. The queue showed an unassigned case with unknown rule authorization and unknown message impact. PostgreSQL held one linked observation and one open occurrence for the case. |
| 3 · Replay | Repeating the submission preserved the case, timeline, occurrence and job count. |
| 4 · Investigate | Avery accepted ownership. The mailbox owner's statement and access-log context were recorded separately with their own provenance. The statement identified who supplied it. Actor attribution remained unknown. |
| 5 · Report removal | Recording the removal left the occurrence open and the mitigation pending verification. |
| 6 · Reject weak evidence | Timeout, stale evidence, a different mailbox, partial collection, missing authority and an unsupported surface each failed to establish absence. Sub-millisecond evidence also failed validation. |
| 7 · Verify removal | A complete, authorized inspection of the exact mailbox and destination at 10:20 UTC established absence on the checked surface and closed the first occurrence. Message disclosure and other forwarding mechanisms remained unknown. |
| 8 · Handoff | Avery retained responsibility until Blair accepted in a second browser session at 10:30 UTC. Blair could see the verified removal, accepted owner and outstanding impact investigation on a 390-pixel viewport. |
| 9 · Export | Chromium downloaded a technical timeline and executive brief with identical case facts at version 13. The executive job and download excluded the mailbox, destination and login IP. Removing export permission blocked a previously issued download. |
| 10 · Recurrence | A late replay left the case unchanged. An independently identified later creation reopened the same case in triage with two occurrences, one verified closed and one active. A separate ambiguous event requested fresh configuration evidence. |
| 11 · Isolation | The second tenant independently accepted the same event key. The first tenant's case was unchanged. PostgreSQL rejected a cross-tenant evidence link with SQLSTATE `23503`. |

The two reports below are the bytes saved by Chromium at step 9. They precede the recurrence at step 10. Case and occurrence UUIDs vary between runs. [Technical timeline](../eval/results/BZ-001/technical.json) · [Executive brief](../eval/results/BZ-001/executive.json) · [Desktop screenshot](../eval/results/BZ-001/case-desktop.png) · [Mobile handoff screenshot](../eval/results/BZ-001/handoff-mobile.png)

## Technical review

- The authenticated Next.js static pages use the same Axum origin as the API. The browser submitted intake, case actions and checks, accepted a handoff, requested worker jobs, downloaded attachments and opened the printable executive report. The local test gateway captured HTTP bodies for schema validation. All nine mounted operations matched the generated OpenAPI contract. [API contract](openapi.json) · [Browser suite](../web/tests/bz001.mjs)
- Migration `0002` applied to a clean native cluster and to a populated Phase 0 database. The upgrade preserved three historical cases, three observations and all three links. Historical rows remain available for read-only review until their rule identity can be established. [Workflow migration](../db/migrations/0002_incident_workflow.sql)
- Commands require the expected case version. Concurrent ownership attempts produced one success and one version conflict. Replaying a changed source payload retained a single reviewable revision. Reviewed manual imports use a batch UUID and record ordinal. Separate batch IDs preserved independently collected records with identical contents.
- Intake, event creation and occurrence transitions commit in one transaction. A separate worker claimed the export jobs under its own database login. The tests expired a lease, reclaimed the job and verified that the stale generation changed zero rows. A queued job lost its export grant before execution and ended denied with no artifact. [Worker and exports](../services/desk/src/exports.rs)

## Adversarial review

- The release binary rejected the test issuer even when configured with the same public key. Tests also rejected a changed signature, wrong audience, wrong issuer, expired token, unlisted subject, fixture-header identity, cross-origin write and offboarded principal.
- A review found a same-tenant information leak in a rejected wrong-mailbox check. The fix requires evidence access to both mailboxes to read the detailed check. The case timeline retains the rejection reason. A distinctive comparison-mailbox reference was absent from the receiving responder's view and from the exported technical timeline.
- Both export formats require current requester, asset and source permission. Withdrawing source export rights independently blocked an issued download. Executive snapshots retain an allowlist of case facts from enqueue onward. Tests checked the stored executive job and downloaded file for restricted values.
- The browser harness rejected external requests and identifying mailbox or IP values in URLs. It also checked page errors, CSP violations, keyboard focus, theme switching and mobile width. The test gateway's synthetic request trace and ephemeral signing key were removed with its temporary directory.
- The locked dependency review reported zero RustSec advisories and zero npm vulnerabilities. The RustSec database revision was `7720381ba` and `cargo-audit` was 0.23.0. These results apply to the examined lockfiles and advisory data.

## Reproduction

The verified environment used Debian 13 amd64, PostgreSQL 17.12, Chromium 156.0.8078.79, Rust and Cargo 1.100.1, Python 3.12.14, Node.js 24.22.3, npm 11.19.1 and OpenSSL 3.5.7. The lockfiles select Axum 0.8.9, Next.js 16.5.0, TypeScript 5.9.3 and Playwright Core 1.65.2.

Run from the repository root with the native prerequisites in the [README](../README.md). Each of the following checks completed with exit 0. The full Phase 1 command also builds the release API, worker, test origin and static site from the lockfiles.

```sh
AI_ENABLED=false python3 tools/check_phase1.py
python3 tools/check_phase0.py
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
npm --prefix web run lint
npm --prefix web run format:check
npm --prefix web run typecheck
node web/scripts/openapi.mjs --check
cargo audit
npm --prefix web audit
```

Set `PG_BINDIR` and `CHROMIUM_BIN` if the executables are outside the standard search paths. The runner returns a nonzero exit on a build error or failed assertion and shuts down its own services. Add `--evidence-dir /tmp/bz001-evidence` to retain the downloaded files and screenshots. The original native Phase 0 isolation suite and both Rust executive-redaction unit tests also passed.

## Remaining release gates

**Unverified in production.** The run used test-issued assertions and synthetic Hostinger-style evidence. A real Cloudflare Access policy and key rotation, private ingress, authorized live mailbox collection and an encrypted backup and restore drill each require environment-specific evidence. The one-hour freshness window and thirty-minute download lifetime are pilot settings. [Open evidence](UNVERIFIED.md) · [Security boundaries](../SECURITY.md)
