# Breach Desk decisions

## Phase 2

| Decision | Reason and trade-off |
| --- | --- |
| Refresh Cloudflare keys in a separate service | The API and worker remain local-only. The HTTPS updater publishes the current key set atomically once a minute. The API accepts keys for up to ten minutes since the last refresh, then fails closed. |
| Keep metrics private and aggregate | The HTTP counters use a Unix socket. Database gauges are read by a monitoring login that cannot select records. The single incident-desk origin can report coarse health without labels for cases, users or mailboxes. |
| Seal base backups and archived WAL for a separate recovery recipient | The source host only needs the recipient's public certificate. A separate host verifies and decrypts the backup for point-in-time recovery. Trust also depends on independent archive custody and the approved backup digest. |
| Reconcile from an independently retained ledger | Recovery can predate an erasure or revocation. Replaying independently authorized records before runtime logins are enabled preserves those decisions. Old export snapshots and artifacts are cleared as part of reconciliation. |

## Phase 1

| Decision | Reason and trade-off |
| --- | --- |
| Serve the Next.js static export and Rust API from one authenticated loopback origin | Static pages contain the interface. Every operator-specific read goes through the scoped API. Keeping the interface and downloads on one origin lets the browser enforce the same session and CSP throughout the workflow. |
| Carry source and evidence identity into the case | A synthetic event key is scoped by tenant and connection. A reviewed manual batch uses a UUID and record ordinal. Changed payloads become reviewable revisions. A proven later creation opens another occurrence. Timing ambiguity requests a fresh inspection. |
| Generate each export from a versioned snapshot in PostgreSQL | Both formats share typed facts. The executive format stores only the facts it needs. A scoped worker renders the snapshot and the download reevaluates grants, requester, source rights and expiry. Physical cleanup and encrypted artifact storage belong to the operations gate. |
| Require a fresh and complete current-configuration check | The exact mailbox and destination must match. The check must follow the relevant action or observation and fall within one hour of the evidence clock. The pilot accepts millisecond precision or coarser instants. Changing the horizon requires reviewing source collection semantics. |
| Keep the test issuer and simulated evidence clock in a distinct executable | The release binary validates a pinned Cloudflare team issuer. The local browser gateway exercises signed sessions and native downloads. Token, grant and lease checks use real time. |
| Preserve historical cases with an unproven rule identity | The migration leaves old cases and linked evidence readable. Their mutation and export controls remain disabled until a source and rule can be established. |

## Phase 0

| Decision | Reason and cost |
| --- | --- |
| Base the work on the existing GitHub repository | The baseline contains a two-line README describing a personal breach-checking tool. Its wording is preserved. The added section identifies the private staff-desk scope and the local gate. The operator selected a public review branch for this synthetic foundation. |
| Use native PostgreSQL 17 and a standard-library test runner | PostgreSQL can exercise real role membership, row security, transactions and foreign keys. A throwaway local cluster makes the gate repeatable offline. Maintaining a separate simulated database would duplicate these semantics. |
| Require both organization and asset on evidence links | An organization-only constraint accepts links between unrelated mailboxes in the same tenant. The additional composite keys and indexes enforce the tighter invariant even during privileged imports. |
| Evaluate current grants through one SQL predicate | The API and worker share an audited check for active membership, live delegation and valid asset-scope verification. A dedicated non-login function owner reads only required authorization columns. Its search path and grants are tested. This adds a role and avoids exposing delegation records to application queries. |
| Keep fixture identity at source-connection scope | A stable synthetic event key can recur in a second tenant. The unique key covers organization, connection and source event. Delivery retries, payload revisions and genuine later occurrences require separate business handling in Phase 1. |
| Reuse one BZ-001 manifest for review and SQL seeding | The report, check suite and future implementation can reference the same identifiers. Separate authority and case tables let the SQL tests include hidden controls without inventing business transitions. |
| Introduce application dependencies with their first implementation | Phase 1 will use a Rust workspace with Axum and a strict TypeScript Next.js static export served same-origin. Rust and frontend lockfiles, dependency review and builds enter the gate with that code. Phase 0 needs only PostgreSQL and Python. |

## Plugin fit

| Plugin | Use for this project |
| --- | --- |
| GitHub | Established repository visibility and baseline. The authorized public branch carries only the synthetic foundation. |
| Firecrawl | Read the official PostgreSQL row-security and transaction-setting documentation and Hostinger's public help pages. Only public documentation was sent to this tool. |
| Plugin Management | Used for capability discovery. The gate has no plugin or account dependency. |
| Product Design | Phase 1 can use the queue, ownership and handoff fixture to audit the responder journey. |
| Website Design | Phase 1 can use the static shells to assess keyboard focus, information density, dark and light contrast and narrow-screen behavior. |
| Neon | A future hosting evaluation can compare role privileges, connection-pool behavior and restore guarantees against the native suite. The current gate runs locally. |
| NVIDIA Skills | A future evaluation can compare local prose drafting with deterministic templates after the core product passes. BZ-001 runs with AI disabled. |
