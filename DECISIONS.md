# Phase 0 decisions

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
