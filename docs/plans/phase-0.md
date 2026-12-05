# Phase 0 · CyberZro Breach Desk

The first release gate is an offline foundation for a private incident desk. The first incident concerns a synthetic Hostinger mailbox forwarder. An analyst must be able to establish what the provider observed, whether a specific mitigation was verified, and what is known about message disclosure. Each conclusion has its own evidence.

## Scope and sequence

1. Record the repository baseline, authority boundary, source rights and unresolved deployment assumptions.
2. Specify the BZ-001 evidence and expected results for all eleven steps. Define the isolation checks before writing their database implementation.
3. Apply the first migration to an empty native PostgreSQL 17 database. Give the API and worker distinct unprivileged roles. Check tenant, principal and asset boundaries through real connections.
4. Run the manual check from a clean checkout and record the exact result. Stop for review before implementing the web, worker or export workflows.

## Schema boundary

The foundation holds organizations, principals bound to issuer and subject, memberships, asset-scope attestations, revocable action grants, assets, cases, observations and their evidence links. Provider keys belong to an organization and a source connection. A link must agree on both organization and asset. Database row policies must constrain reads, counts and guessed identifiers to current authorized scope. At this gate the runtime roles have read-only access to the foundation. The migration role owns the schema. A separate bootstrap credential creates the roles in the disposable cluster.

Phase 1 will add versioned evidence and source policies in storage, manual import identity, occurrences, case transitions, verifications, accepted ownership, handoff, transactional jobs and scoped exports before granting any runtime mutation. The fixture specifies those outcomes now. Implementing a fixture assertion against its manifest does not demonstrate a responder workflow.

## Authentication

The future Axum process validates an Access assertion before selecting an active local principal by exact issuer and subject. A trusted connection sets organization and principal within the request transaction before querying a case. Local settings carry a verified identity into SQL. They do not authenticate it. Runtime credentials belong only to those processes. The isolation suite uses dedicated test database logins and synthetic identifiers without an HTTP identity bypass. The future browser suite needs a separate test issuer, signer and build target.

## Fixture and identity rules

The synthetic adapter owns its event keys. Organization, source connection and event key identify the source event. A repeat delivery of the identical event leaves business state untouched. A changed payload under the same key requires revision review. An independently identified later creation opens a second occurrence. Ambiguous order requires a fresh configuration check. A real provider key requires documented stability before use. A future manual import will use a reviewed import ID and per-record identity.

The SQL gate preloads the three case visibility controls from the fixture identifiers. The eleven stimuli and their expected business outcomes remain available to the future browser suite. January 2026 timestamps are fixed scenario data. Test grant windows are relative to the disposable server clock so expiry and revocation checks remain reproducible.

## Offline gate

| Gate | Evidence required |
| --- | --- |
| Clean migration | Empty database, migration owner distinct from both runtime roles, transactional failure on SQL error |
| Isolation | Default deny, grants by asset and action, two tenants, same-connection reuse, revocation, and database rejection of invalid evidence links |
| Fixture | Reviewable BZ-001 stimuli and expected outcomes including weak proof, handoff, redaction, late replay and genuine recurrence |
| Handoff | Manual check entry point, pinned database major, tested versions, decisions, threat model, source registry, remaining production unknowns and actual results |

Use a disposable Unix-socket-only cluster. The phase requires no staff identities, production credentials, DNS changes, external delivery, provider accounts, model access or hosted database. Native infrastructure and a real browser/API workflow have their own later gates.
