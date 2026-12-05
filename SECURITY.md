# Breach Desk threat model

## Phase 2 staff access and recovery

The release verifier resolves RS256 keys by `kid` from an issuer-bound cache published atomically by the separate HTTPS updater. The origin rejects missing, stale and mismatched keysets. The publisher uses the configured Cloudflare team's exact certificate URL and system TLS verification. Release requests also require the configured HTTP host, and writes require the configured origin. The tunnel template allows one host and denies unmatched ingress. The service templates separate API, worker, key refresh, backup and tunnel identities.

Latency metrics use a local Unix socket. Database aggregates require a separate role without direct case or evidence reads. Encrypted base backups and WAL use a public recipient certificate on the source host. The private recovery key stays separate. Point-in-time recovery runs with private local access, archiving disabled and runtime logins disabled at reconciliation. An independently reviewed ledger reapplies erasures and revocations before the system reopens. [Staging instructions](ops/README.md) · [Recovery runbook](ops/RESTORE.md)

## Phase 1 runtime boundaries

The API and worker require `AI_ENABLED=false`, separate unprivileged PostgreSQL logins and a local Unix socket. The API binds to loopback and validates the Access assertion on both static routes and API calls. A single trusted RSA key, team issuer and application audience are configured at process start. The preprovisioned principal and membership must still be active on each request. Writes check the browser's exact origin. Data responses are private and uncached and the static build supplies script hashes for the CSP.

PostgreSQL enforces grants on individual assets and actions. The API receives narrowly scoped case mutations, and the worker receives status and artifact updates on authorized jobs. Source policies separately gate intake, current-configuration checks and export. A check about another mailbox requires authority on that mailbox as well. A rejected comparison can leave a reason in the case history while its detailed evidence remains restricted.

Requests bind the current operator inside a short transaction. Case views and export capture use one consistent read snapshot. New worker and download requests reevaluate the operator, grant, source and expiry. A metadata-only dispatcher leases work for 30 seconds, fences updates by generation and moves exhausted work to review after four attempts. The download lifetime is 30 minutes. Revocation blocks subsequent retrieval. A recipient may already hold a downloaded copy.

The test gateway exists only in the local acceptance harness. It strips caller-supplied assertion headers and forwards the signed test session for navigations, API requests and native downloads. Only the explicit test origin accepts that issuer and a fixture evidence clock. The release binary rejected the same signed test session. Keep runtime credentials and privileged migration access separate. With direct control of an API database credential a caller can supply the transaction identity settings.

Phase 1 exercises this boundary on synthetic data. Production key rotation, tunnel and ingress policy, retention and physical removal of expired artifacts, encrypted storage and a measured restoration remain open. [Phase 1 verification](docs/phase-1-report.md) · [Release gates](docs/UNVERIFIED.md)

## Phase 0 foundation

The protected assets are case metadata, source observations, evidence links and delegation records. Trust crosses from a named operator to a future HTTP service, from that service to the database, and from an evidence source to an analyst. The executable foundation covers the database boundary.

| Failure mode | Control exercised or designed | Remaining boundary |
| --- | --- | --- |
| A caller supplies another tenant's object ID or requests a total | Forced row security applies to every foundation table. Reads and counts require the active principal, membership, organization, asset, action, and a live scope verification. The suite uses two independent runtime logins. | HTTP handlers must map hidden and missing IDs to indistinguishable responses and compute counts inside the authorized query. |
| A responder may see a case summary but lacks evidence permission | Observations require `view_evidence`. Links require that grant and `read_case`. Tests use two responders with different rights on the same tenant. | Future exports must enforce field-level redaction and recheck rights at download. |
| An importer links facts across tenants or mailboxes | Composite foreign keys bind case, observation, organization and asset. Native tests attempt both invalid links as the privileged fixture loader. | Future import APIs must expose stable errors and keep database constraint details out of client responses. |
| A pooled connection reuses an identity | Request context uses transaction-local UUIDs with a default-deny result for missing context. Tests reuse the same backend after commit and rollback and switch tenants. | The trusted service must set both values on every request in a new read-committed transaction. Session-level identity settings and long-lived transaction snapshots violate this design. |
| A service account can change its own grants | Runtime roles have read access to authorized operational rows. A non-login policy owner can read only the authorization columns used by its fixed SQL function. Tests exercise denied writes and denied role assumption. | Anyone who controls a runtime database credential can set the request context. Keep credentials exclusively in trusted API and worker processes, parameterize SQL, and keep database access private. |
| Authority expires or is revoked during work | The next request evaluates principal, membership, action grant, validity window and asset verification against current committed rows. | Future jobs and exports need execution-time reauthorization, bounded leases and reconciliation. An already running statement uses its existing snapshot. |
| A provider event is interpreted as proof that mail was disclosed | BZ-001 preserves the creation record, independent owner statement, access context, reported action, scoped verification and unresolved impact. | A live collector needs approved provenance, evidence access and rights before intake. |

## Identity and test boundary

Production design uses a Cloudflare Access assertion validated at the origin. Pin the team issuer, application audience and permitted signing algorithm. Use trusted signing keys, bounded rotation handling and time validation. Look up the exact verified issuer and subject in a preprovisioned active local principal. Enforce the account, approved operator identities, security-key policy and recovery path in staging. The design places a private database behind a loopback-bound API and an outbound tunnel.

The database gate creates temporary logins and fixture rows directly in a fresh, socket-only cluster. The public migration creates no identities, passwords, demo data or HTTP authentication switch. The synthetic issuer is a reserved test hostname in the fixture loader. The later browser integration suite requires a separate test build with its own signing key and issuer. The release binary must reject every test assertion even when someone supplies test configuration or fixture headers.

The cluster bootstrap and migration credentials are privileged. Keep them separate from the runtime logins. PostgreSQL documents that superusers and roles with `BYPASSRLS` bypass row security, and referential-integrity checks can reveal facts across policy boundaries. Authority checks, restricted table grants and tenant-qualified keys address different parts of this problem. [PostgreSQL row security](https://www.postgresql.org/docs/17/ddl-rowsecurity.html) · [Transaction-local settings](https://www.postgresql.org/docs/17/sql-set.html)

## Recovery

Each local gate owns its temporary cluster and cleans it up on exit. A failed shutdown preserves its directory. Production recovery requires an encrypted backup, a restore into isolation with outbound work disabled, and replay of deletions, revocations and ambiguous deliveries before reopening. The selected origin and a measured restore drill are open gates.
