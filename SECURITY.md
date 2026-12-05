# Phase 0 threat model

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
