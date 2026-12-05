# Sign off the Breach Desk staging environment

This gate starts after the native deployment in the [staging setup guide](README.md). It requires the approved Linux origin, the one staging hostname, an Access application managed by the approved Cloudflare organization, and a staging backup destination with independent custody. Use synthetic cases throughout these checks.

## Run the read-only checks

Run the host check as a privileged staging operator from the root-owned release on the origin. It needs systemd, `ss`, `runuser` and the native PostgreSQL client. The default paths and service names match the supplied units. The checker uses the separate `breach-monitor` peer login for its read-only PostgreSQL checks. Use `--help` for nondefault paths and ports. Keep the reports with the staging record.

```sh
sudo /usr/bin/python3 /opt/breach-desk/current/tools/check_staging.py host \
  --hostname desk.example.test \
  --issuer https://your-team.cloudflareaccess.com > host-check.json
```

The host check covers service identities and timer state, listener ownership, unsigned denial on four paths, the Unix metrics endpoint, key cache age, PostgreSQL monitoring privileges, WAL archiver status, and a recent local backup file. The recent-file check uses the daily backup schedule and a configurable 36-hour default threshold. The recovery drill establishes whether the retained backup can be used.

From outside the origin network, run the edge check against the same approved hostname. It makes four unauthenticated HTTPS GETs, one each for the shell, queue, identity API and export route. Each must return the configured Cloudflare team's login redirect scoped to this hostname. The checker performs TLS validation, never follows redirects, and excludes redirect query strings from output.

```sh
python3 tools/check_staging.py edge \
  --hostname desk.example.test \
  --issuer https://your-team.cloudflareaccess.com > edge-check.json
```

Both commands emit per-check JSON and exit 0 only when every check passes. `fail` means the observed behavior missed the expected result. `unavailable` means the check could not obtain evidence, for example because the service manager, local socket, key file or TLS connection was unavailable. Keep the tenant and case data synthetic while investigating an unexpected result. For an unexpected edge response, inspect the Access application scope, redirect policy and tunnel routing on the approved host.

## Record the checks that require operator evidence

| Staging check | How to verify | Record |
| --- | --- | --- |
| Deployment identity | Record the deployed commit and host or environment identifier. Confirm both reports target the same approved staging hostname. | Commit, environment reference, UTC timestamps and both JSON reports. |
| Named-user Access and security key | Sign in with an approved operator using the required security key. In separate sessions attempt access with an unlisted account and with only the mailbox or email-code path. Verify the approved operator's independent recovery procedure with the configured identity provider. | Positive and negative outcomes and policy reference. Keep identities and authentication evidence private. |
| Session revocation | Sign in as a synthetic staging operator, offboard that one operator through the approved staff procedure, then retry the queue and a previously issued export in the same session. | Both outcomes and offboarding event reference. |
| Alternate ingress | Check tunnel rules for one exact staging hostname and a terminal 404. From a vantage point approved by the host owner, verify that the origin listener and database cannot be reached directly. Inspect alternate routes under the same operator's authority. | Ingress rule output and network-control evidence. |
| Backup recovery | Restore a retained base backup and archived WAL to a named point on an isolated host. Reconcile a synthetic case erasure, a grant revocation and offboarding. Verify an unrelated tenant survives and old export jobs are invalidated. | Backup and ledger digest references, reached target, observed recovery-point gap and elapsed time. |

A complete staging sign-off includes both automated reports and the operator evidence above. Keep the live reports and recovery records in the operational system. The repository contains only a synthetic fixture transcript. Live Hostinger intake starts after sign-off and separate approval of the specific product, mailbox scope, evidence source and retention. [Recovery runbook](RESTORE.md) · [Open project gates](../docs/UNVERIFIED.md)

## Reproduce the synthetic gate

Build the application with the [Phase 1 command](../README.md), then run the following using the same PostgreSQL binaries and Cargo target directory.

```sh
AI_ENABLED=false PG_BINDIR=/usr/lib/postgresql/17/bin python3 tools/check_staging_fixture.py
```

The fixture uses a locally trusted TLS test edge, native Rust API and worker processes, native PostgreSQL, a real Unix metrics socket and encrypted backup artifacts. It simulates systemd unit state and Cloudflare edge responses. [Synthetic test output](../eval/results/staging-gate/fixture.txt)
