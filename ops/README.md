# Stage the staff desk

Use a dedicated Linux host or staging VM with native PostgreSQL 17, Python 3.12 or later, OpenSSL 3.5 and a supported Cloudflare Tunnel client. The observed test versions are in the [Phase 2 report](../docs/phase-2-report.md). The commands below assume a staging host reserved for this service and a privileged operator with separately approved access.

## Prepare the native services

1. Build from the locked repository using the [development instructions](../README.md). Stage `breach-api` and `breach-worker` in `/opt/breach-desk/current/bin`, `web/out` as `/opt/breach-desk/current/web`, and the `tools` and `ops` directories under the same release. Keep files root-owned. Use a versioned directory for each release and update the `current` symlink after review.
2. Create separate system users and matching groups `breach-api`, `breach-worker`, `breach-keys`, `breach-backup`, `breach-tunnel` and `breach-monitor` with no interactive shell. Copy the sample environment files under `/etc/breach-desk`. Set the approved team issuer, application audience and hostname. Restrict configuration and tunnel credential files to root and the service group that needs them.
3. Bootstrap a fresh dedicated PostgreSQL cluster as its DBA. Run the following in order with `ON_ERROR_STOP=1`. The included roles command expects the database name `breach_desk`.

```sh
psql -X -v ON_ERROR_STOP=1 -d postgres -f db/bootstrap.sql
createdb --owner=bz_migrator breach_desk
psql -X -v ON_ERROR_STOP=1 -d breach_desk -c 'SET ROLE bz_migrator' -f db/migrations/0001_foundation.sql -f db/migrations/0002_incident_workflow.sql
psql -X -v ON_ERROR_STOP=1 -d breach_desk -f ops/sql/monitoring.sql -f ops/sql/service_roles.sql
```

Review the [PostgreSQL templates](examples) for socket-only access and peer mappings. Install the public backup recipient certificate on the origin. Give the PostgreSQL OS account a private `/var/lib/breach-desk-wal` directory and put backup scratch on a filesystem with appropriate encryption and capacity. The base backup and WAL archive must reach independent storage under the approved retention policy. The restore private key stays in separate recovery custody. The repository ships neither a live credential nor a storage destination. [Recovery runbook](RESTORE.md)

## Verify Access and Tunnel before exposing a hostname

1. In staging, configure a self-hosted Cloudflare Access application for the exact approved desk hostname. Restrict access to specifically named accounts from the approved Cloudflare organization and require an enforceable security-key policy. Test approved staff, an unlisted account member, a mailbox-only identity and recovery with the operator's independent method. Record the application audience and exact Cloudflare team issuer.
2. Create the outbound tunnel under separate service credentials. Use the [ingress template](examples/tunnel.yml) with the approved hostname and terminal 404 rule. Confirm the intended host matches Axum and an unrelated host matches the 404 rule.

```sh
cloudflared tunnel --config /etc/breach-desk/tunnel.yml ingress validate
cloudflared tunnel --config /etc/breach-desk/tunnel.yml ingress rule https://desk.example.test/api/v1/me
cloudflared tunnel --config /etc/breach-desk/tunnel.yml ingress rule https://alternate.example.test/
```

3. Install the reviewed [systemd units](systemd) to `/etc/systemd/system`. Verify them on the selected host. Start the key updater before admitting staff.

```sh
systemd-analyze verify /etc/systemd/system/breach-desk-*.service /etc/systemd/system/breach-desk-*.timer
systemctl daemon-reload
systemctl start breach-desk-access-keys.service
systemctl enable --now breach-desk-access-keys.timer breach-desk-api.service breach-desk-worker.service
systemctl start breach-desk-backup.service
systemctl enable --now breach-desk-backup.timer
ss -ltn
curl -i http://127.0.0.1:3137/queue/
```

Expect the loopback listener, an HTTP 401 from unsigned direct navigation and PostgreSQL on a Unix socket. Check firewall rules and check direct origin addresses from outside the host. In staging, start the tunnel after confirming those results. Confirm Access protects the shell, API and download paths and an alternate route fails. Review original response headers, active-session offboarding and key cache updates before accepting real evidence. [Cloudflare assertion validation](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) · [Cloudflare MFA policy](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/mfa-requirements/)

Use the [staging sign-off](STAGING.md) to run the read-only host and external checks and record named-operator and recovery evidence before admitting live cases.

## Monitor and roll back

Run the following checks on the origin. Keep the metrics socket and database monitoring credential private.

```sh
sudo -u breach-api curl --unix-socket /run/breach-desk-api/metrics.sock http://localhost/metrics
sudo -u breach-monitor psql -X -d breach_desk -U desk_monitor -c 'SELECT * FROM desk.operational_metrics();'
systemctl show breach-desk-access-keys.service breach-desk-backup.service -p Result -p ExecMainStatus
sudo -u postgres psql -X -d postgres -c 'SELECT archived_count, last_archived_time, failed_count FROM pg_stat_archiver;'
```

Track age of the key cache, backup age, archive failures and latest successful restore drill. The queue and verification metrics are aggregate gauges over current records. The observation age describes the newest collected evidence. Source completeness and external-send outcomes await their respective integrations.

For a staging rollback stop the tunnel first, then the API and worker. Preserve the database, key custody, independent recovery ledger, backup and WAL archive. Switch the application symlink only to a version compatible with the current schema and its key-cache settings. Recheck the access and isolation results before resuming traffic.
