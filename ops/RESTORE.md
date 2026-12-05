# Recover an isolated PostgreSQL instance

A physical base backup and encrypted WAL are required for point-in-time recovery. The backup helper runs `pg_basebackup -X stream` and `pg_verifybackup` before sealing the archive with OpenSSL CMS AES-256-GCM. PostgreSQL calls the WAL helper for each archive object. Both publish completed files atomically. Keep each cluster in its own archive namespace. Keep the independently verified backup digest, restore point or recovery target, archive inventory and recipient certificate fingerprint with the recovery record. Restrict write access and transfer the encrypted artifacts to separate storage. Recipient encryption provides confidentiality and tamper detection. Provenance also depends on trusted custody of the digest and archive.

The offline recovery ledger holds authorized post-target removals and revocations. The source of record must survive independently of the database and cover the chosen target through the reopen decision. Use UUIDs, keep the ledger restricted and verify its digest through an independent channel. The currently supported entries are:

| Kind | Required fields in addition to `kind` |
| --- | --- |
| `offboard` | `principal` |
| `revoke_membership` | `org`, `principal` |
| `revoke_grant` | `org`, `grant` |
| `revoke_verification` | `org`, `asset`, `verification` |
| `erase_case` | `org`, `case` |

Case erasure deletes the target case, its history, and observations exclusive to that case. Shared observations stay linked to surviving cases. Reconciliation drops restored export jobs and artifacts so an old report cannot be reissued. This workflow has no external deliveries. If delivery is introduced later, add receipt reconciliation before enabling worker execution after a restore.

1. Keep the recovered host off the public network with the API, worker and tunnel stopped. Prepare a new data path, a DBA-only Unix socket directory, a recovery-only `pg_hba.conf` allowing only the recovery DBA over peer authentication, and a private workspace for decrypting. Mount verified encrypted artifacts and the recovery key privately. The command refuses an existing data directory.

```sh
python3 tools/recovery.py unpack --pg-bindir /usr/lib/postgresql/17/bin \
  --backup /recovery/input/base.cms --sha256 "$VERIFIED_BACKUP_SHA256" \
  --data /recovery/cluster --certificate /recovery/keys/recipient.crt \
  --private-key /recovery/keys/recipient.key
```

2. Add `recovery.signal` and create a PostgreSQL recovery override. Use a reviewed named restore point or explicit timeline and time target. Override any copied paths or settings for logging, archiving and replication. Use only the verified encrypted archive for `restore_command`. Keep the restored instance socket-only with `archive_mode=off`. The test used `recovery_target_action=promote` and waited for recovery to finish before reconciliation.

```conf
listen_addresses = ''
unix_socket_directories = '/recovery/socket'
unix_socket_permissions = 0700
hba_file = '/recovery/pg_hba.conf'
archive_mode = off
archive_command = ''
restore_command = '/usr/bin/python3 /opt/breach-desk/current/tools/recovery.py restore-wal --archive /recovery/input/wal --certificate /recovery/keys/recipient.crt --private-key /recovery/keys/recipient.key --output "%p" "%f"'
recovery_target_name = 'approved_restore_point'
recovery_target_action = 'promote'
```

3. Confirm the expected recovery target in PostgreSQL logs and wait for `SELECT pg_is_in_recovery()` to return `false`. Disable every login that inherits an API or worker role. Keep the DBA-only connection rules in place. For the supplied service account names, run `ALTER ROLE desk_api NOLOGIN; ALTER ROLE desk_worker NOLOGIN;`. Apply the independently reviewed ledger.

```sh
python3 tools/recovery.py reconcile --pg-bindir /usr/lib/postgresql/17/bin \
  --socket /recovery/socket --port 5432 --user postgres --database breach_desk \
  --data /recovery/cluster --ledger /recovery/input/approved-ledger.json \
  --sha256 "$VERIFIED_LEDGER_SHA256"
```

4. Verify the expected case and evidence removals, independent tenant controls, offboarding, revoked grants and absence of pre-restore export jobs. Compare against the external ledger and record the reached target, lost-write window and elapsed recovery time. Restart production services only after authorizing credential and role changes, WAL archive lineage and a new encrypted backup. Keep the previous origin and its archive in approved custody. If any check fails, leave the restored instance isolated and repeat from verified artifacts in a new directory.

[PostgreSQL 17 point-in-time recovery](https://www.postgresql.org/docs/17/continuous-archiving.html) · [Backup verification](https://www.postgresql.org/docs/17/app-pgverifybackup.html) · [Phase 2 drill](../docs/phase-2-report.md)
