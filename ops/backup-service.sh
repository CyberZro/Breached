#!/bin/sh
set -eu

work=/var/lib/breach-desk-backup
stamp=$(date -u +%Y%m%dT%H%M%S%NZ)
exec /usr/bin/python3 /opt/breach-desk/current/tools/recovery.py backup \
    --pg-bindir "$PG_BINDIR" --socket "$DATABASE_SOCKET" --port "$DATABASE_PORT" \
    --user desk_backup --database breach_desk --scratch "$work" \
    --certificate "$BACKUP_CERTIFICATE" --output "$work/breach-desk-$stamp.cms"
