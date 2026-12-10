#!/bin/sh
# promote-replica.sh — convert the local subscriber into a standalone
# primary, so the old publisher can be decommissioned. Assumes writes
# to the upstream are already stopped (so there's nothing to race
# against) and ~/.pgpass has upstream credentials.
#
# Steps performed here:
#   1. Verify the local replica is caught up to the publisher.
#   2. Drop the subscription locally (dissociated from the remote slot).
#   3. Drop the now-orphan replication slot on the publisher.
#   4. Publish the replicated tables from here.
#   5. Move the identity sequences past the copied rows.
#   6. Revert the disposable-replica tuning.
#   7. Show a manual checklist for /etc/hosts + worker reconfig.
#
# Idempotent: re-running after success is a no-op. Intended to be run
# on the replica box (the one that's becoming the new primary).
#
# Overridable via env: REMOTE_HOST, REMOTE_USER, REMOTE_DB, LOCAL_DB,
# SUBSCRIPTION, OFFLINE_PROMOTE.

set -eu

REMOTE_HOST="${REMOTE_HOST:-hopper}"
REMOTE_USER="${REMOTE_USER:-hopper}"
REMOTE_DB="${REMOTE_DB:-hopper}"
LOCAL_DB="${LOCAL_DB:-hopper}"
LOCAL_USER="${LOCAL_USER:-hopper}"
SUBSCRIPTION="${SUBSCRIPTION:-hopper_replica}"
OFFLINE_PROMOTE="${OFFLINE_PROMOTE:-0}"

die() { echo "error: $*" >&2; exit 1; }
log() { echo "==> $*"; }
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1091
. "$SCRIPT_DIR/replicated-tables.sh"

# Admin probe — same ladder as setup-replica.sh so this works cleanly on
# CachyOS (doas), FreeBSD (doas or sudo), Debian (sudo), or a box where
# the invoking user already has direct admin access.
if psql -U postgres -tAc 'SELECT 1' >/dev/null 2>&1; then
    ESCALATE=""
elif command -v doas >/dev/null 2>&1 && doas -n -u postgres psql -tAc 'SELECT 1' >/dev/null 2>&1; then
    ESCALATE="doas -n -u postgres"
elif command -v doas >/dev/null 2>&1 && doas -u postgres psql -tAc 'SELECT 1' >/dev/null 2>&1; then
    ESCALATE="doas -u postgres"
elif command -v sudo >/dev/null 2>&1 && sudo -n -u postgres psql -tAc 'SELECT 1' >/dev/null 2>&1; then
    ESCALATE="sudo -n -u postgres"
elif command -v sudo >/dev/null 2>&1 && sudo -u postgres psql -tAc 'SELECT 1' >/dev/null 2>&1; then
    ESCALATE="sudo -u postgres"
else
    die "no admin access to local postgres"
fi
if [ -z "$ESCALATE" ]; then
    admin() { psql -U postgres "$@"; }
else
    # shellcheck disable=SC2086
    admin() { $ESCALATE psql "$@"; }
fi

remote() { psql -h "$REMOTE_HOST" -U "$REMOTE_USER" -d "$REMOTE_DB" "$@"; }

# --- 1. Catch-up check -----------------------------------------------------
# Compare the subscriber's apply position to the publisher's current WAL
# LSN. They should be equal (or within a handful of bytes) since writes
# are stopped. Abort if the gap is large — something's still writing.

if ! admin -d "$LOCAL_DB" -tAc \
        "SELECT 1 FROM pg_subscription WHERE subname = '$SUBSCRIPTION'" | grep -q 1; then
    log "Subscription '$SUBSCRIPTION' already gone — nothing to drop."
    log "(If this is an unexpected second run, the promotion likely already happened.)"
    exit 0
fi

if [ "$OFFLINE_PROMOTE" = "1" ]; then
    log "OFFLINE_PROMOTE=1 — skipping publisher catch-up check"
    log "This is a disaster-recovery promotion; any unapplied publisher WAL is assumed lost."
else
    log "Checking replica catch-up vs $REMOTE_HOST"
    remote_lsn=$(remote -tAc "SELECT pg_current_wal_lsn()" | tr -d '[:space:]')
    local_lsn=$(admin -d "$LOCAL_DB" -tAc \
        "SELECT latest_end_lsn FROM pg_stat_subscription WHERE subname = '$SUBSCRIPTION' AND worker_type = 'apply' AND relid IS NULL" | tr -d '[:space:]')
    gap_bytes=$(admin -d "$LOCAL_DB" -tAc \
        "SELECT pg_wal_lsn_diff('$remote_lsn'::pg_lsn, '$local_lsn'::pg_lsn)" | tr -d '[:space:]')
    log "publisher wal_lsn:   $remote_lsn"
    log "subscriber applied:  $local_lsn"
    log "lag:                 $gap_bytes bytes"

    # Arbitrary threshold: 1 MB. With writes stopped we expect 0; allow a bit of
    # slop for housekeeping activity (autovacuum WAL, etc.).
    case "$gap_bytes" in
        -*) die "subscriber is AHEAD of publisher — something is very wrong" ;;
        *)  if [ "${gap_bytes:-1}" -gt 1048576 ]; then
                die "replica is $gap_bytes bytes behind — writes may still be active on the primary. Stop writers, wait, and re-run."
            fi ;;
    esac
fi

# --- 2. Drop subscription locally -----------------------------------------
# We set slot_name = NONE first so DROP SUBSCRIPTION doesn't try to remove
# the slot on the publisher over a (possibly flaky) network. We clean the
# remote slot explicitly in the next step.

log "Disabling and dropping local subscription '$SUBSCRIPTION'"
admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -v sub="$SUBSCRIPTION" <<'SQL'
ALTER SUBSCRIPTION :"sub" DISABLE;
ALTER SUBSCRIPTION :"sub" SET (slot_name = NONE);
DROP SUBSCRIPTION :"sub";
SQL

# --- 3. Clean up the remote slot ------------------------------------------
# Orphan slots retain WAL forever, which eventually fills the publisher's
# disk. Drop ours so the old primary can be decommissioned cleanly.

if [ "$OFFLINE_PROMOTE" = "1" ]; then
    log "OFFLINE_PROMOTE=1 — skipping remote slot cleanup on unreachable publisher"
else
    log "Dropping replication slot '$SUBSCRIPTION' on $REMOTE_HOST"
    slot_exists=$(remote -tAc \
        "SELECT 1 FROM pg_replication_slots WHERE slot_name = '$SUBSCRIPTION'" 2>/dev/null | tr -d '[:space:]')
    if [ "$slot_exists" = "1" ]; then
        remote -v ON_ERROR_STOP=1 -v slot="$SUBSCRIPTION" <<'SQL'
SELECT pg_drop_replication_slot(:'slot');
SQL
    else
        log "slot already absent — skipping"
    fi
fi

# --- 4. Make this database publishable ------------------------------------

# The replicated set as this database holds it (replicated-tables.sh), so
# replicas of the promoted primary carry what replicas of the old one did.
published=$(admin -d "$LOCAL_DB" -tA -c "$(replicated_tables_sql)" | paste -sd, - | sed 's/,/, /g')
[ -n "$published" ] || die "no replicable tables in schema '$REPLICA_SCHEMA'; this is not a replica"
log "Ensuring local publication '$SUBSCRIPTION' publishes $published"
pub_exists=$(admin -d "$LOCAL_DB" -tAc \
    "SELECT 1 FROM pg_publication WHERE pubname = '$SUBSCRIPTION'" | tr -d '[:space:]')
if [ "$pub_exists" = "1" ]; then
    admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c \
        "ALTER PUBLICATION \"$SUBSCRIPTION\" SET TABLE $published"
else
    admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c \
        "CREATE PUBLICATION \"$SUBSCRIPTION\" FOR TABLE $published"
fi

log "Granting hopper role REPLICATION for future subscribers"
admin -v ON_ERROR_STOP=1 -v role="$LOCAL_USER" <<'SQL'
ALTER ROLE :"role" WITH REPLICATION;
SQL

# --- 5. Move the identity sequences past the copied rows -------------------
# Logical replication copies rows, never sequence state: every identity column
# here (samples.id, names.id, reports.id, label_events.id) still has its
# sequence where schema.sql left it, and the first insert on the new primary
# would collide with a copied row. Set each to its column's max. Idempotent: a
# re-run sets the same values, and a promoted primary's own inserts only ever
# move max forward.
log "Moving $REPLICA_SCHEMA identity sequences past the copied rows"
admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 <<SQL
DO \$\$
DECLARE
    r    record;
    top  bigint;
BEGIN
    FOR r IN
        SELECT c.oid::regclass AS tbl, a.attname AS col
          FROM pg_attribute a
          JOIN pg_class c ON c.oid = a.attrelid
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = '$REPLICA_SCHEMA' AND c.relkind = 'r'
           AND a.attidentity <> '' AND NOT a.attisdropped
    LOOP
        EXECUTE format('SELECT max(%I) FROM %s', r.col, r.tbl) INTO top;
        IF top IS NOT NULL THEN
            PERFORM setval(pg_get_serial_sequence(r.tbl::text, r.col), top);
            RAISE NOTICE 'sequence for %.% set to %', r.tbl, r.col, top;
        END IF;
    END LOOP;
END \$\$;
SQL

# --- 6. Revert disposable-replica tuning ----------------------------------
# A read replica trades durability for throughput; a primary must be durable.
# Flip the pieces back. (full_page_writes stays off — setup.sh only ever turns
# it off on a copy-on-write filesystem, where the absence of in-place overwrite
# rules out torn pages for a primary just as it did for the replica.
# checkpoint_timeout stays at 30min too: that is what the publisher runs.)
log "Restoring synchronous_commit=on (this box is becoming a durable primary)"
admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
ALTER SYSTEM SET synchronous_commit = on;
SELECT pg_reload_conf();
SQL

# Reader parallelism: setup.sh pins max_parallel_workers_per_gather on the
# reader role so feed queries cannot starve the single-threaded apply worker
# for device queue. A primary has no apply worker to protect and does carry the
# reporting queries that parallelism exists for, so hand the knob back to the
# cluster default rather than leaving a role-level pin nobody remembers setting.
log "Restoring $LOCAL_USER parallelism to the cluster default"
admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 \
    -c "ALTER ROLE \"$LOCAL_USER\" RESET max_parallel_workers_per_gather" >/dev/null \
    || log "warning: could not reset $LOCAL_USER parallelism — do it by hand"

# ZFS: sync=disabled -> standard. Best-effort and a no-op inside a jail (see the
# manual note below) or on non-ZFS boxes.
log "Reverting disposable-replica ZFS tuning"
PGDATA=$(admin -tAc 'SHOW data_directory' 2>/dev/null | tr -d '[:space:]') \
    "$SCRIPT_DIR/zfs-tune.sh" revert \
    || log "warning: could not revert ZFS tuning — do it by hand: zfs set sync=standard <pgdata dataset>"

# Check whether any primary-only indexes skipped on the replica are absent so
# the operator knows to rebuild them (store.Upgrade handles queue_newest and
# scans_describable automatically on hopper start; others come from schema.sql).
missing_primary_idxs=''
for idx in ${REPLICA_SKIP_INDEXES:-}; do
    have=$(admin -d "$LOCAL_DB" -tAc \
        "SELECT 1 FROM pg_indexes WHERE schemaname = '$REPLICA_SCHEMA' AND indexname = '$idx'" \
        2>/dev/null | tr -d '[:space:]')
    if [ "$have" != "1" ]; then
        missing_primary_idxs="$missing_primary_idxs $idx"
    fi
done
missing_primary_idxs="${missing_primary_idxs# }"

# --- 7. Manual steps left ------------------------------------------------
cat <<EOF

==> Database side of promotion complete.

What's left (manual):

  0. If this replica is a Bastille jail, revert the pool's durability tuning
     ON THE HOST (a jail can't set host ZFS props):
       zfs set sync=standard logbias=latency <pool>/<pgdata dataset>
     (and, if you had set them for a disposable replica, restore fsync=on /
     full_page_writes accordingly, then restart postgres).

  1. /etc/hosts on every machine that writes 'hopper':
     point 'hopper' at THIS host's IP (was: $REMOTE_HOST's IP).
     Check current mapping with:  getent hosts hopper

  2. Decommission or read-only the old primary so stray clients can't
     write to it:
       doas bastille service <old-primary-jail> postgresql stop

  3. Resume hopper workers (forager, analyzers). They should now connect
     to THIS host via the updated 'hopper' hostname.

  4. Smoke-test: run a tiny ingest and confirm it shows up:
       psql -h hopper -U hopper -d hopper -c 'SELECT max(id) FROM $REPLICA_SCHEMA.samples'
       psql -h hopper -U hopper -d hopper -c 'SELECT count(*) FROM $REPLICA_SCHEMA.locations'

  5. Optional: set up reverse replication so the old primary becomes the
     warm replica going forward (publish from here, subscribe there).
EOF
if [ -n "$missing_primary_idxs" ]; then
    cat <<EOF

  6. Rebuild primary-only indexes that were slimmed on the replica:
       missing: $missing_primary_idxs
     (hopper recreates queue_newest and scans_describable on startup; create
     any remaining ones CONCURRENTLY from store/schema.sql.)
EOF
fi
cat <<EOF

If anything looks wrong, the old primary is still intact and unchanged —
flip /etc/hosts back and you're rolled back.
EOF
