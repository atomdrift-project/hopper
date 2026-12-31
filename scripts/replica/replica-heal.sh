#!/bin/sh
# replica-heal.sh — keep a logical replica alive across schema drift that breaks
# apply but is safe to fix deterministically from the publisher's catalog.
#
# Logical replication does not replicate DDL, so the subscriber's apply worker
# dies (and, with disable_on_error=true, disables the subscription) when the
# local schema cannot accept what the publisher sends. The healer reconciles
# these changes against the publisher's live catalog:
#   1. a newly ADDed published column the local table lacks; or
#   2. a column the publisher publishes PLAIN while it is still STORED-generated
#      locally — you cannot write a replicated value into a generated column; or
#   3. a whole published table that does not exist locally at all — e.g. a table
#      added to the publication between deploys (the gap that silently broke
#      'sightings': published on the master, never created here, so every reader
#      query hit "relation does not exist" while replication reported itself
#      healthy). It is recreated from the publisher's live catalog — columns plus
#      the primary key, which is the replica identity apply needs for streamed
#      UPDATE/DELETE — then the subscription REFRESHes to add the relation and
#      copy_data backfills it; or
#   4. the publisher widens the allowed scanner ID range on verdicts.
# This script restores LIVENESS by reconciling exactly those cases, then
# re-enables (and, for case 3, REFRESHes) the subscription.
#
# Before any of that it keeps the publication itself current: the publisher's
# publication is reconciled to the replicated set (replicated-tables.sh: every
# logged table in REPLICA_SCHEMA but UNREPLICATED_TABLES), so a table hopper
# creates there reaches the replica through case 3 on the next run, with no
# deploy step. Logical replication carries no DDL; this is what carries it.
# A table case 3 creates is owned by its schema's owner, as setup.sh's
# schema.sql tables are, so the readers that log in as that role can read it.
#
# HEAL_MODE=setup is setup.sh's call: reconcile the publication and the schema,
# and leave the subscription, which setup.sh holds disabled under its
# maintenance flag, to setup.sh.
#
# Design / scope (read before extending):
#   * LIVENESS, not parity. The job is "every published column exists locally
#     with a compatible type, in a table apply can write" so the worker can run.
#     The canonical schema (secondary indexes, CHECK/FK constraints, NOT NULL)
#     is store/schema.sql, which setup.sh runs only on a replica without the
#     schema. Other constraints and type changes reach existing replicas
#     through operator-run migrations.
#   * BOUNDED, LOSSLESS HEALS ONLY — the cases above.
#     ADD COLUMN (nullable / non-volatile default), ALTER COLUMN ... DROP
#     EXPRESSION, and CREATE TABLE (empty, from the publisher's catalog) are all
#     metadata-only fast operations that never rewrite or drop existing data.
#     A scanner range replacement uses NOT VALID to avoid scanning old rows.
#     Real migrations — drops, renames, true type changes — are never guessed:
#     it alerts and leaves the subscription disabled for a human + the next
#     deploy.
#   * VERSION-INDEPENDENT. It reads the publisher's live catalog as the source
#     of truth (not a migration list), so it consumes any future column or table
#     add — even ones newer than anything deployed here. No hopper binary needed.
#   * SAFE-BY-DEFAULT. It never disables a subscription merely because the
#     publisher was unreachable; disabled subscriptions with no healable drift
#     are retried with backoff, without skipping transactions or recopying data.
#     Use the maintenance flag to deliberately hold a subscription disabled.
#
# Runs as the postgres superuser (local admin) on a schedule (systemd timer on
# Linux, cron inside the FreeBSD jail). Idempotent; cheap when there's no drift.
#
# Overridable via env: REMOTE_HOST, REMOTE_USER, REMOTE_DB, LOCAL_DB,
# PUBLICATION, SUBSCRIPTION (auto-detected when unset), PGPASSFILE,
# HEAL_STATE_DIR, HEAL_ALERT_CMD, HEAL_LOCK_TIMEOUT, HEAL_MODE, REPLICA_SCHEMA.

set -eu

# The replicated set: replicated-tables.sh in a checkout, or the copy
# install-heal.sh puts beside the installed healer.
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
for tables_sh in "$SCRIPT_DIR/replicated-tables.sh" "$SCRIPT_DIR/hopper-replicated-tables.sh" ""; do
    [ -r "$tables_sh" ] && break
done
[ -n "$tables_sh" ] || { echo "replica-heal: replicated-tables.sh not found beside $0; re-run install-heal.sh" >&2; exit 1; }
# shellcheck disable=SC1090
. "$tables_sh"

HEAL_MODE="${HEAL_MODE:-}"
case "$HEAL_MODE" in
    ""|setup) ;;
    *) echo "replica-heal: HEAL_MODE must be empty or 'setup', got '$HEAL_MODE'" >&2; exit 1 ;;
esac

REMOTE_HOST="${REMOTE_HOST:-hopper-db}"
REMOTE_USER="${REMOTE_USER:-hopper}"
REMOTE_DB="${REMOTE_DB:-hopper}"
LOCAL_DB="${LOCAL_DB:-hopper}"
PUBLICATION="${PUBLICATION:-hopper_replica}"
SUBSCRIPTION="${SUBSCRIPTION:-}"
PGPASS="${PGPASSFILE:-$HOME/.pgpass}"
HEAL_STATE_DIR="${HEAL_STATE_DIR:-$HOME/.hopper-replica-heal}"
# Optional notifier: invoked as `$HEAL_ALERT_CMD <severity> <message>` on heal
# (severity=info) and on conditions needing a human (severity=warn). Unset =
# log only (journald/cron capture stdout+stderr regardless).
HEAL_ALERT_CMD="${HEAL_ALERT_CMD:-}"
# DDL lock wait. ADD COLUMN needs a brief ACCESS EXCLUSIVE lock; cap the wait so
# we never hang behind a long reader. Drift is rare, so a miss just retries next run.
HEAL_LOCK_TIMEOUT="${HEAL_LOCK_TIMEOUT:-15s}"

ts() { date '+%Y-%m-%dT%H:%M:%S%z'; }
log()  { printf '%s replica-heal: %s\n'        "$(ts)" "$*"; }
warn() { printf '%s replica-heal: WARN %s\n'   "$(ts)" "$*" >&2; }
die()  { printf '%s replica-heal: ERROR %s\n'  "$(ts)" "$*" >&2; exit 1; }

validate_ident() {
    case "$2" in
        ""|[!A-Za-z_]*|*[!A-Za-z0-9_]*) die "$1 must be a simple identifier, got '$2'" ;;
    esac
}
validate_ident PUBLICATION "$PUBLICATION"
[ -n "$SUBSCRIPTION" ] && validate_ident SUBSCRIPTION "$SUBSCRIPTION"

mkdir -p "$HEAL_STATE_DIR" 2>/dev/null || die "cannot create state dir $HEAL_STATE_DIR"

# --- Maintenance gate ------------------------------------------------------
# setup.sh / rebuild.sh create this flag while they deliberately disable the
# subscription; healing through a rebuild would fight them. Bail quietly. The
# flag is setup.sh's own when it calls with HEAL_MODE=setup.
if [ -z "$HEAL_MODE" ] && [ -e "$HEAL_STATE_DIR/maintenance" ]; then
    log "maintenance flag present ($HEAL_STATE_DIR/maintenance) — skipping"
    exit 0
fi

# --- Single instance (portable mkdir lock; steals a dead lock) --------------
LOCK="$HEAL_STATE_DIR/lock"
if ! mkdir "$LOCK" 2>/dev/null; then
    oldpid=$(cat "$LOCK/pid" 2>/dev/null || true)
    if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
        log "another instance (pid $oldpid) running — skipping"
        exit 0
    fi
    rm -rf "$LOCK" 2>/dev/null || true
    mkdir "$LOCK" 2>/dev/null || { log "could not acquire lock — skipping"; exit 0; }
fi
echo "$$" > "$LOCK/pid"
trap 'rm -rf "$LOCK"' EXIT INT TERM

# --- Alerting (deduplicated so a stuck condition does not page forever) ------
# A condition's signature is hashed; we only fire HEAL_ALERT_CMD when it changes.
alert() {
    _sev="$1"; shift
    _msg="$*"
    _sig=$(printf '%s|%s' "$_sev" "$_msg" | cksum | cut -d' ' -f1)
    _prev=$(cat "$HEAL_STATE_DIR/alert.sig" 2>/dev/null || true)
    case "$_sev" in
        warn) warn "HEAL-ALERT $_msg" ;;
        *)    log  "HEAL-NOTIFY $_msg" ;;
    esac
    if [ "$_sig" != "$_prev" ]; then
        printf '%s' "$_sig" > "$HEAL_STATE_DIR/alert.sig"
        if [ -n "$HEAL_ALERT_CMD" ]; then
            # shellcheck disable=SC2086
            $HEAL_ALERT_CMD "$_sev" "$_msg" || warn "alert command failed: $HEAL_ALERT_CMD"
        fi
    fi
}
clear_alert() { rm -f "$HEAL_STATE_DIR/alert.sig" 2>/dev/null || true; }

# --- Local admin access (same ladder as setup.sh) --------------------------
if psql -U postgres -tAc 'SELECT 1' >/dev/null 2>&1; then
    admin() { psql -U postgres "$@"; }
elif command -v doas >/dev/null 2>&1 && doas -n -u postgres psql -tAc 'SELECT 1' >/dev/null 2>&1; then
    admin() { doas -n -u postgres psql "$@"; }
elif command -v doas >/dev/null 2>&1 && doas -u postgres psql -tAc 'SELECT 1' >/dev/null 2>&1; then
    admin() { doas -u postgres psql "$@"; }
elif command -v sudo >/dev/null 2>&1 && sudo -n -u postgres psql -tAc 'SELECT 1' >/dev/null 2>&1; then
    admin() { sudo -n -u postgres psql "$@"; }
elif command -v sudo >/dev/null 2>&1 && sudo -u postgres psql -tAc 'SELECT 1' >/dev/null 2>&1; then
    admin() { sudo -u postgres psql "$@"; }
else
    die "no admin access to local postgres (tried 'psql -U postgres', doas, sudo)"
fi

# Publisher access: catalog reads, plus the publication's membership below.
# Credentials come from .pgpass.
[ -f "$PGPASS" ] && export PGPASSFILE="$PGPASS"
remote() { PGCONNECT_TIMEOUT=5 psql -w -h "$REMOTE_HOST" -U "$REMOTE_USER" -d "$REMOTE_DB" "$@"; }

# --- Resolve the subscription ----------------------------------------------
# setup.sh manages its own subscription, which may not exist yet. Otherwise a
# database with no subscription is no replica (a promoted one, say), and
# nothing here — the publisher's publication least of all — is its business.
enabled=""
if [ -z "$HEAL_MODE" ]; then
    if [ -z "$SUBSCRIPTION" ]; then
        SUBSCRIPTION=$(admin -d "$LOCAL_DB" -tA <<'SQL' | head -n1
SELECT subname FROM pg_subscription
 WHERE subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())
 ORDER BY subname;
SQL
)
        [ -n "$SUBSCRIPTION" ] || { log "no subscription in '$LOCAL_DB' — nothing to heal"; exit 0; }
    fi
    validate_ident SUBSCRIPTION "$SUBSCRIPTION"
    enabled=$(admin -d "$LOCAL_DB" -tAc \
        "SELECT subenabled FROM pg_subscription WHERE subname = '$SUBSCRIPTION'" | tr -d '[:space:]')
    [ -n "$enabled" ] || die "subscription '$SUBSCRIPTION' not found in '$LOCAL_DB'"
fi

# --- Publication membership ------------------------------------------------
# The publication carries exactly the replicated set as the publisher's catalog
# has it now, so a table hopper's Upgrade creates is published on the next run
# and case 3 below brings it here. SET TABLE also drops what the set no longer
# names; a subscriber forgets a dropped table on its next REFRESH and keeps its
# rows. Issued only when the membership differs, so a steady-state run takes no
# lock on the publisher. An empty set means REPLICA_SCHEMA is wrong for this
# publisher, never that every table should stop replicating: refuse it.
# Every replica sharing the publication reconciles it the same way.
pub_warn=""
if ! pub_out=$(remote -X -q -v ON_ERROR_STOP=1 2>&1 <<SQL
SET lock_timeout = '$HEAL_LOCK_TIMEOUT';
DO \$\$
DECLARE
    pub  text   := '$PUBLICATION';
    want text[] := ARRAY($(replicated_tables_sql));
    have text[] := ARRAY(SELECT format('%I.%I', schemaname, tablename)
                           FROM pg_publication_tables WHERE pubname = pub ORDER BY 1);
BEGIN
    IF cardinality(want) = 0 THEN
        RAISE EXCEPTION 'schema % has no replicable tables on the publisher', '$REPLICA_SCHEMA';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_publication WHERE pubname = pub) THEN
        EXECUTE format('CREATE PUBLICATION %I', pub);
    END IF;
    IF have IS DISTINCT FROM want THEN
        EXECUTE format('ALTER PUBLICATION %I SET TABLE %s', pub, array_to_string(want, ', '));
        RAISE NOTICE 'publication % now publishes %; it published %', pub, want, have;
    END IF;
END \$\$;
SQL
); then
    [ -n "$HEAL_MODE" ] && die "could not reconcile publication '$PUBLICATION' on '$REMOTE_HOST': $pub_out"
    # Not fatal: the column heals and a disabled subscription's recovery below
    # do not depend on it. Remembered so this run never reports parity.
    pub_warn="could not reconcile publication '$PUBLICATION' on '$REMOTE_HOST' (retried next run): $(printf '%s' "$pub_out" | tr '\n' ' ')"
    alert warn "$pub_warn"
elif [ -n "$pub_out" ]; then
    log "$(printf '%s' "$pub_out" | sed 's/^NOTICE: *//' | tr '\n' ' ')"
fi

# --- Ownership -------------------------------------------------------------
# This script runs as a superuser, so a table it creates is the superuser's,
# and the readers, which log in as the schema's owner (setup.sh makes the
# schema that role's), are denied it (2026-12-01: prism failed every lookup on
# "permission denied for table rulesets"). Hand every table this role owns in
# REPLICA_SCHEMA to the schema's owner. Run each time, so a table an older
# heal created is fixed too; a no-op SELECT when there is nothing to hand over.
own_do="DO \$\$
DECLARE r record;
BEGIN
    FOR r IN SELECT c.oid::regclass AS rel, n.nspowner::regrole AS owner
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = '$REPLICA_SCHEMA' AND c.relkind = 'r'
                AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
                AND c.relowner <> n.nspowner
    LOOP
        EXECUTE format('ALTER TABLE %s OWNER TO %s', r.rel, r.owner);
        RAISE NOTICE 'gave % to its schema owner %', r.rel, r.owner;
    END LOOP;
END \$\$;"
if own_out=$(printf "SET lock_timeout = '%s';\n%s\n" "$HEAL_LOCK_TIMEOUT" "$own_do" | admin -d "$LOCAL_DB" -X -q -v ON_ERROR_STOP=1 2>&1); then
    [ -n "$own_out" ] && log "$(printf '%s' "$own_out" | sed 's/^NOTICE: *//' | tr '\n' ' ')"
else
    alert warn "could not give $REPLICA_SCHEMA tables to the schema owner (lock busy? retried next run): $(printf '%s' "$own_out" | tr '\n' ' ')"
fi

# --- Parity diff: which published columns is the local schema missing? -------
# Publisher emits ready-to-run, fully-quoted ADD COLUMN DDL per published column
# (all quoting/typing done by Postgres' format()/format_type — safe to eval).
# Field 4 flags a column the publisher has NOT NULL but for which we cannot
# reproduce a fill (no usable default): we add it nullable and tell a human.
published=$(remote -tAF '|' -v pub="$PUBLICATION" <<'SQL' 2>/dev/null || true
SELECT format('%I.%I', n.nspname, c.relname),
       a.attname,
       format('ALTER TABLE %I.%I ADD COLUMN %I %s%s%s',
              n.nspname, c.relname, a.attname,
              format_type(a.atttypid, a.atttypmod),
              CASE WHEN ad.adbin IS NOT NULL
                    AND pg_get_expr(ad.adbin, ad.adrelid) NOT ILIKE '%nextval(%'
                   THEN ' DEFAULT ' || pg_get_expr(ad.adbin, ad.adrelid) ELSE '' END,
              CASE WHEN a.attnotnull AND ad.adbin IS NOT NULL
                    AND pg_get_expr(ad.adbin, ad.adrelid) NOT ILIKE '%nextval(%'
                   THEN ' NOT NULL' ELSE '' END),
       CASE WHEN a.attnotnull AND (ad.adbin IS NULL
                    OR pg_get_expr(ad.adbin, ad.adrelid) ILIKE '%nextval(%')
            THEN 'notnull_unenforced' ELSE '' END
  FROM pg_publication_tables pt
  JOIN pg_namespace n  ON n.nspname = pt.schemaname
  JOIN pg_class c      ON c.relname = pt.tablename AND c.relnamespace = n.oid
  JOIN pg_attribute a  ON a.attrelid = c.oid AND a.attname = ANY (pt.attnames)
  LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
 WHERE pt.pubname = :'pub' AND a.attnum > 0 AND NOT a.attisdropped
 ORDER BY 1, 2;
SQL
)
if [ -z "$published" ]; then
    # Could not read the publisher (down/unreachable) OR the publication is
    # empty. Either way: do NOT touch the subscription — just report.
    alert warn "cannot read publisher '$REMOTE_HOST' publication '$PUBLICATION' (down, or no published columns); left subscription '$SUBSCRIPTION' untouched (enabled=$enabled)"
    exit 1
fi

# Per published table: its primary-key DDL, reproduced from the publisher so a
# table this script has to CREATE (case 3) gets the replica identity apply needs
# for streamed UPDATE/DELETE. Emitted as "qt|ALTER TABLE ... ADD CONSTRAINT ...".
# Only tables that have a PK on the publisher appear; a published table without
# one is flagged when created (see pk_missing) rather than silently left
# identity-less. pg_get_constraintdef renders the fully-quoted, ready-to-run def.
published_pk=$(remote -tAF '|' -v pub="$PUBLICATION" <<'SQL' 2>/dev/null || true
SELECT format('%I.%I', n.nspname, c.relname),
       format('ALTER TABLE %I.%I ADD CONSTRAINT %I %s',
              n.nspname, c.relname, con.conname, pg_get_constraintdef(con.oid))
  FROM pg_publication_tables pt
  JOIN pg_namespace n     ON n.nspname = pt.schemaname
  JOIN pg_class c         ON c.relname = pt.tablename AND c.relnamespace = n.oid
  JOIN pg_constraint con  ON con.conrelid = c.oid AND con.contype = 'p'
 WHERE pt.pubname = :'pub'
 ORDER BY 1;
SQL
)

# Per published table: its other indexes, as "qt|CREATE INDEX ...". A table
# case 3 creates is empty, so building them with it costs nothing, and the
# replica's readers get the plans the publisher's schema was written for
# instead of sequential scans until someone notices.
published_idx=$(remote -tAF '|' -v pub="$PUBLICATION" <<'SQL' 2>/dev/null || true
SELECT format('%I.%I', n.nspname, c.relname), pg_get_indexdef(i.indexrelid)
  FROM pg_publication_tables pt
  JOIN pg_namespace n ON n.nspname = pt.schemaname
  JOIN pg_class c     ON c.relname = pt.tablename AND c.relnamespace = n.oid
  JOIN pg_index i     ON i.indrelid = c.oid AND NOT i.indisprimary
 WHERE pt.pubname = :'pub'
 ORDER BY 1, 2;
SQL
)

# Local table.column set (and which tables exist locally at all).
local_cols=$(admin -d "$LOCAL_DB" -tAF '|' <<'SQL'
SELECT format('%I.%I', n.nspname, c.relname), a.attname
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_attribute a ON a.attrelid = c.oid
 WHERE c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
   AND n.nspname NOT IN ('pg_catalog', 'information_schema');
SQL
)
local_tables=$(printf '%s\n' "$local_cols" | cut -d'|' -f1 | sort -u)

# Columns that are STORED-generated locally. A published column is always plain
# on the publisher (a publication does not publish generated columns), so a
# column the publisher publishes but that is generated here makes apply fail —
# Postgres cannot write a replicated value into a generated column. The fix is
# ALTER COLUMN ... DROP EXPRESSION: metadata-only, retains values, no rewrite.
local_generated=$(admin -d "$LOCAL_DB" -tAF '|' <<'SQL'
SELECT format('%I.%I', n.nspname, c.relname), a.attname
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_attribute a ON a.attrelid = c.oid
 WHERE c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
   AND a.attgenerated = 's'
   AND n.nspname NOT IN ('pg_catalog', 'information_schema');
SQL
)

# Compute the heals: whole tables to create (case 3), columns to add, and
# generated->plain conversions.
create_ddl=""         # newline-separated CREATE TABLE stubs for absent tables
created_tables=""     # space-separated tables created locally this run
missing_ddl=""        # newline-separated ADD COLUMN statements to run
missing_names=""      # space-separated table.col for logging
notnull_unenforced="" # space-separated table.col added nullable despite NOT NULL
generated_ddl=""      # newline-separated DROP EXPRESSION statements to run
generated_names=""    # space-separated table.col converted generated->plain
oldIFS=$IFS
IFS='
'
for line in $published; do
    qt=${line%%|*}; rest=${line#*|}
    col=${rest%%|*}; rest=${rest#*|}
    ddl=${rest%|*}; flag=${rest##*|}
    if ! printf '%s\n' "$local_tables" | grep -qxF "$qt"; then
        # Whole published table absent locally (case 3). Create it empty from the
        # publisher's catalog — once per table — then fall through so each of its
        # published columns is added below (they read as "missing"); the PK is
        # appended after the columns exist (see "Decide & act"). The per-column
        # ADD COLUMN is not listed as column drift — it is implied by the table.
        # The table is empty, so a NOT NULL with no default holds as it is.
        case " $created_tables " in
            *" $qt "*) ;;
            *)  create_ddl="${create_ddl}CREATE TABLE IF NOT EXISTS ${qt} ();
"
                created_tables="$created_tables $qt" ;;
        esac
        [ "$flag" = "notnull_unenforced" ] && ddl="$ddl NOT NULL"
        missing_ddl="${missing_ddl}${ddl};
"
        continue
    fi
    if ! printf '%s\n' "$local_cols" | grep -qxF "$qt|$col"; then
        # Published column absent locally → ADD it (publisher-supplied DDL).
        missing_ddl="${missing_ddl}${ddl};
"
        missing_names="$missing_names $qt.$col"
        [ "$flag" = "notnull_unenforced" ] && notnull_unenforced="$notnull_unenforced $qt.$col"
    elif printf '%s\n' "$local_generated" | grep -qxF "$qt|$col"; then
        # Present locally but STORED-generated while the publisher publishes it
        # plain → DROP EXPRESSION so apply can write the replicated value.
        generated_ddl="${generated_ddl}ALTER TABLE ${qt} ALTER COLUMN \"${col}\" DROP EXPRESSION;
"
        generated_names="$generated_names $qt.$col"
    fi
done
IFS=$oldIFS

# --- Storage-parameter parity (autovacuum tuning) ---------------------------
# Storage parameters are NOT replicated: logical replication carries row
# changes, never DDL, so a per-table autovacuum setting applied on the
# publisher silently never reaches a subscriber. Nothing else in this repo
# notices, because the schema stays in perfect parity while the drift is
# entirely in reloptions.
#
# Found on galadriel 2026-09-05: `samples` carried the publisher's
# autovacuum_*_scale_factor=0.02 but `sample_locations` carried nothing, so it
# sat on the server default of 0.2. Autovacuum had NEVER run on it —
# autovacuum_count 0, last_autovacuum and last_autoanalyze both null — leaving
# its visibility map unset, which is what turns a replica index-only scan into
# hundreds of thousands of heap fetches.
#
# Note what the threshold is actually computed from: pg_class.reltuples, NOT
# pg_stat_all_tables.n_live_tup. Those disagree wildly on a subscriber that has
# never been analyzed (761M vs 28.5M here), and only reltuples matters. So this
# ALTER lowers the bar from 0.2*761M = 152M dead to 0.02*761M = 15.2M — real,
# but still far above the 2.79M dead actually present, i.e. it prevents the
# table from drifting further, it does NOT retroactively schedule a run. A table
# already starved this long needs a one-off `VACUUM (ANALYZE)` from an operator
# to set the visibility map; see the RUNBOOK.
#
# Reconciled here rather than in setup.sh because this is exactly the healer's
# remit: a bounded, lossless difference against the publisher's live catalog.
# SET is idempotent, so a run with no drift is a no-op. Publisher-side option
# names are validated by Postgres itself, same trust model as the ADD COLUMN
# DDL above. Set REPLICA_MATCH_RELOPTIONS=false to leave storage parameters
# alone (a replica deliberately tuned differently from its publisher).
if [ "${REPLICA_MATCH_RELOPTIONS:-true}" = "true" ]; then
    remote_reloptions=$(remote -tAF '|' -v pub="$PUBLICATION" <<'SQL' 2>/dev/null || true
SELECT format('%I.%I', n.nspname, c.relname),
       array_to_string(c.reloptions, ', ')
  FROM pg_publication_tables pt
  JOIN pg_namespace n ON n.nspname = pt.schemaname
  JOIN pg_class c     ON c.relname = pt.tablename AND c.relnamespace = n.oid
 WHERE pt.pubname = :'pub' AND c.reloptions IS NOT NULL
 ORDER BY 1;
SQL
    )
    local_reloptions=$(admin -d "$LOCAL_DB" -tAF '|' <<'SQL' 2>/dev/null || true
SELECT format('%I.%I', n.nspname, c.relname),
       array_to_string(c.reloptions, ', ')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind = 'r' AND c.reloptions IS NOT NULL
 ORDER BY 1;
SQL
    )
    reloption_names=""
    oldIFS=$IFS
    IFS='
'
    for line in $remote_reloptions; do
        qt=${line%%|*}; opts=${line#*|}
        [ -n "$opts" ] || continue
        # Only act on a table we actually have; a missing one is the column
        # step's business, and it will be created with defaults there.
        printf '%s\n' "$local_tables" | grep -qxF "$qt" || continue
        if ! printf '%s\n' "$local_reloptions" | grep -qxF "$qt|$opts"; then
            # Bounded like the column DDL: ALTER TABLE SET queues behind any
            # VACUUM or CREATE INDEX CONCURRENTLY on the table, which can hold
            # its lock for an hour. Unbounded, each run's ALTER waited past the
            # unit's TimeoutStartSec, and systemd killing psql left the backend
            # queued: one more orphan per run, and every later step of every
            # run skipped (galadriel, 2026-11-28). A run that times out leaves
            # the drift for the next.
            if admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 \
                    -c "SET lock_timeout = '$HEAL_LOCK_TIMEOUT'" \
                    -c "ALTER TABLE $qt SET ($opts);" >/dev/null 2>&1; then
                reloption_names="$reloption_names $qt"
            else
                alert warn "could not apply publisher storage parameters to $qt ($opts) yet (lock busy or rejected; retried next run) — until then autovacuum on the replica uses server defaults, which on a large replicated table can mean it never runs at all"
            fi
        fi
    done
    IFS=$oldIFS
    if [ -n "$reloption_names" ]; then
        # Deliberately no VACUUM/ANALYZE here: on a table this size it is a
        # multi-hundred-GB scan that would either block this timer or, if
        # backgrounded, be killed when the unit exits. Say plainly that the
        # setting alone does not catch a table up, so nobody reads the synced
        # message as "handled".
        log "storage parameters synced from publisher:$reloption_names — this bounds FUTURE drift only; a table autovacuum has never touched still needs a one-off VACUUM (ANALYZE) by hand"
    fi
fi

# --- Widen the verdict scanner ID range ------------------------------------
# A scanner rollout can replace verdicts_scanner_id_check with
# verdicts_scanner_id_range. Match both names and the exact range expression
# so a renamed constraint still heals and other CHECKs stay operator-managed.
scanner_ddl=""
if printf '%s\n' "$published" | grep -q "^$REPLICA_SCHEMA\.verdicts|scanner_id|"; then
    scanner_checks_sql="
        SELECT con.conname,
               substring(pg_get_expr(con.conbin, con.conrelid)
                         FROM '^[(][(]scanner_id >= 1[)] AND [(]scanner_id <= ([0-9]{1,5})[)][)]$')::integer AS max_scanner_id
          FROM pg_constraint con
         WHERE con.conrelid = to_regclass('$REPLICA_SCHEMA.verdicts')
           AND con.contype = 'c'
           AND con.conname IN ('verdicts_scanner_id_check', 'verdicts_scanner_id_range')"
    # If both constraints are present, the tighter bound is what applies.
    publisher_scanner_max=$(remote -X -tAc "
        SELECT min(max_scanner_id) FROM ($scanner_checks_sql) AS scanner_checks
        HAVING bool_and(max_scanner_id IS NOT NULL)") \
        || die "could not read the verdict scanner ID range from '$REMOTE_HOST'"
    if [ -n "$publisher_scanner_max" ]; then
        scanner_ddl=$(admin -d "$LOCAL_DB" -X -tAc "
            SELECT format('ALTER TABLE %I.verdicts DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK (scanner_id BETWEEN 1 AND %s) NOT VALID;',
                          '$REPLICA_SCHEMA', conname, conname, $publisher_scanner_max)
              FROM ($scanner_checks_sql) AS scanner_checks
             WHERE max_scanner_id < $publisher_scanner_max
             ORDER BY conname") \
            || die "could not compare the verdict scanner ID range on '$LOCAL_DB'"
    fi
fi

# --- Decide & act ----------------------------------------------------------
# For each table we're creating, resolve its primary-key DDL (reproduced from
# the publisher above). It runs AFTER the table's columns exist and gives the
# new table the replica identity apply needs for streamed UPDATE/DELETE. A
# published table with no PK on the publisher yields no line here — record it
# (pk_missing) so a human sets a replica identity rather than us silently
# creating a table that will re-break apply on the first UPDATE.
pk_ddl=""
idx_ddl=""
pk_missing=""
for qt in $created_tables; do
    pkline=$(printf '%s\n' "$published_pk" | grep -F "$qt|" | head -n1)
    if [ -n "$pkline" ]; then
        pk_ddl="${pk_ddl}${pkline#*|};
"
    else
        pk_missing="$pk_missing $qt"
    fi
    idx_ddl="${idx_ddl}$(printf '%s\n' "$published_idx" | awk -v t="$qt" '
        index($0, t "|") == 1 { print substr($0, length(t) + 2) ";" }')
"
done

# Order matters: CREATE TABLE -> ADD COLUMN -> ADD PRIMARY KEY -> CREATE INDEX
# -> DROP EXPRESSION -> CHECK widening -> ownership of the created tables.
heal_ddl="${create_ddl}${missing_ddl}${pk_ddl}${idx_ddl}${generated_ddl}${scanner_ddl}"
heal_ddl=$(printf '%s' "$heal_ddl" | sed '/^[[:space:]]*$/d')
[ -n "$created_tables" ] && heal_ddl="${heal_ddl}
${own_do}"
heal_names="${missing_names}${generated_names}"
[ -n "$created_tables" ] && heal_names="$heal_names (created tables:$created_tables)"
[ -n "$scanner_ddl" ] && heal_names="$heal_names (widened $REPLICA_SCHEMA.verdicts scanner IDs through $publisher_scanner_max)"

# --- Published but not subscribed ------------------------------------------
# A published table this subscription has not taken up streams nothing until a
# REFRESH adds it: one an earlier run created whose REFRESH failed, or one
# setup.sh made from a schema.sql newer than the subscription. REFRESH copies
# only the tables it adds, and COPY appends, so an empty table is refreshed and
# one already holding rows is left for a human: TRUNCATE it, and the next run
# refreshes it.
need_refresh=""
unsubscribed_rows=""
if [ -z "$HEAL_MODE" ]; then
    subscribed=$(admin -d "$LOCAL_DB" -tAc \
        "SELECT format('%I.%I', n.nspname, c.relname)
           FROM pg_subscription_rel r
           JOIN pg_subscription s ON s.oid = r.srsubid
           JOIN pg_class c ON c.oid = r.srrelid
           JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE s.subname = '$SUBSCRIPTION'")
    for qt in $(printf '%s\n' "$published" | cut -d'|' -f1 | sort -u); do
        printf '%s\n' "$subscribed" | grep -qxF "$qt" && continue
        case " $created_tables " in
            *" $qt "*) need_refresh="$need_refresh $qt"; continue ;;
        esac
        if [ "$(admin -d "$LOCAL_DB" -tAc "SELECT EXISTS (SELECT 1 FROM $qt)" | tr -d '[:space:]')" = "f" ]; then
            need_refresh="$need_refresh $qt"
        else
            unsubscribed_rows="$unsubscribed_rows $qt"
        fi
    done
fi
refresh() {
    if [ -n "$unsubscribed_rows" ]; then
        alert warn "published table(s) missing from subscription '$SUBSCRIPTION' already hold rows here:$unsubscribed_rows — a REFRESH would COPY onto them and stop apply on duplicate keys. TRUNCATE them; the next run refreshes."
        return 1
    fi
    [ -n "$need_refresh" ] || return 0
    log "refreshing subscription '$SUBSCRIPTION' to take up:$need_refresh"
    admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 \
        -c "ALTER SUBSCRIPTION $SUBSCRIPTION REFRESH PUBLICATION WITH (copy_data = true);" \
        || { alert warn "REFRESH PUBLICATION failed on '$SUBSCRIPTION' for$need_refresh (retried next run)"; return 1; }
}

if [ -z "$heal_ddl" ]; then
    if [ -n "$HEAL_MODE" ]; then
        log "ok: schema '$REPLICA_SCHEMA' in parity with publication '$PUBLICATION'"
        exit 0
    fi
    if [ "$enabled" = "t" ]; then
        # REFRESH needs an enabled subscription; a disabled one is refreshed
        # on the run after the recovery below re-enables it.
        refresh || exit 1
        # Schema parity is necessary but not sufficient: an enabled, schema-
        # clean subscription can still be arbitrarily far behind (2026-07-13:
        # ~1 TB of WAL backlog while every run here logged "in parity"). Check
        # the publisher-side slot lag and page when it crosses the threshold.
        # Bucketed to 100 GB steps so the dedup signature stays stable while a
        # slow drain is in progress, but re-fires as the order of magnitude
        # changes. Below the first step the threshold is the floor, not 0.
        # Best-effort: an unreadable publisher never fails this run.
        lag_gb=$(remote -tAc "SELECT COALESCE(floor(pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)/1073741824), 0)
                                FROM pg_replication_slots WHERE slot_name = '$SUBSCRIPTION'" 2>/dev/null | tr -d '[:space:]')
        threshold="${HEAL_LAG_WARN_GB:-50}"
        case "$lag_gb" in *[!0-9]*|'') lag_gb="" ;; esac
        if [ -n "$lag_gb" ] && [ "$lag_gb" -ge "$threshold" ]; then
            bucket=$(( lag_gb / 100 * 100 ))
            [ "$bucket" -ge "$threshold" ] || bucket=$threshold
            log "lag ${lag_gb} GB"
            alert warn "subscription '$SUBSCRIPTION' schema is in parity but replication is ~${bucket}+ GB behind the publisher (threshold ${threshold} GB) — apply is not keeping up; check apply throughput / replica IO (RUNBOOK: replication lag)"
            exit 1
        fi
        [ -z "$pub_warn" ] || exit 1
        clear_alert
        log "ok: '$SUBSCRIPTION' enabled, schema in parity with publisher${lag_gb:+, lag ${lag_gb} GB}"
        exit 0
    fi
    # Timeouts also trigger disable_on_error. Retry rather than leaving a
    # transient outage latched until an operator notices. Persistent conflicts
    # still need a human: retry at 1, 2, 4, 8, then 15-minute intervals while
    # the apply position is unchanged. Any committed progress resets backoff.
    # The subscription OID prevents a recreated subscription inheriting it.
    position=$(admin -d "$LOCAL_DB" -tAc \
        "SELECT s.oid::text || ':' || coalesce(o.remote_lsn::text, '0/0')
           FROM pg_subscription s LEFT JOIN pg_replication_origin_status o
             ON o.external_id = 'pg_' || s.oid::text
          WHERE s.subname='$SUBSCRIPTION'" | tr -d '[:space:]')
    [ -n "$position" ] || die "cannot read apply position for '$SUBSCRIPTION'"
    retry_file="$HEAL_STATE_DIR/retry-$SUBSCRIPTION"
    previous=""; delay=0; next_retry=0
    if [ -f "$retry_file" ]; then
        read -r previous delay next_retry < "$retry_file" || true
    fi
    case "$delay:$next_retry" in *[!0-9:]*|:*|*:) delay=0; next_retry=0 ;; esac
    now=$(date +%s)
    if [ "$previous" != "$position" ]; then delay=0; next_retry=0; fi
    if [ "$now" -lt "$next_retry" ]; then
        alert warn "subscription '$SUBSCRIPTION' is DISABLED at $position; next retry at epoch $next_retry — repeated apply failure, inspect PostgreSQL logs"
        exit 1
    fi
    delay=$((delay * 2))
    [ "$delay" -ge 60 ] || delay=60
    [ "$delay" -le 900 ] || delay=900
    # Persist before ENABLE so an immediate worker failure is throttled too.
    printf '%s %s %s\n' "$position" "$delay" "$((now + delay))" > "$retry_file"
    admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c "ALTER SUBSCRIPTION $SUBSCRIPTION ENABLE;" \
        || { alert warn "could not re-enable '$SUBSCRIPTION'; retry backoff ${delay}s"; exit 1; }
    alert info "re-enabled disabled subscription '$SUBSCRIPTION' at $position; unchanged-position retry backoff ${delay}s (maintenance flag pauses recovery)"
    exit 0
fi

# Healable drift confirmed → heal.
[ -n "$created_tables" ]  && log "new published table(s) on '${SUBSCRIPTION:-$LOCAL_DB}': creating locally from publisher catalog:$created_tables"
[ -n "$missing_names" ]   && log "additive drift on '${SUBSCRIPTION:-$LOCAL_DB}': adding missing column(s):$missing_names"
[ -n "$generated_names" ] && log "generated/plain drift on '${SUBSCRIPTION:-$LOCAL_DB}': converting to plain (DROP EXPRESSION):$generated_names"
[ -n "$scanner_ddl" ]     && log "widening $REPLICA_SCHEMA.verdicts scanner IDs through $publisher_scanner_max"
[ -n "$pk_missing" ]      && alert warn "created table(s) have NO primary key on the publisher:$pk_missing — apply of UPDATE/DELETE will fail until a REPLICA IDENTITY is set by hand."

# Disable during DDL so the apply worker's locks don't fight it. (If it was
# disabled by disable_on_error, this is a no-op.)
if [ "$enabled" = "t" ]; then
    log "disabling subscription for DDL"
    admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c "ALTER SUBSCRIPTION $SUBSCRIPTION DISABLE;"
fi

# Apply the heal DDL atomically with a bounded lock wait. CREATE TABLE, ADD
# COLUMN, ADD PRIMARY KEY on new tables, DROP EXPRESSION, and widening the CHECK
# with NOT VALID are transactional and avoid scanning rows of existing tables.
# A failure rolls the whole change back before the next run retries it.
printf "BEGIN;\nSET LOCAL lock_timeout = '%s';\n%s\nCOMMIT;\n" "$HEAL_LOCK_TIMEOUT" "$heal_ddl" \
    | admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 \
    || { alert warn "failed to apply heal DDL on '$LOCAL_DB' (lock contention or bad type?); subscription left DISABLED. DDL targeted:$heal_names"; exit 1; }

# Re-verify before re-enabling — never re-arm a crash loop. Every published
# column must now exist locally AND be plain (attgenerated empty), so apply can
# write its replicated value.
local_state2=$(admin -d "$LOCAL_DB" -tAF '|' <<'SQL'
SELECT format('%I.%I', n.nspname, c.relname), a.attname, a.attgenerated
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_attribute a ON a.attrelid = c.oid
 WHERE c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped
   AND n.nspname NOT IN ('pg_catalog','information_schema');
SQL
)
unhealed=""
IFS='
'
for line in $published; do
    qt=${line%%|*}; rest=${line#*|}; col=${rest%%|*}
    # A present-and-plain column prints as "qt|col|" (empty attgenerated field).
    printf '%s\n' "$local_state2" | grep -qxF "$qt|$col|" || unhealed="$unhealed $qt.$col"
done
IFS=$oldIFS

if [ -n "$unhealed" ]; then
    alert warn "after heal, these published columns are still missing or generated locally:$unhealed — subscription '$SUBSCRIPTION' left DISABLED. Compare the local table with the publisher's by hand; make diagnose-replica shows the apply error."
    exit 1
fi

if [ -n "$HEAL_MODE" ]; then
    log "healed schema drift —$heal_names; the subscription is setup.sh's to resume"
    exit 0
fi

log "re-enabling subscription '$SUBSCRIPTION'"
rm -f "$HEAL_STATE_DIR/retry-$SUBSCRIPTION"
admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c "ALTER SUBSCRIPTION $SUBSCRIPTION ENABLE;"

# A table just created is in the publication but not yet in this
# subscription's relation set — REFRESH adds it and copy_data backfills the
# existing rows, after which it streams. Column heals don't change the rel set.
# Run after ENABLE so tablesync starts immediately; a failure is retried by the
# next run, which finds the table published but not subscribed.
refresh || exit 1

if [ -n "$notnull_unenforced" ]; then
    alert warn "healed drift, but added these NULLABLE despite publisher NOT NULL (no reproducible default):$notnull_unenforced — apply the publisher's NOT NULL by hand once the column is filled."
elif [ -z "$pk_missing" ] && [ -z "$pub_warn" ]; then
    clear_alert
fi
alert info "healed drift on '$SUBSCRIPTION' —$heal_names; subscription re-enabled${created_tables:+ & refreshed}"
log "done"
