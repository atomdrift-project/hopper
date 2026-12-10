# shellcheck shell=sh
# indexes.sh — reconcile secondary indexes on a logical replica against the
# publisher, while slimming primary-only indexes named in REPLICA_SKIP_INDEXES
# (sourced by setup.sh; not executed directly).
#
# WHY: PostgreSQL logical replication does not ship DDL. replica-heal.sh keeps
# apply alive across new tables and columns, and setup.sh mirrors primary keys,
# but secondary indexes added or updated on the publisher after initial replica
# creation (e.g. verdicts_default_flagged) never reached existing replicas —
# while primary-only write/queue indexes (like queue_next or the 49 GB
# refs_referrers) stayed behind burning disk and apply-side B-tree writes.
#
# This module runs from setup.sh (operator-invoked `make replica`), NOT from
# the unattended replica-heal timer, so a multi-gigabyte index build can never
# kick off unexpectedly during a nightly training run.
#
# Every create/drop uses CONCURRENTLY (outside a transaction) so read-only
# replica traffic and logical replication apply stay unblocked throughout.
#
# Relies on the caller (setup.sh) having defined: admin(), log(),
# validate_ident(), replica_index_skipped(), and the vars REMOTE_HOST,
# REMOTE_USER, REMOTE_DB, LOCAL_DB, LOCAL_USER, PUBLICATION, SUBSCRIPTION,
# REPLICA_SCHEMA, REPLICA_SKIP_INDEXES.

SYNC_INDEXES="${SYNC_INDEXES:-true}"

# _idx_concurrent_ddl INDEXDEF — rewrite a publisher pg_get_indexdef() string
# to build CONCURRENTLY. Only line 1 is touched so multiline expression indexes
# (such as verdicts_default_flagged) pass through verbatim.
_idx_concurrent_ddl() {
    printf '%s\n' "$1" | sed \
        -e '1s/^CREATE UNIQUE INDEX /CREATE UNIQUE INDEX CONCURRENTLY /' \
        -e '1s/^CREATE INDEX /CREATE INDEX CONCURRENTLY /'
}

# _idx_temp_concurrent_ddl INDEXDEF TMP_NAME — rewrite a publisher
# pg_get_indexdef() string to build CONCURRENTLY under TMP_NAME for a
# zero-gap rebuild when an index definition has changed.
_idx_temp_concurrent_ddl() {
    printf '%s\n' "$1" | sed \
        -e "1s/^CREATE UNIQUE INDEX [^ ]* ON /CREATE UNIQUE INDEX CONCURRENTLY \"$2\" ON /" \
        -e "1s/^CREATE INDEX [^ ]* ON /CREATE INDEX CONCURRENTLY \"$2\" ON /"
}

# _idx_temp_name INDEX_NAME — deterministic temporary index name within
# PostgreSQL's 63-byte NAMEDATALEN limit.
_idx_temp_name() {
    _base=$(printf '%.50s' "$1")
    printf '%s_replica_new' "$_base"
}

# _idx_create_concurrently DDL — execute a single CREATE [UNIQUE] INDEX
# CONCURRENTLY statement owned by LOCAL_USER. Runs outside a transaction block
# because PostgreSQL forbids CONCURRENTLY inside BEGIN/COMMIT.
_idx_create_concurrently() {
    {
        printf 'SET ROLE "%s";\n' "$LOCAL_USER"
        printf '%s;\n' "$1"
    } | admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -q >/dev/null
}

# replica_slim_indexes — drop any non-PK, non-unique, non-constraint index in
# REPLICA_SCHEMA listed in REPLICA_SKIP_INDEXES. Called before bulkload_defer
# (so fresh copies never capture or rebuild skipped indexes) and during
# steady-state reconcile.
replica_slim_indexes() {
    [ "$SYNC_INDEXES" = "true" ] || return 0
    [ -n "${REPLICA_SKIP_INDEXES:-}" ] || return 0

    _local_idxs=$(admin -d "$LOCAL_DB" -tA -F '|' -c \
        "SELECT c.relname, i.indisunique,
                EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid)
           FROM pg_index i
           JOIN pg_class c ON c.oid = i.indexrelid
           JOIN pg_class t ON t.oid = i.indrelid
           JOIN pg_namespace n ON n.oid = t.relnamespace
          WHERE n.nspname = '$REPLICA_SCHEMA' AND NOT i.indisprimary
          ORDER BY c.relname" 2>/dev/null) || return 0

    [ -n "$_local_idxs" ] || return 0
    while IFS='|' read -r _idx _is_unique _is_con; do
        [ -n "$_idx" ] || continue
        replica_index_skipped "$_idx" || continue
        if [ "$_is_unique" = "t" ] || [ "$_is_con" = "t" ]; then
            log "indexes: keeping '$REPLICA_SCHEMA.$_idx' despite REPLICA_SKIP_INDEXES (unique or constraint-backed)"
            continue
        fi
        validate_ident "skipped index name" "$_idx"
        log "indexes: dropping replica-skipped index $REPLICA_SCHEMA.$_idx"
        admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c \
            "DROP INDEX CONCURRENTLY IF EXISTS \"$REPLICA_SCHEMA\".\"$_idx\"" >/dev/null \
            || log "indexes: warning — could not drop $REPLICA_SCHEMA.$_idx"
    done <<EOF
$_local_idxs
EOF
}

# replica_reconcile_indexes — mirror valid non-PK indexes from the publisher
# for every table in PUBLICATION (minus REPLICA_SKIP_INDEXES), skipping tables
# still in initial COPY (srsubstate 'i' or 'd').
replica_reconcile_indexes() {
    [ "$SYNC_INDEXES" = "true" ] || return 0

    replica_slim_indexes

    log "Reconciling secondary indexes on '$REPLICA_SCHEMA' with the publisher"
    _pub_idxs=$(psql -h "$REMOTE_HOST" -U "$REMOTE_USER" -d "$REMOTE_DB" -tA -F '|' -c \
        "SELECT pt.tablename, c.relname, i.indisunique,
                EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid AND k.contype = 'u'),
                md5(pg_get_indexdef(i.indexrelid))
           FROM pg_publication_tables pt
           JOIN pg_namespace n ON n.nspname = pt.schemaname
           JOIN pg_class t ON t.relnamespace = n.oid AND t.relname = pt.tablename
           JOIN pg_index i ON i.indrelid = t.oid
           JOIN pg_class c ON c.oid = i.indexrelid
          WHERE pt.pubname = '$PUBLICATION'
            AND pt.schemaname = '$REPLICA_SCHEMA'
            AND NOT i.indisprimary
            AND i.indisvalid
            AND i.indisready
          ORDER BY pt.tablename, c.relname" 2>/dev/null) || {
        log "indexes: warning — could not read publisher indexes; skipping index reconcile"
        return 1
    }
    [ -n "$_pub_idxs" ] || return 0

    _local_idxs=$(admin -d "$LOCAL_DB" -tA -F '|' -c \
        "SELECT c.relname, i.indisvalid,
                EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid),
                md5(pg_get_indexdef(i.indexrelid))
           FROM pg_index i
           JOIN pg_class c ON c.oid = i.indexrelid
           JOIN pg_class t ON t.oid = i.indrelid
           JOIN pg_namespace n ON n.oid = t.relnamespace
          WHERE n.nspname = '$REPLICA_SCHEMA' AND NOT i.indisprimary
          ORDER BY c.relname" 2>/dev/null) || {
        log "indexes: warning — could not read local indexes; skipping index reconcile"
        return 1
    }

    _copying_tables=$(admin -d "$LOCAL_DB" -tAc \
        "SELECT c.relname
           FROM pg_subscription_rel r
           JOIN pg_subscription s ON s.oid = r.srsubid
           JOIN pg_class c ON c.oid = r.srrelid
           JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE s.subname = '$SUBSCRIPTION'
            AND n.nspname = '$REPLICA_SCHEMA'
            AND r.srsubstate IN ('i', 'd')" 2>/dev/null || true)

    _created=0
    _rebuilt=0
    _skipped=0
    _failed=0

    while IFS='|' read -r _tbl _idx _is_unique _is_ucon _pub_md5; do
        [ -n "$_tbl" ] || continue
        validate_ident "publisher index table" "$_tbl"
        validate_ident "publisher index name" "$_idx"

        if replica_index_skipped "$_idx" && [ "$_is_unique" != "t" ] && [ "$_is_ucon" != "t" ]; then
            _skipped=$((_skipped + 1))
            continue
        fi

        # Do not build secondary indexes on a table that is still in initial COPY.
        if [ -n "$_copying_tables" ] && printf '%s\n' "$_copying_tables" | grep -qxF "$_tbl"; then
            log "indexes: deferring $REPLICA_SCHEMA.$_idx ($REPLICA_SCHEMA.$_tbl is still copying)"
            continue
        fi

        _local_row=$(printf '%s\n' "$_local_idxs" | awk -F'|' -v name="$_idx" '$1 == name { print; exit }')
        _local_valid=''
        _local_con=''
        _local_md5=''
        if [ -n "$_local_row" ]; then
            _rest="${_local_row#*|}"
            _local_valid="${_rest%%|*}"
            _rest="${_rest#*|}"
            _local_con="${_rest%%|*}"
            _local_md5="${_rest#*|}"
        fi

        # Already present, valid, and identical to the publisher.
        if [ -n "$_local_row" ] && [ "$_local_valid" = "t" ] && [ "$_local_md5" = "$_pub_md5" ]; then
            continue
        fi

        _def=$(psql -h "$REMOTE_HOST" -U "$REMOTE_USER" -d "$REMOTE_DB" -tAc \
            "SELECT pg_get_indexdef(c.oid)
               FROM pg_class c
               JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = '$REPLICA_SCHEMA' AND c.relname = '$_idx'" 2>/dev/null) || _def=''
        case "$_def" in
            'CREATE INDEX '*|'CREATE UNIQUE INDEX '*) ;;
            *)
                log "indexes: warning — unexpected definition for $REPLICA_SCHEMA.$_idx; skipping"
                _failed=1
                continue
                ;;
        esac

        if [ -n "$_local_row" ] && [ "$_local_valid" != "t" ]; then
            log "indexes: dropping invalid local index $REPLICA_SCHEMA.$_idx before rebuild"
            if ! admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c \
                "DROP INDEX CONCURRENTLY IF EXISTS \"$REPLICA_SCHEMA\".\"$_idx\"" >/dev/null; then
                log "indexes: warning — could not drop invalid index $REPLICA_SCHEMA.$_idx"
                _failed=1
                continue
            fi
            _local_row=''
        fi

        if [ -z "$_local_row" ]; then
            log "indexes: creating $REPLICA_SCHEMA.$_idx on $REPLICA_SCHEMA.$_tbl (CONCURRENTLY)"
            _ddl=$(_idx_concurrent_ddl "$_def")
            if ! _idx_create_concurrently "$_ddl"; then
                log "indexes: warning — failed to create $REPLICA_SCHEMA.$_idx"
                _failed=1
                continue
            fi
            if [ "$_is_ucon" = "t" ]; then
                admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c \
                    "DO \$do\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = '$REPLICA_SCHEMA.$_tbl'::regclass AND conname = '$_idx') THEN ALTER TABLE \"$REPLICA_SCHEMA\".\"$_tbl\" ADD CONSTRAINT \"$_idx\" UNIQUE USING INDEX \"$_idx\"; END IF; END \$do\$;" >/dev/null \
                    || log "indexes: warning — created unique index $REPLICA_SCHEMA.$_idx but could not attach UNIQUE constraint"
            fi
            _created=$((_created + 1))
        else
            # Valid local index exists, but its definition differs from the publisher.
            if [ "$_local_con" = "t" ] || [ "$_is_ucon" = "t" ]; then
                log "indexes: warning — constraint-backed index $REPLICA_SCHEMA.$_idx differs from publisher; reconcile by hand"
                _failed=1
                continue
            fi
            _tmp=$(_idx_temp_name "$_idx")
            log "indexes: rebuilding changed index $REPLICA_SCHEMA.$_idx via $REPLICA_SCHEMA.$_tmp (CONCURRENTLY)"
            admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c \
                "DROP INDEX CONCURRENTLY IF EXISTS \"$REPLICA_SCHEMA\".\"$_tmp\"" >/dev/null 2>&1 || true
            _ddl=$(_idx_temp_concurrent_ddl "$_def" "$_tmp")
            if ! _idx_create_concurrently "$_ddl"; then
                log "indexes: warning — failed to build replacement $REPLICA_SCHEMA.$_tmp (existing $REPLICA_SCHEMA.$_idx kept)"
                admin -d "$LOCAL_DB" -c "DROP INDEX CONCURRENTLY IF EXISTS \"$REPLICA_SCHEMA\".\"$_tmp\"" >/dev/null 2>&1 || true
                _failed=1
                continue
            fi
            if ! admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c \
                "DROP INDEX CONCURRENTLY IF EXISTS \"$REPLICA_SCHEMA\".\"$_idx\"" >/dev/null; then
                log "indexes: warning — built $REPLICA_SCHEMA.$_tmp but could not drop old $REPLICA_SCHEMA.$_idx"
                _failed=1
                continue
            fi
            if ! admin -d "$LOCAL_DB" -v ON_ERROR_STOP=1 -c \
                "ALTER INDEX \"$REPLICA_SCHEMA\".\"$_tmp\" RENAME TO \"$_idx\"" >/dev/null; then
                log "indexes: warning — could not rename $REPLICA_SCHEMA.$_tmp to $_idx"
                _failed=1
                continue
            fi
            _rebuilt=$((_rebuilt + 1))
        fi
    done <<EOF
$_pub_idxs
EOF

    log "indexes: parity complete (created=$_created rebuilt=$_rebuilt skipped=$_skipped)"
    return "$_failed"
}
