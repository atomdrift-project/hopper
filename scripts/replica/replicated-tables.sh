#!/bin/sh
# The table set a hopper logical replica carries, defined by rule rather than
# by list: every logged table in REPLICA_SCHEMA except UNREPLICATED_TABLES. A
# table hopper adds to its schema replicates without anyone naming it here:
# replica-heal.sh, on its timer, adds it to the publication, creates it on the
# replica from the publisher's catalog and backfills it. Sourced by setup.sh,
# promote.sh, rebuild.sh, watch.sh, replica-heal.sh and replica-textfile.sh,
# beside which install-heal.sh installs it as hopper-replicated-tables.sh.
#
# The tables live in schema REPLICA_SCHEMA on both sides. Logical replication
# matches relations by schema-qualified name, so the replica's copy is in the
# schema the publisher's hopper writes (its --store), created by setup.sh from
# store/schema.sql.
#
# Left out: UNLOGGED tables (a publication cannot carry one), partitions (none
# exist; a partitioned table would need its own publication options), and
# UNREPLICATED_TABLES: logged operational state that only the primary's hopper
# reads, and that a promoted replica can start without. setup.sh still creates
# those on the replica, from store/schema.sql, empty. The legacy tables in
# public have been frozen since the 2026-11-15 migration and are not published.
# shellcheck disable=SC2034
REPLICA_SCHEMA="${REPLICA_SCHEMA:-verdict}"
case "$REPLICA_SCHEMA" in
    ""|[!a-z_]*|*[!a-z0-9_]*)
        echo "error: REPLICA_SCHEMA must be a lower-case PostgreSQL identifier, got '$REPLICA_SCHEMA'" >&2
        exit 1
        ;;
esac
# llm_inputs: up to 16 MiB of opaque bytes per file, kept a week at most,
# written and read only by workers through the primary. Shipping it would
# carry bulk bytes no replica reader asks for; a replica promoted without it
# describes those files by scanning them again.
UNREPLICATED_TABLES='llm_inputs'

# Non-PK, non-unique secondary indexes that only the primary's write/queue
# paths read. setup.sh skips creating them on a replica and drops them if
# present (saving disk, RAM, and apply-side B-tree maintenance). Unique and
# constraint-backing indexes are never skipped even if listed here.
#   queue_next, queue_newest: worker dequeue queues (store/queue.go)
#   scans_describable:        LLM describer sweep queue (store/describe.go)
#   sighting_acquisitions_due, sighting_acquisitions_unfinished:
#                             acquisition scheduler (primary-only)
#   refs_referrers:           49 GB reverse-ref index; 0 scans on replica
# Set REPLICA_SKIP_INDEXES='' to keep every publisher index on the replica.
# shellcheck disable=SC2034
REPLICA_SKIP_INDEXES="${REPLICA_SKIP_INDEXES-queue_next queue_newest scans_describable sighting_acquisitions_due sighting_acquisitions_unfinished refs_referrers}"

# replica_index_skipped INDEX_NAME returns 0 when INDEX_NAME is listed in
# REPLICA_SKIP_INDEXES.
replica_index_skipped() {
    case " $REPLICA_SKIP_INDEXES " in
        *" $1 "*) return 0 ;;
        *) return 1 ;;
    esac
}

# replicated_tables_sql prints a query for the replicated set in whichever
# catalog runs it — the publisher's when reconciling its publication, the
# replica's own on promotion — as sorted, schema-qualified, quoted names.
replicated_tables_sql() {
    printf "SELECT format('%%I.%%I', n.nspname, c.relname)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = '%s' AND c.relkind = 'r' AND c.relpersistence = 'p'
   AND NOT c.relispartition
   AND c.relname <> ALL (string_to_array('%s', ' '))
 ORDER BY 1" "$REPLICA_SCHEMA" "$UNREPLICATED_TABLES"
}
