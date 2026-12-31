package store

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Upgrade brings verdict tables made from an older schema.sql up to this
// one. The verdict schema keeps no ledger of migrations: each step looks at
// the tables to see whether it is needed, so on tables this schema.sql made,
// or ones Upgrade has seen before, it changes nothing and takes no lock
// beyond a read. It runs before hopper serves, because the remap rewrites
// every queued row and hopper is the queue's only writer.
//
// A read-only session is left alone: a replica hands out no work, and a
// logical replica receives no DDL by replication. Its tables come from
// scripts/replica/replica-heal.sh, which publishes every table this creates
// and makes it on the replica from the publisher's catalog.
func (st *Store) Upgrade(ctx context.Context) error {
	var readOnly bool
	if err := st.pool.QueryRow(ctx, `SELECT current_setting('transaction_read_only') = 'on'`).Scan(&readOnly); err != nil {
		return fmt.Errorf("store: upgrade: %w", err)
	}
	if readOnly {
		slog.InfoContext(ctx, "store: upgrade skipped: the session is read-only")
		return nil
	}
	if err := st.registerDriftJurors(ctx); err != nil {
		return fmt.Errorf("store: register drift jurors: %w", err)
	}
	if err := st.respace(ctx); err != nil {
		return fmt.Errorf("store: upgrade: %w", err)
	}
	if err := st.admissions(ctx); err != nil {
		return fmt.Errorf("store: upgrade: %w", err)
	}
	if err := st.scanConfirmation(ctx); err != nil {
		return fmt.Errorf("store: upgrade: %w", err)
	}
	if err := st.describedIdentity(ctx); err != nil {
		return fmt.Errorf("store: upgrade: %w", err)
	}
	if err := st.upgradeDiscovery(ctx); err != nil {
		return fmt.Errorf("store: upgrade discovery: %w", err)
	}
	if err := st.sightingRecords(ctx); err != nil {
		return fmt.Errorf("store: upgrade: %w", err)
	}
	// 2026-11-27: the queue read from its newest end, what QueueDescribe
	// remembers, the LLM inputs it hands out, and the scans its sweep walks.
	for _, step := range []struct{ name, ddl string }{
		{"queue_newest", `CREATE INDEX queue_newest ON queue (priority, retry_at NULLS FIRST, sample_id DESC) WHERE attempts < 8`},
		{"llm_attempts", `CREATE UNLOGGED TABLE llm_attempts (sample_id bigint PRIMARY KEY, at timestamptz NOT NULL DEFAULT now())`},
		{"llm_inputs", `CREATE TABLE llm_inputs (sample_id bigint PRIMARY KEY, stored_at timestamptz NOT NULL DEFAULT now(),
			input bytea COMPRESSION lz4 NOT NULL)`},
		{"scans_describable", `CREATE INDEX scans_describable ON scans (scanned_at, sample_id) WHERE ` + describable},
		// 2026-11-29: when each ruleset's traits were committed (schema.sql).
		{"rulesets", rulesetsDDL},
		// 2026-12-04: what a feed filters by without walking (store/facets.go).
		{"facets", facetsDDL},
		{"sample_facets", sampleFacetsDDL},
		// 2026-12-10: collimator's leverage ranking (store/leverage.go).
		{"leverage_ranks", leverageRanksDDL},
		// 2026-12-11: customers' false-positive appeals (store/appeal.go).
		{"appeals", appealsDDL},
		// 2026-12-16: collimator's out-of-fold training FP ranking (store/oof_fp.go).
		{"oof_fp_ranks", oofFpRanksDDL},
		// 2026-12-17: operators' descriptions of the files they rule on
		// (store/description.go).
		{"descriptions", descriptionsDDL},
		// 2026-12-19: the other releases a file is in (store/releases.go).
		// The daily full walk reads every sidecar, so it fills this.
		{"sample_releases", sampleReleasesDDL},
	} {
		var missing bool
		if err := st.pool.QueryRow(ctx, `SELECT to_regclass($1) IS NULL`, step.name).Scan(&missing); err != nil {
			return fmt.Errorf("store: upgrade: %s: %w", step.name, err)
		}
		if !missing {
			continue
		}
		start := time.Now()
		if _, err := st.pool.Exec(ctx, step.ddl); err != nil {
			return fmt.Errorf("store: upgrade: %s: %w", step.name, err)
		}
		slog.InfoContext(ctx, "store: upgrade: created", "relation", step.name, "took", time.Since(start).Round(time.Millisecond))
	}
	if err := st.upgradeLegacyKnownHashes(ctx); err != nil {
		return fmt.Errorf("store: upgrade: %w", err)
	}

	// 2026-11-28: samples by label (prism's label feeds) and the labeled corpus
	// by file type (collimator's per-route pass). samples takes inserts from
	// every collector, so these build concurrently rather than holding off
	// its writers for the minutes a build takes at production size; they were
	// built by hand on the primary and galadriel the same day, so there this
	// finds them and builds nothing.
	for _, step := range []struct{ name, ddl string }{
		{"verdicts_default_flagged", `CREATE INDEX CONCURRENTLY verdicts_default_flagged ON verdicts ((` + defaultClassExpr +
			`), sample_id) WHERE scanner_id = 1 AND ` + defaultClassExpr + ` <> 'benign'`},
		{"samples_label", `CREATE INDEX CONCURRENTLY samples_label ON samples (label, id)`},
		{"samples_labeled_route", `CREATE INDEX CONCURRENTLY samples_labeled_route ON samples (file_type, id)
			WHERE label IN ('bad', 'good')`},
		// 2026-12-14: the feed's shape filter (store/mol.go). Built here, by
		// the restart `make deploy` does; a replica gets it from `make replica`.
		{"verdicts_shape", shapeIndexDDL},
	} {
		if err := st.concurrentIndex(ctx, step.name, step.ddl); err != nil {
			return fmt.Errorf("store: upgrade: %s: %w", step.name, err)
		}
	}
	// Autovacuum tuning, as schema.sql spells it: 2026-11-28, insert-driven
	// vacuum at 1% for the tables that are mostly appended to; 2026-12-10,
	// update-driven vacuum at 1% for samples, whose rewritten rows clear the
	// visibility map its index-only scans rely on. Storage parameters are not
	// replicated; scripts/replica/replica-heal.sh copies the publisher's.
	for _, t := range vacuumTuning {
		if err := st.storageParams(ctx, t.table, t.params); err != nil {
			return fmt.Errorf("store: upgrade: %s: %w", t.table, err)
		}
	}
	return nil
}

// upgradeLegacyKnownHashes supports nodes serving the older catalog during cutover.
func (st *Store) upgradeLegacyKnownHashes(ctx context.Context) error {
	var compact, legacy bool
	if err := st.pool.QueryRow(ctx, `SELECT to_regclass('known_hash_sightings') IS NOT NULL,
		to_regclass('known_hashes') IS NOT NULL`).Scan(&compact, &legacy); err != nil || compact {
		return err
	}
	if !legacy {
		_, err := st.pool.Exec(ctx, knownHashesDDL)
		return err
	}
	var missingKnownHashColumns bool
	const missingColumns = `SELECT count(*) <> 5 FROM pg_attribute
		WHERE attrelid = 'known_hashes'::regclass AND NOT attisdropped
		AND attname IN ('first_evidenced_on', 'identity_evidenced_on', 'identity_release', 'identity_rank', 'active')`
	if err := st.pool.QueryRow(ctx, missingColumns).Scan(&missingKnownHashColumns); err != nil {
		return fmt.Errorf("store: check known hash dates: %w", err)
	}
	if missingKnownHashColumns {
		if _, err := st.pool.Exec(ctx, `ALTER TABLE known_hashes
			ADD COLUMN IF NOT EXISTS first_evidenced_on date,
			ADD COLUMN IF NOT EXISTS identity_evidenced_on date,
			ADD COLUMN IF NOT EXISTS identity_release text,
			ADD COLUMN IF NOT EXISTS identity_rank smallint NOT NULL DEFAULT 0,
			ADD COLUMN IF NOT EXISTS active boolean NOT NULL DEFAULT true`); err != nil {
			return fmt.Errorf("store: add known hash dates: %w", err)
		}
	}
	return nil
}

// vacuumTuning is each tuned table's storage parameters, in schema.sql's
// order. Order matters beyond tidiness: replica-heal.sh compares a table's
// parameters with the publisher's as one string.
var vacuumTuning = []struct {
	table  string
	params []string
}{
	{"samples", []string{"autovacuum_vacuum_insert_scale_factor=0.01", "autovacuum_vacuum_scale_factor=0.01"}},
	{"contents", []string{"autovacuum_vacuum_insert_scale_factor=0.01"}},
	{"locations", []string{"autovacuum_vacuum_insert_scale_factor=0.01"}},
}

// concurrentIndex builds an index with ddl, a CREATE INDEX CONCURRENTLY, unless
// a valid one named name exists. A concurrent build that fails or is
// interrupted leaves its index behind, invalid: maintained by every write
// and read by no query. That one is dropped and built again, where a test of
// existence alone would keep it forever.
func (st *Store) concurrentIndex(ctx context.Context, name, ddl string) error {
	var exists, valid bool
	if err := st.pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL,
		coalesce((SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)), false)`, name).Scan(&exists, &valid); err != nil {
		return err
	}
	if valid {
		return nil
	}
	if exists {
		slog.WarnContext(ctx, "store: upgrade: rebuilding invalid index", "index", name)
		if _, err := st.pool.Exec(ctx, `DROP INDEX CONCURRENTLY `+pgx.Identifier{name}.Sanitize()); err != nil {
			return fmt.Errorf("drop invalid: %w", err)
		}
	}
	start := time.Now()
	if _, err := st.pool.Exec(ctx, ddl); err != nil {
		return err
	}
	slog.InfoContext(ctx, "store: upgrade: created", "relation", name, "took", time.Since(start).Round(time.Millisecond))
	return nil
}

// storageParams sets table's storage parameters to params where any is
// missing. One ALTER sets them all, which leaves them in params' order
// whatever the table carried before. ALTER TABLE SET takes a lock that blocks
// neither reads nor writes.
func (st *Store) storageParams(ctx context.Context, table string, params []string) error {
	var set bool
	if err := st.pool.QueryRow(ctx, `SELECT coalesce($2::text[] <@ reloptions, false) FROM pg_class
		WHERE oid = to_regclass($1)`, table, params).Scan(&set); err != nil {
		return err
	}
	if set {
		return nil
	}
	if _, err := st.pool.Exec(ctx, `ALTER TABLE `+pgx.Identifier{table}.Sanitize()+` SET (`+strings.Join(params, ", ")+`)`); err != nil {
		return err
	}
	slog.InfoContext(ctx, "store: upgrade: set", "table", table, "params", params)
	return nil
}

// admissions adds scans.llm_admission (2026-11-27). The column is new and
// so NULL in every row, and its check is added NOT VALID: nothing needs
// checking, and validating would read the whole table under the lock ALTER
// TABLE takes. A logical replica's copy of scans gains the column from
// scripts/replica/replica-heal.sh.
func (st *Store) admissions(ctx context.Context) error {
	var missing bool
	if err := st.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM pg_attribute
		WHERE attrelid = to_regclass('scans') AND attname = 'llm_admission' AND NOT attisdropped)`).Scan(&missing); err != nil {
		return fmt.Errorf("scans.llm_admission: %w", err)
	}
	if !missing {
		return nil
	}
	start := time.Now()
	if _, err := st.pool.Exec(ctx, `ALTER TABLE scans ADD COLUMN llm_admission text,
		ADD CONSTRAINT scans_llm_admission_check CHECK (llm_admission IN ('none', 'optional', 'required')) NOT VALID`); err != nil {
		return fmt.Errorf("scans.llm_admission: %w", err)
	}
	slog.InfoContext(ctx, "store: upgrade: added", "column", "scans.llm_admission", "took", time.Since(start).Round(time.Millisecond))
	return nil
}

// describedIdentity gives descriptions made on 2026-12-17, before it named
// what a file is, its identity column: empty, as for a description given
// without one. A table the loop below creates has it already. The column is
// last, so a table altered and one created alike match schema.sql.
func (st *Store) describedIdentity(ctx context.Context) error {
	var missing bool
	if err := st.pool.QueryRow(ctx, `SELECT to_regclass('descriptions') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pg_attribute
		WHERE attrelid = to_regclass('descriptions') AND attname = 'identity' AND NOT attisdropped)`).Scan(&missing); err != nil {
		return fmt.Errorf("descriptions.identity: %w", err)
	}
	if !missing {
		return nil
	}
	if _, err := st.pool.Exec(ctx, `ALTER TABLE descriptions ADD COLUMN identity text NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("descriptions.identity: %w", err)
	}
	slog.InfoContext(ctx, "store: upgrade: added", "column", "descriptions.identity")
	return nil
}

// sightingRecords gives the ledger its record column (2026-12-21): the
// document each claim was made in, NULL for every row written before. A
// nullable column without a default is added without rewriting the table.
// The column is last, so a table altered and one created alike match
// schema.sql; a logical replica gains it from scripts/replica/replica-heal.sh.
func (st *Store) sightingRecords(ctx context.Context) error {
	var missing bool
	if err := st.pool.QueryRow(ctx, `SELECT to_regclass('sightings') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pg_attribute
		WHERE attrelid = to_regclass('sightings') AND attname = 'record' AND NOT attisdropped)`).Scan(&missing); err != nil {
		return fmt.Errorf("sightings.record: %w", err)
	}
	if !missing {
		return nil
	}
	if _, err := st.pool.Exec(ctx, `ALTER TABLE sightings ADD COLUMN record jsonb COMPRESSION lz4`); err != nil {
		return fmt.Errorf("sightings.record: %w", err)
	}
	slog.InfoContext(ctx, "store: upgrade: added", "column", "sightings.record")
	return nil
}

// respace remaps queue rows written while priorities were 0 to 6 to the
// spaced values that replaced them (2026-11-27), ten times the old, which
// keeps their order and so their meaning: a stored 0 to 6 is never one of
// the new values, so a row is remapped once and only once. In the same
// transaction the first scans of compromised packages already queued are
// raised to QueueCompromised, as ingest would now have queued them.
func (st *Store) respace(ctx context.Context) error {
	start := time.Now()
	var remapped, raised int64
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE queue SET priority = priority * 10 WHERE priority BETWEEN 1 AND 6`)
		if err != nil {
			return err
		}
		if remapped = tag.RowsAffected(); remapped == 0 {
			return nil
		}
		tag, err = tx.Exec(ctx, `UPDATE queue q SET priority = $1 FROM samples s
			WHERE s.id = q.sample_id AND q.priority IN ($2, $3) AND `+compromised,
			int16(QueueCompromised), int16(QueueBigArchive), int16(QueueNew))
		if err != nil {
			return err
		}
		raised = tag.RowsAffected()
		// The planner's statistics still hold the old values.
		_, err = tx.Exec(ctx, `ANALYZE queue`)
		return err
	})
	if err != nil {
		return fmt.Errorf("respace priorities: %w", err)
	}
	if remapped > 0 {
		slog.InfoContext(ctx, "store: upgrade: queue priorities respaced", "rows", remapped,
			"compromised", raised, "took", time.Since(start).Round(time.Millisecond))
	}
	return nil
}

// scanConfirmation adds the timestamp without rewriting existing scan rows.
func (st *Store) scanConfirmation(ctx context.Context) error {
	var missing bool
	err := st.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM pg_attribute
		WHERE attrelid = to_regclass('scans') AND attname = 'confirmed_at' AND NOT attisdropped)`).Scan(&missing)
	if err == nil && missing {
		_, err = st.pool.Exec(ctx, `ALTER TABLE scans ADD COLUMN IF NOT EXISTS confirmed_at timestamptz`)
	}
	if err != nil {
		return fmt.Errorf("scans.confirmed_at: %w", err)
	}
	return nil
}

// registerDriftJurors adds the drift jurors that came after the first schema.
// The old check already guarantees that every existing row satisfies the wider
// range. Skip validation to avoid a full verdict-table scan at startup.
func (st *Store) registerDriftJurors(ctx context.Context) error {
	_, err := st.pool.Exec(ctx, `DO $$
	DECLARE
		wide CONSTANT text := $q$SELECT EXISTS (SELECT FROM pg_constraint
			WHERE conrelid = 'verdicts'::regclass AND conname = 'verdicts_scanner_id_range'
			AND substring(pg_get_constraintdef(oid) FROM '<= ([0-9]+)')::int >= 11)$q$;
		done boolean;
	BEGIN
		EXECUTE wide INTO done;
		IF NOT done THEN
			LOCK TABLE verdicts IN ACCESS EXCLUSIVE MODE;
			EXECUTE wide INTO done;
			IF NOT done THEN
				ALTER TABLE verdicts DROP CONSTRAINT IF EXISTS verdicts_scanner_id_check,
					DROP CONSTRAINT IF EXISTS verdicts_scanner_id_range,
					ADD CONSTRAINT verdicts_scanner_id_range CHECK (scanner_id BETWEEN 1 AND 11) NOT VALID;
			END IF;
		END IF;
		IF (SELECT count(*) FROM scanners WHERE (id, name) IN ((10, 'drift_ml'), (11, 'drift_traits'))) < 2 THEN
			INSERT INTO scanners (id, name, part_of) VALUES (10, 'drift_ml', 1), (11, 'drift_traits', 1)
				ON CONFLICT DO NOTHING;
			IF (SELECT count(*) FROM scanners WHERE (id, name) IN ((10, 'drift_ml'), (11, 'drift_traits'))) < 2 THEN
				RAISE EXCEPTION 'scanner id 10 or 11 is already in use';
			END IF;
		END IF;
	END $$`)
	return err
}
