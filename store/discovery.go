package store

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed discovery.sql
var discoveryDDL string

func (st *Store) upgradeDiscovery(ctx context.Context) error {
	var done bool
	if err := st.pool.QueryRow(ctx, "SELECT to_regclass('discovery_withdrawals') IS NOT NULL").Scan(&done); err != nil {
		return err
	}
	if !done {
		if _, err := st.pool.Exec(ctx, discoveryDDL); err != nil {
			return err
		}
	}
	// Build the partial source index without blocking ledger writers. A
	// previously interrupted concurrent build may have left an invalid index.
	var valid *bool
	if err := st.pool.QueryRow(ctx, `SELECT (
		SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass('sightings_discovery_source')
	)`).Scan(&valid); err != nil {
		return err
	}
	if valid != nil {
		if *valid {
			return nil
		}
		if _, err := st.pool.Exec(ctx, `DROP INDEX CONCURRENTLY IF EXISTS sightings_discovery_source`); err != nil {
			return err
		}
	}
	_, err := st.pool.Exec(ctx, `CREATE INDEX CONCURRENTLY IF NOT EXISTS sightings_discovery_source
		ON sightings (source, subject, affected) WHERE discovery IS NOT NULL`)
	return err
}

// SightingTiming is separate from legacy dates used by sighting queues. A
// revision identifies the audited endpoint and meaning of the observation.
type SightingTiming struct {
	ObservedAt    time.Time `json:"observed_at,omitzero"`
	ReportedAt    time.Time `json:"reported_at,omitzero"`
	ReportedUntil time.Time `json:"reported_until,omitzero"`
	LastAbsentAt  time.Time `json:"last_absent_at,omitzero"`
	ChangedAt     time.Time `json:"changed_at,omitzero"`
	Revision      string    `json:"revision"`
	Conflict      bool      `json:"conflict,omitempty"`
}

// DiscoveryCoverage records the last verified listing for one source revision.
type DiscoveryCoverage struct {
	CheckedAt        *time.Time
	Source, Revision string
	Healthy          bool
}

// BeginDiscoveryPoll makes previous coverage unavailable for badges while
// this snapshot is in flight. An old or retried begin cannot reset a newer run.
func (st *Store) BeginDiscoveryPoll(ctx context.Context, source, revision string, started time.Time) error {
	_, err := st.pool.Exec(ctx, `INSERT INTO discovery_coverage AS c
		(source, revision, started_at, healthy) VALUES ($1, $2, $3, false)
		ON CONFLICT (source) DO UPDATE SET revision = excluded.revision,
		started_at = excluded.started_at, healthy = false,
		checked_at = CASE WHEN c.revision = excluded.revision THEN c.checked_at END
		WHERE c.started_at < excluded.started_at`, source, revision, started)
	return err
}

// maxWithdrawnShare bounds what one snapshot may withdraw, as a fraction of what
// it lists: 1/20. Sources do take claims back (Microsoft dropped one extension
// from its removal table on 2026-12-25), but a listing that lost more than that
// was cut short or changed shape. A source that really changed what it lists
// takes a new revision.
const maxWithdrawnShare = 20

// AddDiscoverySnapshot commits claims and the checkpoint together. Only a
// newly inserted key can borrow the previous snapshot's absence. A snapshot
// that omits a few claims withdraws them; one that omits many is refused.
// Retrying a committed run or completing a superseded run leaves coverage alone.
func (st *Store) AddDiscoverySnapshot(ctx context.Context, source, revision string, started time.Time, rows []Sighting) (int, error) {
	var changed []Claim
	var withdrawn int64
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		var previous *time.Time
		var healthy bool
		err := tx.QueryRow(ctx, `SELECT checked_at, healthy FROM discovery_coverage
			WHERE source = $1 AND revision = $2 AND started_at = $3 FOR UPDATE`,
			source, revision, started).Scan(&previous, &healthy)
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("discovery poll superseded")
		}
		if err != nil || healthy {
			return err
		}
		if previous != nil {
			subjects, affected := make([]string, len(rows)), make([]string, len(rows))
			for i := range rows {
				rows[i].Discovery.LastAbsentAt = *previous
				subjects[i], affected[i] = rows[i].Subject, rows[i].Affected
				if strings.HasPrefix(subjects[i], "pkg:") {
					subjects[i] = NameOf(subjects[i])
				}
			}
			// A claim the listing no longer makes was withdrawn upstream. It
			// stays in the ledger, but without discovery evidence, so no later
			// snapshot is expected to carry it.
			tag, err := tx.Exec(ctx, `UPDATE sightings g SET discovery = NULL
				WHERE g.source = $1 AND g.discovery IS NOT NULL AND g.discovery->>'revision' = $2
				AND (g.discovery->>'observed_at')::timestamptz <= $3
				AND NOT EXISTS (SELECT 1 FROM unnest($4::text[], $5::text[]) AS incoming(subject, affected)
					WHERE incoming.subject = g.subject AND incoming.affected = g.affected)`,
				source, revision, started, subjects, affected)
			if err != nil {
				return err
			}
			if withdrawn = tag.RowsAffected(); withdrawn*maxWithdrawnShare > int64(len(rows)) {
				return fmt.Errorf("discovery snapshot of %d claims omitted %d previously observed", len(rows), withdrawn)
			}
		}
		changed, err = insertSightings(ctx, tx, rows)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE discovery_coverage SET checked_at = started_at, healthy = true WHERE source = $1`, source)
		return err
	})
	if err != nil {
		return 0, err
	}
	if withdrawn > 0 {
		slog.InfoContext(ctx, "discovery snapshot withdrew claims", "source", source, "withdrawn", withdrawn, "listed", len(rows))
	}
	// As with AddSightings, the queue hint is written after the ledger commits.
	// Discovery reads the ledger directly.
	return len(changed), st.Cite(ctx, changed)
}

// AddDiscoveryBatch writes one chunk of a streaming discovery poll, attaching
// the previous snapshot's checked_at as LastAbsentAt on newly inserted claims
// when completeSnapshot is true.
func (st *Store) AddDiscoveryBatch(
	ctx context.Context, source, revision string, started time.Time, completeSnapshot bool, rows []Sighting,
) (int, error) {
	var changed []Claim
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		var previous *time.Time
		var healthy bool
		err := tx.QueryRow(ctx, `SELECT checked_at, healthy FROM discovery_coverage
			WHERE source = $1 AND revision = $2 AND started_at = $3 FOR SHARE`,
			source, revision, started).Scan(&previous, &healthy)
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("discovery poll superseded")
		}
		if err != nil || healthy {
			return err
		}
		if completeSnapshot && previous != nil {
			for i := range rows {
				if rows[i].Discovery != nil {
					rows[i].Discovery.LastAbsentAt = *previous
				}
			}
		}
		changed, err = insertSightings(ctx, tx, rows)
		return err
	})
	if err != nil {
		return 0, err
	}
	return len(changed), st.Cite(ctx, changed)
}

// CompleteDiscoveryPoll certifies a streaming discovery poll after every batch
// succeeded, advancing checked_at to started and marking coverage healthy.
func (st *Store) CompleteDiscoveryPoll(ctx context.Context, source, revision string, started time.Time) error {
	tag, err := st.pool.Exec(ctx, `UPDATE discovery_coverage SET checked_at = started_at, healthy = true
		WHERE source = $1 AND revision = $2 AND started_at = $3`,
		source, revision, started)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("discovery poll superseded")
	}
	return nil
}

// DiscoverySample is the verdict and acquisition evidence for one artifact.
type DiscoverySample struct {
	DetectedAt         *time.Time
	SHA, Name, Version string
	Eligible           bool
	Excluded           bool
}

// DiscoveryInputs contains the verdicts, claims, and coverage read together.
type DiscoveryInputs struct {
	Claims   map[string][]Sighting
	Coverage map[string]DiscoveryCoverage
	Samples  []DiscoverySample
}

// DiscoveryEvidence reads the authoritative ledger under a single snapshot.
// Overflow aborts the batch so a truncated list can never imply exclusivity.
func (st *Store) DiscoveryEvidence(ctx context.Context, hashes [][]byte, sources []string) (DiscoveryInputs, error) {
	inputs := DiscoveryInputs{
		Claims:   make(map[string][]Sighting),
		Coverage: make(map[string]DiscoveryCoverage),
	}
	err := pgx.BeginTxFunc(ctx, st.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT
			coalesce(s.first_hostile_at, CASE WHEN s.acquired_independently IS NULL
				AND s.provenance->'fetch'->>'category' = 'new' AND s.provenance->'feed' IS NULL
				AND coalesce(s.provenance->'fetch'->>'original_url', '') = ''
				AND v.outcome = 'ok' AND `+defaultClassSQL("v", "")+` = 'hostile'
				AND v.summary->>'by' IN ('floor', 'ml', 'drift_heuristic', 'llm', 'drift_llm')
				AND s.label NOT IN ('good', 'dual-use', 'inconclusive', 'purgatory')
				THEN v.formed_at END),
			encode(s.sha256, 'hex'), coalesce(n.name, ''), s.version,
			coalesce((s.acquired_independently IS TRUE
				OR (s.acquired_independently IS NULL
					AND s.provenance->'fetch'->>'category' = 'new' AND s.provenance->'feed' IS NULL
					AND coalesce(s.provenance->'fetch'->>'original_url', '') = ''
					AND v.summary->>'by' IN ('floor', 'ml', 'drift_heuristic', 'llm', 'drift_llm')))
				AND v.outcome = 'ok' AND `+defaultClassSQL("v", "")+` = 'hostile'
				AND s.label NOT IN ('good', 'dual-use', 'inconclusive', 'purgatory')
				AND s.discovery_identity_ambiguous IS DISTINCT FROM true, false),
			s.acquired_independently IS FALSE OR s.provenance->'feed' IS NOT NULL
				OR s.label IN ('good', 'dual-use', 'inconclusive', 'purgatory')
			FROM samples s LEFT JOIN names n ON n.id = s.name_id
			LEFT JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = 1
			WHERE s.sha256 = ANY($1)`, hashes)
		if err != nil {
			return err
		}
		inputs.Samples, err = pgx.CollectRows(rows, pgx.RowToStructByPos[DiscoverySample])
		if err != nil {
			return err
		}
		var subjects []string
		for _, s := range inputs.Samples {
			if s.Eligible && s.DetectedAt != nil {
				subjects = append(subjects, s.SHA, s.Name)
			}
		}
		if len(subjects) == 0 {
			return nil
		}
		rows, err = tx.Query(ctx, `SELECT C.subject, C.source, C.operator, C.affected, C.claim, C.url, C.discovery,
			coalesce(C.published_at, 'epoch'::timestamptz), coalesce(C.first_seen, 'epoch'::timestamptz)
			FROM (
				SELECT subject, source, operator, affected, claim, url, discovery, published_at, first_seen
				FROM sightings WHERE subject = ANY($1) AND claim IN ('malicious', 'suspicious')
				UNION ALL
				SELECT subject, source, '', affected, 'malicious', '', NULL::jsonb, NULL::timestamptz, NULL::timestamptz
				FROM discovery_withdrawals WHERE subject = ANY($1)
			) C LIMIT $2`, subjects, ledgerRows+1)
		if err != nil {
			return err
		}
		for rows.Next() {
			var g Sighting
			err := rows.Scan(
				&g.Subject, &g.Source, &g.Operator, &g.Affected, &g.Claim,
				&g.URL, &g.Discovery, &g.PublishedAt, &g.FirstSeen,
			)
			if err != nil {
				rows.Close()
				return err
			}
			g.clean()
			if g.FirstSeen.Equal(time.Unix(0, 0)) {
				g.FirstSeen = time.Time{}
			}
			inputs.Claims[g.Subject] = append(inputs.Claims[g.Subject], g)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		total := 0
		for _, group := range inputs.Claims {
			total += len(group)
		}
		if total > ledgerRows {
			return fmt.Errorf("discovery ledger read exceeded %d claims", ledgerRows)
		}
		rows, err = tx.Query(ctx, `SELECT checked_at, source, revision, healthy
			FROM discovery_coverage WHERE source = ANY($1)`, sources)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[DiscoveryCoverage])
		for _, c := range list {
			inputs.Coverage[c.Source] = c
		}
		return err
	})
	return inputs, err
}

// WalkDiscoveryTimings visits the retained timing evidence for one source
// without materializing the source's full report in memory.
func (st *Store) WalkDiscoveryTimings(ctx context.Context, source string, visit func(Sighting)) error {
	rows, err := st.pool.Query(ctx, `SELECT subject, source, operator, affected, claim, url, discovery
		FROM sightings WHERE source = $1 AND discovery IS NOT NULL ORDER BY subject, affected`, source)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var g Sighting
		if err := rows.Scan(&g.Subject, &g.Source, &g.Operator, &g.Affected, &g.Claim, &g.URL, &g.Discovery); err != nil {
			return err
		}
		visit(g)
	}
	return rows.Err()
}
