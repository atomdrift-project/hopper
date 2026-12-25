package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"
)

// A move takes a file from one path on disk to another, and may change its
// label on the way (a triage ruling files a file under good/ or bad/). The
// filesystem half is hopper.MoveLocation; these are the catalog half, in the
// order it calls them. A member's path is relative to its container in
// contents, so moving an archive moves nothing else.

// Relabel is a label a move applies.
type Relabel struct {
	Label  string
	Source string
}

// ErrLabelChanged reports that a file's label is no longer the one a move
// expected, or is held by a good/bad conflict.
var ErrLabelChanged = errors.New("store: label changed or unresolved")

// Labelled is what a relabel needs to know about a file.
type Labelled struct {
	Label       string
	LabelSource string
	// Paths are where it is on disk, most recently seen first.
	Paths []string
}

// LabelOf returns a file's label and where it is.
func (st *Store) LabelOf(ctx context.Context, sha256 []byte) (*Labelled, error) {
	var l Labelled
	err := st.pool.QueryRow(ctx, `SELECT s.label::text, coalesce(s.label_source, ''),
			coalesce(array(SELECT l.path FROM locations l WHERE l.sample_id = s.id ORDER BY l.seen_at DESC, l.path), '{}')
		FROM samples s WHERE s.sha256 = $1`, sha256).Scan(&l.Label, &l.LabelSource, &l.Paths)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: label: %w", err)
	}
	return &l, nil
}

// Source is where a file's bytes can be read: its own paths on disk, or, for
// a member with none, an archive on disk that holds it.
type Source struct {
	// Holder is set when the file has no path of its own but an archive on
	// disk lists it.
	Holder *Holder
	// Paths are the file's own, most recently seen first.
	Paths []string
}

// Holder is an archive on disk and where a member sits in it.
type Holder struct {
	SHA256   string // hex
	FileType string
	Member   string // the member's path inside the archive
	Paths    []string
}

// extractable is the SQL test that member m, listed by contents, can be
// extracted from its holder: it is a named member, not an anonymous leaf
// (`##elf@0xb0a0`, a payload decoded or carved out of its holder's bytes),
// whose bytes no archive reader can produce.
const extractable = `position('##' in m.path) = 0`

// holdersWith and holdersFrom, around a select list, find the archives on
// disk that list member $1 at an extractable path, as p (the archive) and m
// (the member's entry).
//
// The GIN probe of contents is fenced off on its own. The planner guesses
// thousands of archives list any one id (contents' rarest common member's
// share, as statistics cannot see one id) where the truth is one or two, so
// joined to anything it prefers walking contents or samples in id order,
// expecting an early match, to the index: 9.7s a lookup on 2026-12-10, where
// the fenced probe takes 0.1ms. The cap bounds a member listed by hundreds of
// thousands of archives (the empty file is in 212k): the first 1024 holders
// stand for all of them.
const (
	holdersWith = `WITH h AS MATERIALIZED (
		SELECT parent_id, child_ids, paths FROM contents WHERE child_ids @> ARRAY[$1::bigint] LIMIT 1024)`
	holdersFrom = `FROM h
		JOIN samples p ON p.id = h.parent_id
		CROSS JOIN LATERAL unnest(h.child_ids, h.paths) AS m(child_id, path)
		WHERE p.id = ANY (ARRAY(SELECT parent_id FROM h)) AND m.child_id = $1 AND ` + extractable + `
		  AND EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = p.id)`
)

// unreadable are the types of the archives atomscan opens that this server
// cannot extract from: Source names one as a holder only for want of another.
var unreadable = []string{
	"cab", "chm", "deflate", "dmg", "doc", "elf", "iso", "msi", "ole", "pdf",
	"pe", "phar", "pkg_macos", "rar", "snap", "static_lib", "xls",
}

// Source returns where the file with this digest can be read. A file known
// but nowhere to be read has neither paths nor a holder. ErrNotFound means
// the file is not known at all.
func (st *Store) Source(ctx context.Context, sha256 []byte) (*Source, error) {
	var src Source
	var id int64
	err := st.pool.QueryRow(ctx, `SELECT s.id,
			coalesce(array(SELECT l.path FROM locations l WHERE l.sample_id = s.id ORDER BY l.seen_at DESC, l.path), '{}')
		FROM samples s WHERE s.sha256 = $1`, sha256).Scan(&id, &src.Paths)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: source: %w", err)
	}
	if len(src.Paths) > 0 {
		return &src, nil
	}
	// Two queries rather than one that ranks the holders: ranking would unnest
	// the listing of every holder, where LIMIT 1 stops at the first.
	for _, skip := range [][]string{unreadable, {}} {
		var h Holder
		err = st.pool.QueryRow(ctx, holdersWith+` SELECT encode(p.sha256, 'hex'), coalesce(p.file_type, ''), m.path,
				array(SELECT l.path FROM locations l WHERE l.sample_id = p.id ORDER BY l.seen_at DESC, l.path)
			`+holdersFrom+` AND coalesce(p.file_type, '') <> ALL ($2::text[])
			ORDER BY p.id LIMIT 1`, id, skip).Scan(&h.SHA256, &h.FileType, &h.Member, &h.Paths)
		if err == nil {
			src.Holder = &h
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("store: source: holder: %w", err)
		}
	}
	return &src, nil
}

// LocationsRecorded reports whether each of two paths is recorded as holding
// the file.
func (st *Store) LocationsRecorded(ctx context.Context, sha256 []byte, first, second string) (firstOK, secondOK bool, err error) {
	err = st.pool.QueryRow(ctx, `SELECT
			EXISTS (SELECT 1 FROM locations l JOIN samples s ON s.id = l.sample_id WHERE l.path = $2 AND s.sha256 = $1),
			EXISTS (SELECT 1 FROM locations l JOIN samples s ON s.id = l.sample_id WHERE l.path = $3 AND s.sha256 = $1)`,
		sha256, first, second).Scan(&firstOK, &secondOK)
	if err != nil {
		return false, false, fmt.Errorf("store: locations recorded: %w", err)
	}
	return firstOK, secondOK, nil
}

// PrepareMove records the destination of a move, and any label change, while
// the source is still recorded: whatever happens next, the catalog names a
// path that holds the bytes. It reports false when neither end is recorded
// for the file. A label other than expectedLabel, when one is given, is an
// error.
//
// The caller has put this file's bytes at newRel, or confirmed them there,
// before preparing (hopper.MoveLocation publishes or hashes the destination
// first). So a destination still recorded for other bytes is a stale row, left
// by a move whose source row outlived it, and it passes to this file, as a walk
// would pass it on finding these bytes there (locationSet). On 2026-12-14 one
// such row stopped a review/ file moving onto a pending/ copy of itself.
//
// A label change is appended to label_events, and a file labelled bad has
// its last scan flagged for triage. One that changes the review a lookup
// serves is announced (OnChange) once committed.
func (st *Store) PrepareMove(ctx context.Context, sha256 []byte, oldRel, newRel string, relabel *Relabel, expectedLabel string) (bool, error) {
	var (
		prepared  bool
		served    []moved
		id        int64
		displaced []byte // the file a stale destination row named
	)
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		displaced = nil // a retried transaction starts over
		var label, source string
		err := tx.QueryRow(ctx, `SELECT id, label::text, coalesce(label_source, '') FROM samples WHERE sha256 = $1 FOR NO KEY UPDATE`,
			sha256).Scan(&id, &label, &source)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if expectedLabel != "" && (label != expectedLabel || source == "conflict") {
			return ErrLabelChanged
		}
		var oldHeld, newHeld bool
		if err := tx.QueryRow(ctx, `SELECT
				EXISTS (SELECT 1 FROM locations WHERE path = $2 AND sample_id = $1 FOR NO KEY UPDATE),
				EXISTS (SELECT 1 FROM locations WHERE path = $3 AND sample_id = $1)`, id, oldRel, newRel).Scan(&oldHeld, &newHeld); err != nil {
			return err
		}
		if !oldHeld && !newHeld {
			return nil
		}
		if oldHeld && oldRel != newRel {
			err := tx.QueryRow(ctx, `DELETE FROM locations l USING samples s
				WHERE l.path = $1 AND l.sample_id <> $2 AND s.id = l.sample_id
				RETURNING s.sha256`, newRel, id).Scan(&displaced)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			tag, err := tx.Exec(ctx, `INSERT INTO locations (path, sample_id, source, feed, mtime)
				SELECT $2, sample_id, source, feed, mtime FROM locations WHERE path = $1
				ON CONFLICT (path) DO UPDATE SET seen_at = now() WHERE locations.sample_id = EXCLUDED.sample_id`, oldRel, newRel)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				// Recorded for other bytes since the stale row went: a
				// concurrent writer, not a leftover.
				return fmt.Errorf("destination %s holds other bytes", newRel)
			}
		}
		if relabel != nil {
			if served, err = applyRelabel(ctx, tx, id, sha256, label, source, *relabel); err != nil {
				return err
			}
		}
		prepared = true
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrLabelChanged) {
			return false, err
		}
		return false, fmt.Errorf("store: prepare move: %w", err)
	}
	if displaced != nil {
		slog.WarnContext(ctx, "store: move took over a stale location row", "path", newRel,
			"sha256", hex.EncodeToString(sha256), "displaced_sha256", hex.EncodeToString(displaced))
	}
	if prepared {
		st.notify(ctx, "label", served)
	}
	if prepared && relabel != nil {
		st.cascade(ctx, id)
	}
	return prepared, nil
}

// SetLabel changes a file's label where it stands. It is for a file with no
// path of its own to move: an archive member read out of its holder, or a
// row recorded without a location. It reports false when the file is not
// known. The change is recorded and announced as PrepareMove's is.
func (st *Store) SetLabel(ctx context.Context, sha256 []byte, to Relabel) (bool, error) {
	var (
		known  bool
		served []moved
		id     int64
	)
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		var label, source string
		err := tx.QueryRow(ctx, `SELECT id, label::text, coalesce(label_source, '') FROM samples WHERE sha256 = $1 FOR NO KEY UPDATE`,
			sha256).Scan(&id, &label, &source)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		served, err = applyRelabel(ctx, tx, id, sha256, label, source, to)
		known = err == nil
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: set label: %w", err)
	}
	st.notify(ctx, "label", served)
	if known {
		st.cascade(ctx, id)
	}
	return known, nil
}

// applyRelabel changes the label of the file id, which source labelled label,
// to the one to carries. A change of label is appended to label_events, and a
// file labelled bad has its last scan flagged for triage. It returns the
// change to the review a lookup serves, to announce, or nothing.
func applyRelabel(ctx context.Context, tx pgx.Tx, id int64, sha256 []byte, label, source string, to Relabel) ([]moved, error) {
	if label != to.Label {
		if _, err := tx.Exec(ctx, `INSERT INTO label_events (sha256, from_label, to_label, reason)
			VALUES (encode($1, 'hex'), $2, $3, 'triage')`, sha256, label, to.Label); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE samples SET label = $2::label, label_source = nullif($3, '') WHERE id = $1`,
		id, to.Label, to.Source); err != nil {
		return nil, err
	}
	if to.Label == "bad" {
		if _, err := tx.Exec(ctx, `UPDATE scans SET flagged = true WHERE sample_id = $1 AND NOT flagged`, id); err != nil {
			return nil, err
		}
	}
	if !relabelServes(label, source, to.Label, to.Source) {
		return nil, nil
	}
	return []moved{{from: servedLabel(label, source), to: servedLabel(to.Label, to.Source), id: id}}, nil
}

// ReviewCopy is a copy of a file in the review pool, and the copy that makes
// it redundant, if there is one.
type ReviewCopy struct {
	Path   string
	SHA256 string // hex
	Label  string
	// Keep is the file's most recently seen copy in the pool its label puts
	// it in: good/ for good, bad/ for bad, and so on, and pending/ or
	// incoming/, where promoter reads, for a file still unknown — never the
	// legacy unknown/ pool, which shares the label's name but which nothing
	// reads. Empty when it has none, and the review copy is the one to keep.
	Keep string
}

// ReviewCopies returns the review pool's copies after the path after, in path
// order, at most limit, each with the copy that makes it redundant.
//
// A ruling moves only a file's most recently seen copy, so a file with a copy
// in pending/ as well as one in review/ came out of a bulk review→pending
// move (2026-12-14) with its review copy still there, and a file labelled
// through another copy keeps its review copy for good: the review queue
// serves only unknown files, so nothing ever looks at it again.
//
// review/broken/ is skipped: the broken ruling files a copy there on purpose.
func (st *Store) ReviewCopies(ctx context.Context, after string, limit int) ([]ReviewCopy, error) {
	rows, err := st.pool.Query(ctx, `WITH w AS (
			SELECT path, sample_id FROM locations
			WHERE path > greatest($1, 'review/') AND path < 'review0' AND NOT starts_with(path, 'review/broken/')
			ORDER BY path LIMIT $2)
		SELECT w.path, encode(s.sha256, 'hex'), s.label::text, coalesce(k.path, '')
		FROM w JOIN samples s ON s.id = w.sample_id
		LEFT JOIN LATERAL (
			SELECT o.path FROM locations o
			WHERE o.sample_id = s.id
			  AND CASE WHEN s.label = 'unknown' THEN split_part(o.path, '/', 1) IN ('pending', 'incoming')
			           ELSE split_part(o.path, '/', 1) = s.label::text END
			ORDER BY o.seen_at DESC, o.path LIMIT 1) k ON true
		ORDER BY w.path`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("store: review copies: %w", err)
	}
	copies, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ReviewCopy])
	if err != nil {
		return nil, fmt.Errorf("store: review copies: %w", err)
	}
	return copies, nil
}

// FinishMove retires the source of a move once its destination is recorded,
// and reports whether the destination is.
func (st *Store) FinishMove(ctx context.Context, sha256 []byte, oldRel, newRel string) (bool, error) {
	var recorded bool
	err := st.pool.QueryRow(ctx, `WITH s AS (SELECT id FROM samples WHERE sha256 = $1),
		n AS (SELECT 1 FROM locations l JOIN s ON s.id = l.sample_id WHERE l.path = $3),
		gone AS (DELETE FROM locations l USING s WHERE l.path = $2 AND l.sample_id = s.id AND $2 <> $3 AND EXISTS (SELECT 1 FROM n))
		SELECT EXISTS (SELECT 1 FROM n)`, sha256, oldRel, newRel).Scan(&recorded)
	if err != nil {
		return false, fmt.Errorf("store: finish move: %w", err)
	}
	return recorded, nil
}

// Donors returns up to limit other paths of the file under pool/, for a move
// into pool to publish by hard link instead of by copy.
func (st *Store) Donors(ctx context.Context, sha256 []byte, pool string, limit int) ([]string, error) {
	if pool == "" || limit <= 0 {
		return nil, nil
	}
	rows, err := st.pool.Query(ctx, `SELECT l.path FROM locations l JOIN samples s ON s.id = l.sample_id
		WHERE s.sha256 = $1 AND starts_with(l.path, $2 || '/') ORDER BY l.path LIMIT $3`, sha256, pool, limit)
	if err != nil {
		return nil, fmt.Errorf("store: donors: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// maxSiblingRescan bounds what one conviction queues: a popular package
// holds every release and build, and a conviction must not become a bulk
// rescan of it.
const maxSiblingRescan = 64

// QueueSiblings queues for repair the other files of a convicted file's
// release name (other releases, and other files of the same release) that
// are still unknown and were judged under another ruleset than the
// conviction's evidence: their verdicts predate knowing the package is
// compromised. The newest first, at most maxSiblingRescan; a file already
// queued is left where it is. It returns how many were queued.
func (st *Store) QueueSiblings(ctx context.Context, sha256 []byte) (int64, error) {
	tag, err := st.pool.Exec(ctx, `WITH c AS (
			SELECT s.id, s.name_id, sc.scanned_at, sc.ruleset FROM samples s
			LEFT JOIN scans sc ON sc.sample_id = s.id
			WHERE s.sha256 = $1 AND s.name_id IS NOT NULL)
		INSERT INTO queue (sample_id, priority)
		SELECT x.id, $2 FROM (
			SELECT p.id FROM c
			JOIN samples p ON p.name_id = c.name_id AND p.id <> c.id AND p.label = 'unknown'
			LEFT JOIN scans ps ON ps.sample_id = p.id
			WHERE EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = p.id)
			  AND (ps.sample_id IS NULL OR ((c.scanned_at IS NULL OR ps.scanned_at <= c.scanned_at)
			                                AND ps.ruleset IS DISTINCT FROM c.ruleset))
			ORDER BY p.id DESC LIMIT $3) x
		ORDER BY x.id
		ON CONFLICT DO NOTHING`, sha256, int16(QueueRepair), maxSiblingRescan)
	if err != nil {
		return 0, fmt.Errorf("store: queue siblings %s: %w", hex.EncodeToString(sha256), err)
	}
	return tag.RowsAffected(), nil
}
