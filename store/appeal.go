package store

import (
	"context"
	"fmt"
	"net/netip"
	"time"
)

// Appeals: a customer's claim, relayed by beamline through a scan worker,
// that the verdict it was served on a file is a false positive. One row per
// organisation and file. The appeal queue hands out the files with an open
// appeal, and cyclotron's report of type "appeal" closes every appeal made
// before it. Each organisation gets one review per file: an appeal repeated
// after its review does not reopen it.
//
// A row also keeps who opened it and what they appealed, for the operators
// who answer it (cyclotron's /appeals page): the customer token's fingerprint,
// or for a visitor to our own site the address they came from, and the label
// and atomscan class as they stood. The appellant never reaches the review:
// who asks says nothing about whether the file is benign.

// appealsDDL makes the table, for Upgrade; schema.sql spells the same table
// for a new database.
const appealsDDL = `CREATE TABLE appeals (
	sample_id  bigint NOT NULL REFERENCES samples (id) ON DELETE CASCADE,
	oid        text   NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	token      text   NOT NULL DEFAULT '' CHECK (token ~ '^([0-9a-f]{16})?$'),
	ip         inet,
	label      label  NOT NULL,
	class      class,
	CHECK (token = '' OR ip IS NULL),
	PRIMARY KEY (sample_id, oid))`

// What Store.Appeal decided about an appeal.
const (
	AppealUnanalyzed = "unanalyzed" // hopper holds no such file
	AppealCleared    = "cleared"    // the file is already labelled good
	AppealUpheld     = "upheld"     // this organisation's appeal was reviewed and the label stands
	AppealQueued     = "queued"     // the appeal is open, newly or already
)

// Appellant is who made an appeal. OID is the organisation: a customer's, or
// ours ("atomdrift") for our own tokens. Token is a customer token's
// fingerprint (beamline's: the first 8 bytes of its SHA-256, in hex); IP is
// the address of a visitor to our own site, who has no token. At most one of
// the two is set; neither is for an appeal from one of our own tools.
type Appellant struct {
	IP    netip.Addr
	OID   string
	Token string
}

// Appeal records the appeal by who of the verdict on the file with digest sha256
// and reports what became of it: one of the Appeal constants. Only
// AppealQueued writes, and repeating an open appeal keeps its first time and
// first appellant. One statement decides and writes, so the decision and the
// row agree.
func (st *Store) Appeal(ctx context.Context, sha256 []byte, who Appellant) (string, error) {
	var ip any // NULL unless set
	if who.IP.IsValid() {
		ip = who.IP.String()
	}
	var status string
	err := st.pool.QueryRow(ctx, `WITH s AS (SELECT id, label FROM samples WHERE sha256 = $1), d AS (
			SELECT CASE
				WHEN NOT EXISTS (SELECT 1 FROM s) THEN $3::text
				WHEN (SELECT label FROM s) = 'good' THEN $4
				WHEN EXISTS (SELECT 1 FROM s
				             JOIN appeals p ON p.sample_id = s.id AND p.oid = $2
				             JOIN reports r ON r.sample_id = s.id AND r.report_type = 'appeal' AND r.created_at > p.created_at)
				THEN $5
				ELSE $6 END AS status
		), ins AS (
			INSERT INTO appeals (sample_id, oid, token, ip, label, class)
			SELECT s.id, $2, $7, $8::inet, s.label,
			       (SELECT a.class FROM verdicts a WHERE a.sample_id = s.id AND a.scanner_id = 1)
			FROM s, d WHERE d.status = $6
			ON CONFLICT (sample_id, oid) DO NOTHING)
		SELECT status FROM d`, sha256, who.OID, AppealUnanalyzed, AppealCleared, AppealUpheld, AppealQueued,
		who.Token, ip).Scan(&status)
	if err != nil {
		return "", fmt.Errorf("store: appeal: %w", err)
	}
	return status, nil
}

// appeal: files with an open appeal, one some organisation made after the
// file's newest appeal report (or with no report yet), not since labelled
// good. No time window: customers' appeals bound it and judgement drains it.
// The files carrying the crit 4+ trait found on the most of them go first, so
// a batch shares one over-firing rule (as fp-trait does), then the files the
// most organisations are waiting on, then the longest wait.
//
// The open appeal is the drain ($1, the queue's name, is the report type that
// closes one), so the queue takes triageFilter rather than triageShared,
// whose cooldown would hide an appeal made after a review until the file was
// next scanned. Nor does it take triageShared's labels: a dual-use or
// inconclusive ruling is kept out of routine triage, but an appeal of one
// answered "queued" and must be heard. A "missing" report parks a file for 72
// hours.
func appeal(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, appealFiles+`, worst AS (
			SELECT e->>'id' AS trait FROM c, jsonb_array_elements(CASE WHEN jsonb_typeof(c.top) = 'array' THEN c.top END) e
			WHERE `+num("e->'crit'")+` >= 4
			GROUP BY 1 ORDER BY count(DISTINCT c.id) DESC, 1 LIMIT 1
		)
		SELECT c.id FROM c LEFT JOIN worst ON c.top @> jsonb_build_array(jsonb_build_object('id', worst.trait))
		ORDER BY worst.trait IS NULL, c.orgs DESC, c.since, c.id LIMIT $3`)
}

// appealFiles is the appeal queue's membership: o, every file with an open
// appeal, with how many organisations wait on it and since when; c, the ones
// the queue hands out. appeal orders c and appealHealth measures it, so the
// alerts on the queue cannot drift from the queue. $1, $2, typesParam and
// popularParam are triageFilter's.
var appealFiles = `WITH o AS MATERIALIZED (
			SELECT p.sample_id, count(*) AS orgs, min(p.created_at) AS since FROM appeals p -- a row per organisation
			WHERE p.created_at > coalesce((SELECT max(r.created_at) FROM reports r
			                               WHERE r.sample_id = p.sample_id AND r.report_type = $1), '-infinity')
			GROUP BY p.sample_id
		), c AS MATERIALIZED (
			SELECT s.id, o.orgs, o.since, a.summary->'top' AS top FROM o
			JOIN samples s ON s.id = o.sample_id
			JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
			WHERE s.label <> 'good' AND ` + triageFilter + ` AND ` + triageServable + ` AND ` + triageSettled + `
			  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
			                  AND r.report_type = 'missing' AND r.created_at > now() - interval '72 hours')
		)`

// AppealHealth is what hopper's metrics report of the appeal queue.
type AppealHealth struct {
	// Wait is how long the oldest open appeal the queue would hand out has
	// waited; zero when there is none. Appeals run ahead of every other queue,
	// so a long wait means nothing is serving them.
	Wait time.Duration
	// Open counts the files the queue would hand out.
	Open int64
	// Stranded counts the files with an open appeal, not labelled good, that
	// the queue will not hand out: the bytes are gone or were reported
	// missing, atomscan has not judged them, or a marker or conflict holds
	// them. Their appealers were told "queued", and only a person can help.
	Stranded int64
}

// AppealHealth measures the appeal queue for hopper's metrics.
func (st *Store) AppealHealth(ctx context.Context) (AppealHealth, error) {
	var h AppealHealth
	var seconds *float64
	query, args := bindFilter(appealFiles+`
		SELECT extract(epoch FROM now() - min(c.since)), count(c.id),
		       (SELECT count(*) FROM o JOIN samples s ON s.id = o.sample_id WHERE s.label <> 'good') - count(c.id)
		FROM c`, []any{"appeal", [][]byte{}}, TriageFilter{})
	if err := st.pool.QueryRow(ctx, query, args...).Scan(&seconds, &h.Open, &h.Stranded); err != nil {
		return AppealHealth{}, fmt.Errorf("store: appeal health: %w", err)
	}
	if seconds != nil {
		h.Wait = time.Duration(max(*seconds, 0) * float64(time.Second))
	}
	return h, nil
}

// What became of an appeal, as AppealRecord.State says it.
const (
	AppealWaiting  = "waiting"  // open, and the appeal queue will hand the file out
	AppealStranded = "stranded" // open, and the queue will not hand the file out (see AppealHealth)
	AppealAnswered = "answered" // an appeal report on the file is newer than the appeal
	AppealSettled  = "settled"  // no review, but the file has since been labelled good
)

// appealReportMax bounds the review text AppealLog returns for each appeal:
// enough for a reviewer's conclusion, not a page of a whole transcript per row.
const appealReportMax = 4000

// AppealRecord is one appeal, as cyclotron's /appeals page shows it.
type AppealRecord struct {
	At time.Time `json:"created_at"`
	// The review that answered the appeal, when State is AppealAnswered:
	// when it was filed, by which provider, and the first appealReportMax
	// characters of what it said.
	AnsweredAt *time.Time `json:"answered_at,omitempty"`
	Provider   string     `json:"provider,omitempty"`
	Report     string     `json:"report,omitempty"`
	SHA256     string     `json:"sha256"`
	Name       string     `json:"name,omitempty"` // the package the file was released as, if known
	Version    string     `json:"version,omitempty"`
	// Appellant; see Appellant. IP is empty unless the appeal came from a
	// visitor to our site.
	OID   string `json:"oid"`
	Token string `json:"token,omitempty"`
	IP    string `json:"ip,omitempty"`
	// The verdict appealed, and the verdict now. Class is atomscan's, empty
	// when it had none.
	Label       string `json:"label"`
	Class       string `json:"class,omitempty"`
	LabelNow    string `json:"label_now"`
	ClassNow    string `json:"class_now,omitempty"`
	LabelSource string `json:"label_source,omitempty"` // who set LabelNow
	State       string `json:"state"`                  // one of the Appeal states above
	// Flipped: the appealed verdict no longer stands. The file has been
	// labelled good since, or atomscan now classes it lower than it did.
	Flipped bool `json:"flipped"`
}

// AppealLog returns the limit most recent appeals, newest first, with what
// became of each. It reads appealFiles, so a "waiting" appeal is one the
// queue would hand out and a "stranded" one is not, as the metrics count them.
func (st *Store) AppealLog(ctx context.Context, limit int) ([]AppealRecord, error) {
	query, args := bindFilter(appealFiles+`
		SELECT encode(s.sha256, 'hex'), coalesce(n.name, ''), s.version, p.oid, p.token, coalesce(host(p.ip), ''), p.created_at,
		       p.label::text, coalesce(p.class::text, ''), s.label::text, coalesce(a.class::text, ''), coalesce(s.label_source, ''),
		       (p.label <> 'good' AND s.label = 'good') OR coalesce(a.class < p.class, false),
		       CASE WHEN r.created_at IS NOT NULL THEN '`+AppealAnswered+`'
		            WHEN s.label = 'good' THEN '`+AppealSettled+`'
		            WHEN c.id IS NOT NULL THEN '`+AppealWaiting+`'
		            ELSE '`+AppealStranded+`' END,
		       r.created_at, coalesce(r.provider, ''), coalesce(left(r.content, $3), '')
		FROM (SELECT sample_id, oid, created_at, token, ip, label, class FROM appeals ORDER BY created_at DESC LIMIT $4) p
		JOIN samples s ON s.id = p.sample_id
		LEFT JOIN names n ON n.id = s.name_id
		LEFT JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN c ON c.id = s.id
		LEFT JOIN LATERAL (SELECT r.created_at, r.provider, r.content FROM reports r
		                   WHERE r.sample_id = s.id AND r.report_type = $1 AND r.created_at > p.created_at
		                   ORDER BY r.created_at LIMIT 1) r ON true
		ORDER BY p.created_at DESC, p.oid`, []any{"appeal", [][]byte{}, appealReportMax, limit}, TriageFilter{})
	rows, err := st.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: appeal log: %w", err)
	}
	defer rows.Close()
	var out []AppealRecord
	for rows.Next() {
		var a AppealRecord
		if err := rows.Scan(&a.SHA256, &a.Name, &a.Version, &a.OID, &a.Token, &a.IP, &a.At,
			&a.Label, &a.Class, &a.LabelNow, &a.ClassNow, &a.LabelSource, &a.Flipped, &a.State,
			&a.AnsweredAt, &a.Provider, &a.Report); err != nil {
			return nil, fmt.Errorf("store: appeal log: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: appeal log: %w", err)
	}
	return out, nil
}
