package store

// The reads of a service that shows the store to people (prism): a file with
// every scanner's opinion, what an archive holds and which archives hold a
// file, a feed of scanned files and the facets that filter it, the reports
// triage filed, and counts. They only read, and none of them reads a stored
// report unless asked (Reports): a top-level report can run to tens of
// megabytes.

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/jackc/pgx/v5"
)

// scannerNames is the scanners table by id.
var scannerNames = func() map[int16]string {
	m := map[int16]string{atomscan: "atomscan"}
	for _, by := range []map[string]int16{jurors, outside} {
		for name, id := range by {
			m[id] = name
		}
	}
	return m
}()

// Opinion is one scanner's current opinion of a file: a verdicts row.
type Opinion struct {
	FormedAt time.Time
	// FiresAt is the tightest false-positive budget at which the opinion
	// grades hostile: lower is worse, -1 never fires, nil unmeasured.
	FiresAt *int
	Outcome string
	// Class is benign, suspicious or hostile; empty when the scanner reached
	// none.
	Class   string
	Ruleset string
	// Summary is the rest of the scanner's own scale as it sent it: atomscan's
	// reason and strongest findings, the model's probability, the
	// interpreter's reading and confidence.
	Summary json.RawMessage
}

// Location is a path the file is held at on disk.
type Location struct {
	SeenAt time.Time
	Mtime  *time.Time
	Path   string
	Source string
	Feed   string
}

// Scan is a scanned artifact's last scan.
type Scan struct {
	At      time.Time
	Ruleset string
	Engine  string
	Flagged bool
}

// Sample is what the store holds about one file.
type Sample struct {
	CreatedAt   time.Time
	FetchedAt   *time.Time
	PublishedAt *time.Time
	// Scan is nil for a file only ever seen inside another.
	Scan *Scan
	// Location is the newest path the file is held at; nil when none.
	Location *Location
	// ModTime is the earliest mtime among the paths the file is held at, as
	// FeedRow.ModTime; nil when no location recorded one.
	ModTime *time.Time
	// Opinions holds each scanner's row by scanner name ("atomscan", "floor",
	// "ml", "llm", "clamav", …). A scanner with no row has made no statement.
	Opinions map[string]Opinion
	// Provenance is how the bytes arrived (fetch, package, artifact, registry).
	Provenance json.RawMessage
	// Description is what readers show for the file: an operator's ruling
	// description while it holds, else the LLM's reading; empty when there is
	// neither. DescribedBy says which (DescribedByRuling, DescribedByLLM).
	// Identity is what the ruling said the file is, "" otherwise: Sentence
	// joins the two as a lookup serves them.
	Description string
	DescribedBy string
	Identity    string
	// Ident is the identity block the file claims (claims.ident); nil when
	// no scan has read one.
	Ident json.RawMessage
	// Name is the release's package URL without a version, or the URL the
	// file was fetched from; empty for a loose file.
	Name        string
	Version     string
	Type        string
	Label       string
	LabelSource string
	URL         string
	SHA256      []byte
	ID          int64
	Size        int64 // 0 when unknown
	Cited       bool  // some sighting names the file (samples.cited)
}

// EcosystemOf returns the runtime ecosystem of a file filed under name with
// file type fileType (pkgparse's vocabulary: "javascript", "windows", …):
// its package URL's, else its file type's. "" when neither says. A distro
// package's ecosystem is its distro, the type's namespace (pkg:apk/wolfi/curl
// is wolfi, pkg:alpm/aur/yay arch), or linux for a distro no ecosystem names;
// the apk type is Alpine's, never Android's.
func EcosystemOf(name, fileType string) string {
	if rest, ok := strings.CutPrefix(name, "pkg:"); ok {
		typ, path, _ := strings.Cut(rest, "/")
		switch typ = strings.ToLower(typ); typ {
		case "deb", "rpm", "apk", "alpm":
			ns, _, _ := strings.Cut(path, "/")
			return cmp.Or(pkgparse.NormalizeEcosystem(ns), "linux")
		default:
			if eco := pkgparse.PURLEcosystem(typ); eco != "" {
				return eco
			}
		}
	}
	return pkgparse.NormalizeEcosystem(fileType)
}

// newestLocation is a LATERAL subquery for the newest path a sample (s) is
// held at; locations_sample serves it.
const newestLocation = `LEFT JOIN LATERAL (SELECT x.path, coalesce(x.source, '') AS source, coalesce(x.feed, '') AS feed,
		x.mtime, x.seen_at FROM locations x WHERE x.sample_id = s.id ORDER BY x.seen_at DESC, x.path LIMIT 1) l ON true`

// Sample returns what the store holds about exact bytes.
func (st *Store) Sample(ctx context.Context, sha256 []byte) (*Sample, error) {
	return st.sample(ctx, "", "", []any{sha256})
}

// sample reads the sample with the digest that is args' first, and the
// columns more names into dest; join is what they are read from.
func (st *Store) sample(ctx context.Context, more, join string, args []any, dest ...any) (*Sample, error) {
	var (
		s                       Sample
		scanned                 *time.Time
		ruleset, engine         *string
		flagged                 *bool
		path, source, feed      *string
		mtime, seen, modTime    *time.Time
		ident, provenance       []byte
		opinions                []byte
		published, fetched      *time.Time
		name, fileType, labelBy *string
		ruling                  string
	)
	err := st.pool.QueryRow(ctx, `SELECT s.id, s.sha256, coalesce(s.size_bytes, 0), s.file_type, s.label::text,
			s.label_source, s.created_at, n.name, s.version, s.published_at, coalesce(s.url, ''), s.fetched_at,
			s.provenance, s.cited, c.ident, sc.scanned_at, sc.ruleset, sc.engine, sc.flagged,
			l.path, l.source, l.feed, l.mtime, l.seen_at, coalesce(d.description, ''), coalesce(d.identity, ''),
			(SELECT min(x.mtime) FROM locations x WHERE x.sample_id = s.id),
			(SELECT json_agg(json_build_object(`+opinionFields("o")+`)) FROM verdicts o WHERE o.sample_id = s.id)`+more+`
		FROM samples s
		LEFT JOIN names n ON n.id = s.name_id
		LEFT JOIN claims c ON c.sample_id = s.id
		LEFT JOIN scans sc ON sc.sample_id = s.id
		`+descriptionJoin+`
		`+newestLocation+`
		`+join+`
		WHERE s.sha256 = $1`, args...).Scan(append([]any{
		&s.ID, &s.SHA256, &s.Size, &fileType, &s.Label,
		&labelBy, &s.CreatedAt, &name, &s.Version, &published, &s.URL, &fetched,
		&provenance, &s.Cited, &ident, &scanned, &ruleset, &engine, &flagged,
		&path, &source, &feed, &mtime, &seen, &ruling, &s.Identity, &modTime, &opinions,
	}, dest...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: sample: %w", err)
	}
	s.Name, s.Type, s.LabelSource = deref(name), deref(fileType), deref(labelBy)
	s.CreatedAt, s.PublishedAt, s.FetchedAt, s.ModTime = s.CreatedAt.UTC(), utc(published), utc(fetched), utc(modTime)
	s.Provenance, s.Ident = json.RawMessage(provenance), json.RawMessage(ident)
	if scanned != nil {
		s.Scan = &Scan{At: scanned.UTC(), Ruleset: deref(ruleset), Engine: deref(engine), Flagged: flagged != nil && *flagged}
	}
	if path != nil {
		s.Location = &Location{Path: *path, Source: deref(source), Feed: deref(feed), Mtime: utc(mtime), SeenAt: seen.UTC()}
	}
	if s.Opinions, err = opinionsOf(opinions); err != nil {
		return nil, fmt.Errorf("store: opinions of sample %d: %w", s.ID, err)
	}
	s.Description, s.DescribedBy = described(ruling, s.Opinions["llm"].Summary)
	return &s, nil
}

// opinionFields are the json_build_object arguments for the verdict row alias
// as opinionsOf reads it.
func opinionFields(alias string) string {
	return strings.ReplaceAll(`'Scanner', v.scanner_id, 'FormedAt', v.formed_at, 'Outcome', v.outcome,
		'Class', coalesce(v.class::text, ''), 'FiresAt', v.fires_at, 'Ruleset', v.ruleset, 'Summary', v.summary`, "v.", alias+".")
}

// opinionsOf reads a json_agg of opinionFields, by scanner name; nil when no
// scanner has judged the file.
func opinionsOf(raw []byte) (map[string]Opinion, error) {
	rows, err := jsonRows[struct {
		Opinion

		Scanner int16
	}](raw)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	out := make(map[string]Opinion, len(rows))
	for i := range rows {
		o := rows[i].Opinion
		o.FormedAt = o.FormedAt.UTC()
		if string(o.Summary) == "null" {
			o.Summary = nil
		}
		out[scannerNames[rows[i].Scanner]] = o
	}
	return out, nil
}

// Opinions returns every scanner's opinion of each sample, by sample id and
// then scanner name. A sample no scanner has judged is absent.
func (st *Store) Opinions(ctx context.Context, ids []int64) (map[int64]map[string]Opinion, error) {
	out := make(map[int64]map[string]Opinion, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := st.pool.Query(ctx, `SELECT sample_id, scanner_id, formed_at, outcome::text, coalesce(class::text, ''),
			fires_at, ruleset, summary
		FROM verdicts WHERE sample_id = ANY ($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("store: opinions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id      int64
			scanner int16
			o       Opinion
			fires   *int
			summary []byte
		)
		if err := rows.Scan(&id, &scanner, &o.FormedAt, &o.Outcome, &o.Class, &fires, &o.Ruleset, &summary); err != nil {
			return nil, fmt.Errorf("store: opinions: %w", err)
		}
		o.FormedAt, o.FiresAt, o.Summary = o.FormedAt.UTC(), fires, json.RawMessage(summary)
		if out[id] == nil {
			out[id] = map[string]Opinion{}
		}
		out[id][scannerNames[scanner]] = o
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: opinions: %w", err)
	}
	return out, nil
}

// Member is a file an archive holds, directly or inside one of its members.
type Member struct {
	// Opinions holds each scanner's row by scanner name, as Sample's does.
	Opinions map[string]Opinion
	Path     string // where it sits in Parent
	Type     string
	SHA256   []byte
	ID       int64
	Parent   int64 // the sample id of the archive that lists it
	Size     int64 // 0 when unknown
	Depth    int   // 1 for the archive's own members
}

// maxMemberDepth bounds how far Members walks down: nesting deeper than this
// is a zip bomb, or an archive that holds itself further down.
const maxMemberDepth = 16

// Members lists what the archive with sample id holds, breadth first: its
// members in the order its list gives them, then theirs, at most limit in
// all. truncated reports that more exist.
func (st *Store) Members(ctx context.Context, id int64, limit int) (members []Member, truncated bool, err error) {
	limit = max(limit, 1)
	rows, err := st.pool.Query(ctx, `WITH RECURSIVE t (parent_id, id, path, depth, ord) AS (
			SELECT k.parent_id, m.id, m.path, 1, m.ord
			FROM contents k, unnest(k.child_ids, k.paths) WITH ORDINALITY AS m (id, path, ord)
			WHERE k.parent_id = $1
			UNION ALL
			SELECT k.parent_id, m.id, m.path, t.depth + 1, m.ord
			FROM t JOIN contents k ON k.parent_id = t.id,
				unnest(k.child_ids, k.paths) WITH ORDINALITY AS m (id, path, ord)
			WHERE t.depth < $3)
		SELECT t.parent_id, t.id, t.path, t.depth, s.sha256, coalesce(s.size_bytes, 0), coalesce(s.file_type, ''),
			(SELECT json_agg(json_build_object(`+opinionFields("o")+`)) FROM verdicts o WHERE o.sample_id = t.id)
		FROM (SELECT parent_id, id, path, depth, ord FROM t LIMIT $2) t JOIN samples s ON s.id = t.id
		ORDER BY t.depth, t.parent_id, t.ord`, id, limit+1, maxMemberDepth)
	if err != nil {
		return nil, false, fmt.Errorf("store: members: %w", err)
	}
	members, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Member, error) {
		var m Member
		var opinions []byte
		err := row.Scan(&m.Parent, &m.ID, &m.Path, &m.Depth, &m.SHA256, &m.Size, &m.Type, &opinions)
		if err == nil {
			m.Opinions, err = opinionsOf(opinions)
		}
		return m, err
	})
	if err != nil {
		return nil, false, fmt.Errorf("store: members: %w", err)
	}
	if len(members) > limit {
		return members[:limit], true, nil
	}
	return members, false, nil
}

// Reports returns atomscan's stored report of each sample, as it was
// uploaded, by sample id. A sample with none is absent.
func (st *Store) Reports(ctx context.Context, ids []int64) (map[int64][]byte, error) {
	out := make(map[int64][]byte, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := st.pool.Query(ctx, `SELECT sample_id, detail FROM verdicts
		WHERE sample_id = ANY ($1) AND scanner_id = $2 AND detail IS NOT NULL`, ids, atomscan)
	if err != nil {
		return nil, fmt.Errorf("store: reports: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id     int64
			packed []byte
		)
		if err := rows.Scan(&id, &packed); err != nil {
			return nil, fmt.Errorf("store: reports: %w", err)
		}
		report, err := st.dec.DecodeAll(packed, nil)
		if err != nil {
			return nil, fmt.Errorf("store: report of sample %d: %w", id, err)
		}
		out[id] = report
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: reports: %w", err)
	}
	return out, nil
}

// Parent is an archive that holds a file.
type Parent struct {
	ScannedAt time.Time // zero if never scanned on its own
	FiresAt   *int      // atomscan's level; nil unmeasured
	Location  *Location
	Path      string // where the file sits in it
	Name      string
	Version   string
	Type      string
	Class     string // atomscan's class; empty when none
	Filename  string // the name it arrived under (provenance), if known
	SHA256    []byte
	ID        int64
}

// Parents returns up to limit archives that list exact bytes among their
// members, the most recently scanned first.
func (st *Store) Parents(ctx context.Context, sha256 []byte, limit int) ([]Parent, error) {
	// s is the archive, as newestLocation names it; c the file it holds.
	rows, err := st.pool.Query(ctx, `SELECT s.id, s.sha256, coalesce(n.name, ''), s.version, coalesce(s.file_type, ''),
			m.path, coalesce(v.class::text, ''), v.fires_at, sc.scanned_at,
			coalesce(s.provenance->'artifact'->>'filename', ''), l.path, l.source, l.feed, l.mtime, l.seen_at
		FROM samples c
		JOIN contents k ON k.child_ids @> ARRAY[c.id]
		CROSS JOIN LATERAL (SELECT u.path FROM unnest(k.child_ids, k.paths) u (id, path) WHERE u.id = c.id LIMIT 1) m
		JOIN samples s ON s.id = k.parent_id
		LEFT JOIN names n ON n.id = s.name_id
		LEFT JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = $3
		LEFT JOIN scans sc ON sc.sample_id = s.id
		`+newestLocation+`
		WHERE c.sha256 = $1
		ORDER BY sc.scanned_at DESC NULLS LAST, s.id DESC
		LIMIT $2`, sha256, max(limit, 1), atomscan)
	if err != nil {
		return nil, fmt.Errorf("store: parents: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Parent, error) {
		var (
			p                  Parent
			fires              *int
			scanned            *time.Time
			path, source, feed *string
			mtime, seen        *time.Time
		)
		err := row.Scan(&p.ID, &p.SHA256, &p.Name, &p.Version, &p.Type, &p.Path, &p.Class, &fires, &scanned,
			&p.Filename, &path, &source, &feed, &mtime, &seen)
		p.FiresAt = fires
		if scanned != nil {
			p.ScannedAt = scanned.UTC()
		}
		if path != nil {
			p.Location = &Location{Path: *path, Source: deref(source), Feed: deref(feed), Mtime: utc(mtime), SeenAt: seen.UTC()}
		}
		return p, err
	})
	if err != nil {
		return nil, fmt.Errorf("store: parents: %w", err)
	}
	return out, nil
}

// FiledReport is a report triage filed about a file (the reports table).
type FiledReport struct {
	CreatedAt  time.Time
	Type       string
	Content    string
	Provider   string
	ID         int64
	DurationMS int
}

// LatestReport returns the newest report of reportType filed about exact
// bytes.
func (st *Store) LatestReport(ctx context.Context, sha256 []byte, reportType string) (*FiledReport, error) {
	var r FiledReport
	err := st.pool.QueryRow(ctx, `SELECT r.id, r.report_type, r.content, r.provider, r.duration_ms, r.created_at
		FROM samples s JOIN reports r ON r.sample_id = s.id
		WHERE s.sha256 = $1 AND r.report_type = $2
		ORDER BY r.created_at DESC LIMIT 1`, sha256, reportType).Scan(
		&r.ID, &r.Type, &r.Content, &r.Provider, &r.DurationMS, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: report: %w", err)
	}
	r.CreatedAt = r.CreatedAt.UTC()
	return &r, nil
}

// Count returns how many samples have ids above after, and the highest id
// there is: a reader counts the store once (after 0), then only what arrived
// since, an index range over the new rows.
func (st *Store) Count(ctx context.Context, after int64) (n, maxID int64, err error) {
	err = st.pool.QueryRow(ctx, `SELECT count(*), coalesce(max(id), $1::bigint) FROM samples WHERE id > $1::bigint`,
		after).Scan(&n, &maxID)
	if err != nil {
		return 0, 0, fmt.Errorf("store: count: %w", err)
	}
	return n, maxID, nil
}

// Named returns the names, of those given, that some sample is filed under,
// spelled as they were given. Names are spelled as NameOf spells them.
func (st *Store) Named(ctx context.Context, names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := st.pool.Query(ctx, `SELECT n.name FROM names n
		WHERE n.name = ANY ($1) AND EXISTS (SELECT 1 FROM samples s WHERE s.name_id = n.id)
		ORDER BY n.name`, names)
	if err != nil {
		return nil, fmt.Errorf("store: named: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("store: named: %w", err)
	}
	return out, nil
}

// MaxFeedLimit is the most rows one Feed page reads. A caller showing a whole
// period asks for it in one statement: a week of hostile files is some 6,000
// (2026-12), so this leaves room for a doubling.
const MaxFeedLimit = 16000

// FeedQuery selects scanned files for a feed, newest first. Zero fields
// match everything.
type FeedQuery struct {
	// Since and Until bound when the store learned of the file, [Since, Until).
	Since time.Time
	Until time.Time
	// Name and Version pin a release; Names lists names to keep, any of them.
	// All are spelled as NameOf spells them.
	Name    string
	Version string
	// Facets are facet names, spelled as the query tokens that ask for them
	// ("eco:vscode", "source:openvsx"; store/facets.go): a file must be
	// filed under every one.
	Facets []string
	// Search matches an exact lowercase sha256, an exact name, or a
	// case-insensitive substring of the name a file arrived under or a path
	// it is held at.
	Search string
	// ClaimName and ClaimSigner keep files whose identity block claims this
	// name or signer, inside archives too: the executable that carries a
	// signer's claim sits inside its installers.
	ClaimName   string
	ClaimSigner string
	// Shape keeps files whose molecule has this shape, as mol.Shape spells
	// it: a formula is matched by its shape, whatever its counts.
	Shape string
	Label string
	Names []string
	// Also, when set, widens the feed by a second page of up to Limit files,
	// read in the same statement: the query again, with Also's filters in
	// place of its own. A file on both is returned once.
	Also *FeedAlso
	// FPR is an exact caller override. Nil uses each verdict's recorded default.
	FPR *uint16
	// Classes are the classes to keep: atomscan's at that budget, or one a review
	// settled (Served), which takes precedence. Empty keeps every file
	// atomscan reached a class on.
	Classes []string
	// UntracedHosts are hosts whose URLs do not trace a file (see
	// Traceable): the malware download sites a collector fetches samples
	// from by hash. Lowercase.
	UntracedHosts []string
	Offset        int
	Limit         int // clamped to 1–MaxFeedLimit
	// Cited keeps files some sighting names.
	Cited bool
	// TopLevel keeps files no archive lists among its members.
	TopLevel bool
	// Traceable keeps files someone else can trace: a package, named by a
	// pkg: URL, or a file with a URL whose host is not one of UntracedHosts
	// or under one. A URL whose host cannot be read still counts, so the
	// caller can decide.
	Traceable bool
	// Identity fills each row's Organization and Project. It costs a claims
	// probe a row, about 0.6 ms on a page of old, scattered files that the
	// cache does not hold (galadriel, 2026-12-10), so only a caller that
	// shows them asks.
	Identity bool
}

// FeedAlso are the filters of a feed's second page (FeedQuery.Also), each read
// as FeedQuery's of the same name.
type FeedAlso struct {
	Label   string
	Classes []string
	Cited   bool
}

// FeedRow is one file of a feed.
type FeedRow struct {
	CreatedAt time.Time
	ScannedAt time.Time // zero for a member that was never scanned alone
	FiresAt   *int      // atomscan's level
	Cutoff    *uint16   // model's recommended hostile cutoff, when known
	MLProb    *float64  // the model's probability, when it gave one
	LLMConf   *float64  // the interpreter's confidence, when it read the file
	Name      string
	Version   string
	Type      string
	Label     string
	// Reviewed is the review that settled the file (Served): good, bad or
	// dual-use; "" for none. Good and bad take precedence over Class.
	Reviewed string
	URL      string
	// Filename is the name the file arrived under (provenance), else empty.
	Filename string
	// Path, Source and Feed are its newest location; empty when none.
	Path     string
	Source   string
	Feed     string
	Class    string // atomscan's
	Reason   string // atomscan's sentence, when it gave one
	LLMClass string // the interpreter's grade
	LLMWhy   string // the interpreter's reading
	// Description is what readers show for the file: an operator's ruling
	// description while it holds, else LLMWhy. DescribedBy says which
	// (DescribedByRuling, DescribedByLLM); both are empty when neither says.
	// Identity is what the ruling said the file is, "" otherwise.
	Description string
	DescribedBy string
	Identity    string
	// RegistryTitle, RegistryDescription (up to 300 characters) and
	// RegistryDownloads come from the registry record in the provenance.
	RegistryTitle       string
	RegistryDescription string
	// RegistryPublished is when the registry says this release was published
	// (the record's published_at); zero when the record gave none.
	RegistryPublished time.Time
	// ModTime is the earliest mtime among the paths the file is held at: when
	// its bytes reached our disk, or an older date a corpus kept for them.
	// Moves keep it. Zero when no location recorded one.
	ModTime time.Time
	// Organization and Project are who the file says made it and what it
	// says it is, from cleave's identity claim (a PE's version resource, a
	// Go binary's module path); empty when it named neither, or when the
	// query did not ask (FeedQuery.Identity).
	Organization string
	Project      string
	Top          []Finding // atomscan's strongest findings
	// Mol is the malecule formula of atomscan's report, and Shape its shape
	// (mol.Shape); both empty when the report states none, or was stored
	// before writers copied them out (FillShapes).
	Mol   string
	Shape string
	// Facets are what it is filed under, as facetsOf names them: what the
	// feed's eco: and source: filters match.
	Facets            []string
	SHA256            []byte
	ID                int64
	RegistryDownloads int64
	Cited             bool
}

// Feed returns the files a query selects, newest first (by sample id, the
// order the store learned of them). Without a claim to match, it reads only
// scanned artifacts, walking scans' key down; with one, it reads the files
// claiming it, members included.
func (st *Store) Feed(ctx context.Context, q *FeedQuery) ([]FeedRow, error) {
	var ids idRange
	if !q.Since.IsZero() || !q.Until.IsZero() {
		var err error
		if ids, err = st.idsBetween(ctx, q.Since, q.Until); err != nil {
			return nil, err
		}
	}
	facets, err := st.facetsNamed(ctx, q.Facets)
	if err != nil {
		return nil, err
	}
	if len(facets) < len(q.Facets) {
		return nil, nil // no file is filed under a facet nothing has
	}
	query, args := feedSQL(q, ids, facets)
	rows, err := st.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: feed: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (FeedRow, error) {
		var (
			r                    FeedRow
			fires                *int
			scanned              *time.Time
			sum, llm             []byte
			ruling               string
			path, source, feed   *string
			mlProb               *float64
			downloads            *float64
			published, modTime   *time.Time
			title, desc, fname   string
			name, fileType, ucls *string
			labelBy              *string
			feeds, sighted       []string
		)
		err := row.Scan(&r.ID, &r.SHA256, &name, &r.Version, &fileType, &r.Label, &labelBy, &r.CreatedAt, &r.URL, &r.Cited,
			&fname, &path, &source, &feed, &r.Class, &fires, &sum, &mlProb, &ucls, &llm, &ruling, &r.Identity, &scanned,
			&title, &desc, &downloads, &published, &modTime, &r.Organization, &r.Project, &feeds, &sighted)
		if err != nil {
			return r, err
		}
		r.Name, r.Type, r.LLMClass = deref(name), deref(fileType), deref(ucls)
		r.Reviewed = Served(r.Label, deref(labelBy))
		r.Facets = facetsOf(r.Name, r.Type, feeds, sighted)
		r.Filename, r.RegistryTitle, r.RegistryDescription = fname, title, desc
		r.Path, r.Source, r.Feed = deref(path), deref(source), deref(feed)
		r.CreatedAt, r.FiresAt, r.MLProb = r.CreatedAt.UTC(), fires, mlProb
		if downloads != nil {
			r.RegistryDownloads = int64(*downloads)
		}
		if published != nil {
			r.RegistryPublished = published.UTC()
		}
		if modTime != nil {
			r.ModTime = modTime.UTC()
		}
		if scanned != nil {
			r.ScannedAt = scanned.UTC()
		}
		var atom summary
		if len(sum) > 0 && json.Unmarshal(sum, &atom) == nil {
			r.Reason, r.Top, r.Mol, r.Shape = atom.Reason, atom.Top, atom.Mol, atom.Shape
			r.Cutoff = atom.Cutoff
			if r.Cutoff == nil {
				r.Cutoff = atom.DefaultFPR
			}
		}
		var in struct {
			Conf   *float64 `json:"conf"`
			Reason string   `json:"reason"`
		}
		if len(llm) > 0 && json.Unmarshal(llm, &in) == nil {
			r.LLMWhy, r.LLMConf = in.Reason, in.Conf
		}
		r.Description, r.DescribedBy = described(ruling, llm)
		return r, nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: feed: %w", err)
	}
	return out, nil
}

// windowSlack is how far past a window's id bounds Feed still looks: ids are
// taken by concurrent writers whose clocks and commits interleave, so a row
// created inside the window can sit just outside its id range.
const windowSlack = 10000

// idRange bounds sample ids, [lo, hi); zero leaves an end open.
type idRange struct{ lo, hi int64 }

// idsBetween returns the range of sample ids created in [since, until): each
// end is the lowest id created at or after it, and a zero time leaves its end
// open. It bisects the key. Ids are handed out as files arrive, so created_at
// rises with them, and a window on one is a range of the other: a feed window
// then reads only its own rows, where an index on created_at would cost every
// insert to save it. The window's own predicate still decides each row.
//
// Both ends are found in one statement, each step of which probes the key
// once: some 35 probes an end, 1 ms, where a statement a probe cost a feed 70
// round trips (2026-12-19).
func (st *Store) idsBetween(ctx context.Context, since, until time.Time) (idRange, error) {
	var ids idRange
	ends := []*time.Time{&since, &until}
	for i, t := range ends {
		if t.IsZero() {
			ends[i] = nil
		}
	}
	var lo, hi *int64
	err := st.pool.QueryRow(ctx, `WITH RECURSIVE b (at, lo, hi) AS (
			SELECT t.at, (SELECT coalesce(min(id), 0) FROM samples), (SELECT coalesce(max(id), 0) + 1 FROM samples)
			FROM (VALUES ($1::timestamptz), ($2::timestamptz)) t (at) WHERE t.at IS NOT NULL
			UNION ALL
			SELECT b.at, CASE WHEN m.created_at < b.at THEN m.id + 1 ELSE b.lo END,
				CASE WHEN m.created_at < b.at THEN b.hi ELSE b.lo + (b.hi - b.lo) / 2 END
			FROM b LEFT JOIN LATERAL (SELECT s.id, s.created_at FROM samples s
				WHERE s.id >= b.lo + (b.hi - b.lo) / 2 ORDER BY s.id LIMIT 1) m ON true
			WHERE b.lo < b.hi)
		SELECT min(lo) FILTER (WHERE at = $1), min(lo) FILTER (WHERE at = $2) FROM b WHERE lo >= hi`,
		ends[0], ends[1]).Scan(&lo, &hi)
	if err != nil {
		return ids, fmt.Errorf("store: feed window: %w", err)
	}
	if lo != nil {
		ids.lo = *lo
	}
	if hi != nil {
		ids.hi = *hi
	}
	return ids, nil
}

// feedSQL builds Feed's statement. Each filter is a literal predicate with its
// value bound, so a generic plan still sees which ones apply; the label alone
// is spelled out, for its selectivity (see there). ids is the window's id
// range (idsBetween); facets are the ids of filter.Facets.
//
// It runs in two steps. The page CTE picks the page's sample ids, joining only
// what the filters read; the outer query then fetches the columns shown for
// those ids alone. The planner misjudges how many rows a class filter keeps
// (2 estimated, 25k actual, on galadriel 2026-12-03), so in one statement it
// fetched every column for every match and sorted them to keep a page. A
// fallout page went from 9.9M buffers and 20.7 s to 532k and 0.66 s.
func feedSQL(filter *FeedQuery, ids idRange, facets []int16) (query string, args []any) {
	bind := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	var budget string
	if filter.FPR != nil {
		budget = bind(int(*filter.FPR))
	}
	effective := defaultClassSQL("v", budget)
	var pages string
	if filter.Also == nil {
		pages = pageSQL("page", filter, ids, facets, effective, bind)
	} else {
		also := *filter
		also.Label, also.Classes, also.Cited = filter.Also.Label, filter.Also.Classes, filter.Also.Cited
		pages = pageSQL("page1", filter, ids, facets, effective, bind) + `,
			` + pageSQL("page2", &also, ids, facets, effective, bind) + `,
			page AS MATERIALIZED (SELECT id FROM page1 UNION SELECT id FROM page2)`
	}
	ident, claims := `'', ''`, ""
	if filter.Identity {
		ident = `coalesce(c.ident->'organization'->>'value', ''), coalesce(c.ident->'project'->>'value', '')`
		claims = `LEFT JOIN claims c ON c.sample_id = s.id`
	}
	query = `WITH ` + pages + `
		SELECT s.id, s.sha256, n.name, s.version, s.file_type, s.label::text, s.label_source, s.created_at, coalesce(s.url, ''), s.cited,
			coalesce(s.provenance->'artifact'->>'filename', ''), l.path, l.source, l.feed,
			coalesce(` + effective + `::text, ''), v.fires_at, v.summary,
			CASE WHEN jsonb_typeof(ml.summary->'prob') = 'number' THEN (ml.summary->>'prob')::float8 END,
			llm.class::text, llm.summary, coalesce(d.description, ''), coalesce(d.identity, ''), sc.scanned_at,
			coalesce(s.provenance->'registry'->'record'->>'title', ''),
			coalesce(left(s.provenance->'registry'->'record'->>'description', 300), ''),
			CASE WHEN jsonb_typeof(s.provenance->'registry'->'record'->'downloads_total') = 'number'
				THEN (s.provenance->'registry'->'record'->>'downloads_total')::float8 END,
			CASE WHEN jsonb_typeof(s.provenance->'registry'->'record'->'published_at') = 'number'
				AND (s.provenance->'registry'->'record'->>'published_at')::float8 > 0
				THEN to_timestamp((s.provenance->'registry'->'record'->>'published_at')::float8) END,
			(SELECT min(x.mtime) FROM locations x WHERE x.sample_id = s.id),
			` + ident + `,
			` + facetInputs + `
		FROM page p
		JOIN samples s ON s.id = p.id
		JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = ` + atomscanLiteral + `
		LEFT JOIN scans sc ON sc.sample_id = s.id
		LEFT JOIN names n ON n.id = s.name_id
		LEFT JOIN verdicts ml ON ml.sample_id = s.id AND ml.scanner_id = 3
		LEFT JOIN verdicts llm ON llm.sample_id = s.id AND llm.scanner_id = 4
		` + descriptionJoin + `
		` + claims + `
		` + newestLocation + `
		ORDER BY p.id DESC`
	return query, args
}

// atomscanLiteral is atomscan's scanner id spelled out: a literal lets a
// generic plan use the partial default-class index.
const atomscanLiteral = "1"

// pageSQL returns the CTE named name, after any it reads, holding the sample
// ids of filter's page. effective is the SQL for a file's class at the
// query's budget, and bind adds an argument to the statement.
func pageSQL(name string, filter *FeedQuery, ids idRange, facets []int16, effective string, bind func(any) string) string {
	// The verdict drives the walk, not the scan: verdicts_default_flagged holds each
	// class's ids in order, so a class filter reads only its own rows, where
	// walking scans probed every file in the window to find them. The joins
	// are inner, so the order is the same.
	from := `verdicts v JOIN scans sc ON sc.sample_id = v.sample_id JOIN samples s ON s.id = v.sample_id`
	key := `v.sample_id` // the driving table's, so its key serves the order and the window
	// What a review moved here is driven from its label instead, which
	// samples_label holds in id order.
	ruledKey := `s.id`
	var where []string
	if filter.ClaimName != "" || filter.ClaimSigner != "" {
		from = `claims c JOIN samples s ON s.id = c.sample_id JOIN verdicts v ON v.sample_id = s.id`
		key = `c.sample_id`
		ruledKey = key
		if filter.ClaimName != "" {
			where = append(where, "c.name = "+bind(filter.ClaimName))
		}
		if filter.ClaimSigner != "" {
			where = append(where, "c.signer = "+bind(filter.ClaimSigner))
		}
	}
	where = append(where, "v.scanner_id = "+atomscanLiteral)
	class, ruledIn := classSQL(filter, bind, effective)
	where = append(where, "s.file_type IS DISTINCT FROM 'registry'")
	// Each facet joins its own range of sample_facets' key. The id is spelled
	// out, not bound, for the same reason as the label below: a generic plan
	// would take any facet for an average one, and a rare facet is the one
	// that must drive the walk.
	if len(facets) > 0 {
		var b strings.Builder
		b.WriteString(from)
		for i, id := range facets {
			fmt.Fprintf(&b, " JOIN sample_facets f%[1]d ON f%[1]d.sample_id = s.id AND f%[1]d.facet_id = %[2]d", i, id)
		}
		from = b.String()
	}
	if filter.Name != "" {
		where = append(where, "n.name = "+bind(filter.Name))
	}
	if filter.Version != "" {
		where = append(where, "s.version = "+bind(filter.Version))
	}
	if len(filter.Names) > 0 {
		where = append(where, "n.name = ANY ("+bind(filter.Names)+")")
	}
	if term := strings.ToLower(strings.TrimSpace(filter.Search)); term != "" {
		// A digest is one index probe, and nothing else spells 64 hex
		// characters; a substring has no index to use and reads the feed in
		// order until it has a page or the caller's deadline passes.
		if digest, err := hex.DecodeString(term); err == nil && len(digest) == 32 {
			where = append(where, "s.sha256 = "+bind(digest))
		} else {
			pattern := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(term) + "%"
			where = append(where, "(n.name = "+bind(term)+
				" OR s.provenance->'artifact'->>'filename' ILIKE "+bind(pattern)+
				" OR EXISTS (SELECT 1 FROM locations x WHERE x.sample_id = s.id AND x.path ILIKE "+bind(pattern)+"))")
		}
	}
	if filter.Shape != "" {
		// The partial predicate is spelled out so verdicts_shape serves it.
		where = append(where, "v.summary ? 'shape' AND v.summary->>'shape' = "+bind(filter.Shape))
	}
	if filter.Label != "" {
		// The enum, not its text, so samples_label can serve it, and spelled
		// as a literal rather than bound: a generic plan takes any label for a
		// fifth of samples, where good is 7% and bad 3%, and on galadriel
		// (2026-11-28) walked samples_pkey instead, 88.8 s for a label=good
		// page at offset 1000 against 7.7 s with the label in the text. Only
		// a name from the enum's fixed set is spelled out; one the enum lacks
		// matches nothing, as comparing text did, rather than failing the cast.
		if labels[filter.Label] {
			where = append(where, "s.label = '"+filter.Label+"'")
		} else {
			where = append(where, "false")
		}
	}
	if filter.Cited {
		where = append(where, "s.cited")
	}
	if filter.TopLevel {
		where = append(where, "NOT EXISTS (SELECT 1 FROM contents k WHERE k.child_ids @> ARRAY[s.id])")
	}
	if filter.Traceable {
		// The host is what follows the scheme and any user info, up to a
		// port, path, query or fragment. No match yields NULL, which no host
		// equals, so an unreadable URL is kept.
		where = append(where, `(n.name LIKE 'pkg:%' OR (s.url <> '' AND NOT EXISTS (
			SELECT 1 FROM unnest(`+bind(filter.UntracedHosts)+`::text[]) AS h(site),
				lower(substring(s.url FROM '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?([^/?#:]+)')) AS u(host)
			WHERE u.host = h.site OR u.host LIKE '%.' || h.site)))`)
	}
	var lo, hi string
	if !filter.Since.IsZero() {
		lo = bind(ids.lo - windowSlack)
		where = append(where, "s.created_at >= "+bind(filter.Since))
	}
	if !filter.Until.IsZero() {
		hi = bind(ids.hi + windowSlack)
		where = append(where, "s.created_at < "+bind(filter.Until))
	}
	// The window is spelled on the key a half is driven by: the planner
	// carries an equality across a join, but not a range. With the window on
	// the verdict's id alone, finding the 54 files a review had moved into a
	// fallout week walked 590k verdicts, 28 s, where their label's own range
	// is 4,710 rows and 6 ms (2026-12-19).
	match := func(key, class string) string {
		in := class
		if lo != "" {
			in += " AND " + key + " >= " + lo
		}
		if hi != "" {
			in += " AND " + key + " < " + hi
		}
		return `SELECT ` + key + ` AS id FROM ` + from + `
			LEFT JOIN names n ON n.id = s.name_id
			WHERE ` + strings.Join(where, " AND ") + ` AND ` + in + `
			ORDER BY ` + key + ` DESC`
	}
	limit, offset := max(1, min(filter.Limit, MaxFeedLimit)), max(filter.Offset, 0)
	if ruledIn == "" {
		return name + ` AS MATERIALIZED (` + match(key, class) + ` LIMIT ` + bind(limit) + ` OFFSET ` + bind(offset) + `)`
	}
	// Each half walks its own index in order, so each is cut at the page's
	// far edge before the two are merged. Reviews move few files, so the
	// second half would rarely fill: it would walk to the first file ever
	// held for a page's worth. Once the first half is full, only files above
	// its last can make the page, and the walk stops there, whichever of its
	// keys drives it (2026-12-19: a page of hostile Go files 4.7 s to 0.2 s).
	edge, floor := bind(limit+offset), `(SELECT id FROM `+name+`_floor)`
	above := []string{ruledIn, ruledKey + " > " + floor}
	for i := range facets {
		above = append(above, fmt.Sprintf("f%d.sample_id > %s", i, floor))
	}
	ruledIn = strings.Join(above, " AND ")
	return name + `_judged AS MATERIALIZED (` + match(key, class) + ` LIMIT ` + edge + `),
		` + name + `_floor AS MATERIALIZED (SELECT CASE WHEN count(*) < ` + edge + ` THEN 0 ELSE min(id) END AS id
			FROM ` + name + `_judged),
		` + name + ` AS MATERIALIZED (SELECT id FROM (SELECT id FROM ` + name + `_judged
			UNION ALL (` + match(ruledKey, ruledIn) + ` LIMIT ` + edge + `)) u
			ORDER BY id DESC LIMIT ` + bind(limit) + ` OFFSET ` + bind(offset) + `)`
}

// reviewClass is the class a review settles a file at (Served): good is
// benign, bad is hostile. Dual-use settles none, and keeps atomscan's.
var reviewClass = map[string]string{"good": "benign", "bad": "hostile"}

// classSQL returns the predicates that keep the files whose class is one of
// filter's, a review's taking precedence over atomscan's: class keeps those
// atomscan files at one and no review moved off it, and ruledIn, when not
// empty, those a review moved onto one from elsewhere. The two are disjoint,
// so a feed is their union. Labels are spelled out, as in feedSQL, so
// samples_label can serve ruledIn.
func classSQL(filter *FeedQuery, bind func(any) string, effective string) (class, ruledIn string) {
	if len(filter.Classes) == 0 {
		return "v.class IS NOT NULL", ""
	}
	// The enum, not its text, so the expression index can serve this. One
	// class is an equality, which walks verdicts_default_flagged backward in
	// key order and stops at the page, where ANY reads every match in the
	// window and sorts them: on a fallout week's page (galadriel,
	// 2026-12-10), 9k verdicts and 0.5 s against 80k and 0.75-2.7 s.
	if len(filter.Classes) == 1 {
		class = effective + " = " + bind(filter.Classes[0]) + "::class"
	} else {
		class = effective + " = ANY (" + bind(filter.Classes) + "::class[])"
	}
	if filter.FPR == nil && !slices.Contains(filter.Classes, "benign") {
		// Spell out the partial predicate: the generic planner cannot infer
		// it from a parameterized class array.
		class += " AND " + effective + " <> 'benign'"
	}
	var in []string
	for _, label := range []string{"good", "bad"} {
		switch {
		case !slices.Contains(filter.Classes, reviewClass[label]):
			class += " AND NOT (s.label = '" + label + "' AND " + reviewedBy("s") + ")"
		case filter.Label == "" || filter.Label == label:
			in = append(in, "'"+label+"'")
		default: // the label filter keeps no file the review moved here
		}
	}
	everyClass := slices.Contains(filter.Classes, "benign") &&
		slices.Contains(filter.Classes, "suspicious") && slices.Contains(filter.Classes, "hostile")
	if len(in) == 0 || everyClass {
		return class, "" // no review can move a file onto a class from elsewhere
	}
	return class, "s.label IN (" + strings.Join(in, ", ") + ") AND " + reviewedBy("s") +
		" AND " + effective + " <> ALL (" + bind(filter.Classes) + "::class[])"
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
