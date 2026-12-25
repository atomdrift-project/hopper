// Package hopper holds the sample registry's domain types and the file
// handling shared by its server and clients: labels, samples and sightings,
// archive extraction, and moving files between label roots. The verdict
// tables themselves live in package store.
//
//nolint:revive // max-public-structs: these are the package's core domain types (Sample, Sighting, ClaimJob, etc.); they form a single cohesive public API and splitting them apart would harm discoverability, not clarity.
package hopper

import (
	"archive/tar"
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/atomdrift-project/hopper/store"
)

// CriticalLevel is hopper's consumer-side cutoff between hostile and suspicious
// when deriving criticality from a v6 litmus envelope's `ml.l`. `l <= CriticalLevel`
// is hostile (fires at or below our critical line); `l > CriticalLevel` is
// suspicious (fired only at noisier operating points); `-1` is benign; `null` is
// [ClassUnknown] — the envelope states no level, which says nothing about the
// verdict and so is not read as one.
//
// L25 is our standard operating level — the level the model is currently
// deployed and calibrated at (scan's DEFAULT_SEVERITY_LEVEL); tightened from L50
// (2026-07) to the knee of the hostile curve, just below the sharp L30->L40 FP
// cliff. It lives in this single constant. The level is consumer-owned: this is
// only hopper's *default* (scan's users override it with `-l`).
const CriticalLevel = 25

// Pool labels, ordered by precedence: inconclusive = dual-use > bad > good >
// sighted > unknown. The legacy purgatory label has the same protected rank.
//
// "sighted" is a feed claim pending verification: an external threat feed
// named the package or hash (see the sightings ledger) but no independent
// evidence has confirmed it. Sighted samples are invisible to the training
// triage queues (which select bad/good/unknown exactly) and are promoted to
// bad only by promoter's corroboration rules. "unknown" remains the
// no-claims background pool.
//
// "inconclusive" means carefully reviewed without enough evidence for a firm
// verdict. "dual-use" means reviewed tooling with legitimate and malicious
// applications that make a binary training label inappropriate. Training must
// see both as neither good nor bad. They need no selector to achieve that —
// training selectors name the labels they want (label = 'good', label IN
// ('unknown','sighted')). The shared triage filter also limits selection to
// bad/good/unknown/sighted, including otherwise label-agnostic queues.
//
// Both rank above bad deliberately. The rank decides what a *re-observation*
// may overwrite, and parking a sample here is a
// human judgement that a later forager walk or feed claim must not silently
// undo. An explicit ruling still moves it out: /v1/triage/rulings writes the label
// through MoveLocation, which assigns directly and never consults the rank.
const (
	labelUnknown      = "unknown"
	labelSighted      = "sighted"
	labelGood         = "good"
	labelBad          = "bad"
	labelInconclusive = "inconclusive"
	labelDualUse      = "dual-use"
	labelPurgatory    = "purgatory" // legacy; accepted on input only
)

// Unknown-class storage roots. The root records workflow and storage tier; it
// is deliberately independent of the sample's classification label.
const (
	PoolIncoming      = "incoming"
	PoolPending       = "pending"
	PoolReview        = "review"
	PoolLegacyUnknown = "unknown"
)

// PoolInconclusive holds carefully reviewed samples without a firm verdict.
const PoolInconclusive = "inconclusive"

// PoolDualUse holds reviewed tooling with legitimate and malicious uses.
const PoolDualUse = "dual-use"

// PoolPurgatory is the legacy storage root, read as inconclusive during ingest.
//
// Deprecated: use PoolInconclusive for new placements.
const PoolPurgatory = "purgatory"

// CanonicalLabel translates the legacy purgatory spelling to inconclusive.
// Other labels pass through unchanged, including an empty label.
func CanonicalLabel(label string) string {
	if label == labelPurgatory {
		return labelInconclusive
	}
	return label
}

// ProvenanceSidecarSuffix is the suffix used by Forager's on-disk metadata
// sidecar. A physical location move treats the artifact and this sidecar as one
// unit even though only the artifact has a catalog location row.
const ProvenanceSidecarSuffix = ".forage.json"

// ReportTypeMissing marks a sample whose bytes a triage worker could not fetch
// — the row outlived its file, which happens by design on a mirror running with
// --dataset-incomplete, where the serve path deliberately keeps locations it
// cannot open. It is keyed on the root sample (a member's parent), since the
// bytes that vanished are the archive's and every member shares their fate.
//
// The score-ranked queues need this because absence is otherwise undrainable:
// a processed sample leaves via its queue's report row, but an unfetchable one
// has no verdict to record, so it would hold its place at the top of a
// score-ordered window forever while real work queued behind it. The store's
// selectors treat the marker as expiring rather than permanent, so a re-synced
// pool brings its samples back on its own.
const ReportTypeMissing = "missing"

// ErrNotFound is returned when a query matches no rows.
var ErrNotFound = errors.New("hopper: not found")

// Sample is a binary in the registry.
type Sample struct {
	Gauntlet        *GauntletEvidence `json:",omitempty"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
	FetchedAt       *time.Time
	MarkerMtime     *time.Time
	Mtime           *time.Time
	LastErrorAt     *time.Time
	FirstAnalyzedAt *time.Time
	AnalyzedAt      *time.Time
	PURLBase        string
	Elements        string
	Package         string
	// RegistryTitle/RegistryDescription (with RegistryDownloads below) are
	// the marketplace display title, capped short description, and install
	// count from the provenance sidecar's registry record.
	RegistryTitle       string
	RegistryDescription string
	// TopTraits is a JSON []TopTrait: the sample's few strongest
	// suspicious+ trait ids. "" when nothing reaches the bar.
	TopTraits       string
	SHA256          string
	Filename        string
	FileType        string
	Label           string
	LabelSource     string
	Path            string
	Status          string
	Note            string
	CanonicalSHA256 string
	Parent          string
	// LocationRel is the edge type of this sample's Path observation to
	// Parent, mirroring cleave's `rel` ("", "fetched", "unpacked",
	// "registry" — see SampleLocation.Rel).
	LocationRel   string
	Skip          string
	Formula       string
	Version       string
	TraitsVersion string
	Domain        string
	URL           string
	Ecosystem     string
	Feed          string
	// Source is the original producer recorded when this sample was inserted.
	// Result refreshes and re-observations preserve it.
	Source string
	// TraitGraph is the sample's trait dependency graph, capped and stored as
	// JSON []TraitNode (samples.trait_graph). It rides in the feed projection
	// so a feed row can draw the same picture the detail page draws, without
	// detoasting cleave_result.
	TraitGraph        string
	CleaveResult      []byte
	LitmusResult      []byte
	LLMResult         []byte
	Provenance        []byte
	RegistryDownloads int64
	LitmusScore       float64
	ID                int64
	SizeBytes         int64
	Score             int
	MaxCrit           int
	SuspiciousCount   int
	// Corroborated reports that an external threat feed has cited this
	// sample's sha256 or purl_base.
	Corroborated bool
}

// SampleLocation is one observation of a sample at a particular path. A
// single sha256 can have many locations — the same jQuery.min.js shows up
// in thousands of npm packages, the same stub in many droppers — so path /
// source / feed / parent are per-observation, not per-content.
type SampleLocation struct {
	FirstSeenAt  time.Time
	LastSeenAt   time.Time
	Mtime        *time.Time
	SHA256       string
	Path         string
	ParentSHA256 string // sha of the archive this observation was extracted from; "" if top-level
	// Rel is the edge type to ParentSHA256, mirroring cleave's `rel`:
	// "" for an ordinary contained member, "fetched" for content retrieved
	// over the network from a reference the parent declares (never actually
	// inside it), "unpacked" for a transform product (UPX, base64),
	// "registry" for a provenance sidecar. "" on rows predating the column.
	Rel      string
	Filename string
	// Source records what INSERTED this row (not its collector feed, which is
	// Feed). Files a collector reported are "forager"/"upload"; files hopper
	// itself finds while walking the sample tree use SourceFilesystem.
	Source    string
	Feed      string
	Ecosystem string
	ID        int64
}

// SourceFilesystem is the source of a top-level file the load walk found on
// disk that nothing had reported, as distinct from one a co-located collector
// reported ("forager", see /v1/intake/placed) or an interactive upload ("upload").
const SourceFilesystem = "fs"

// WorkflowHealth summarizes freshness and queue state across the ingest →
// analysis → Prism-ready pipeline.
type WorkflowHealth struct {
	LatestAdded    time.Time
	LatestUpdated  time.Time
	LatestAnalyzed time.Time
	LatestReady    time.Time
	PendingCleave  int64
}

// WorkflowBacklog groups pending work by source/feed/ecosystem.
type WorkflowBacklog struct {
	OldestPending time.Time
	NewestPending time.Time
	Source        string
	Feed          string
	Ecosystem     string
	PendingCleave int64
}

// WorkflowSample is a light sample row for dashboard recency tables.
type WorkflowSample struct {
	CreatedAt       time.Time
	UpdatedAt       time.Time
	AnalyzedAt      *time.Time
	FirstAnalyzedAt *time.Time
	SHA256          string
	Source          string
	Feed            string
	Ecosystem       string
	Filename        string
	Path            string
	HasCleave       bool
	HasLitmus       bool
	Criticality     int
}

// SampleLocationKey identifies one (sha256, path) standalone file.
type SampleLocationKey struct {
	SHA256 string
	Path   string
}

// AppName identifies the connecting service to PostgreSQL. It lands in
// application_name, which is what pg_stat_activity, pg_stat_statements and
// log_line_prefix attribute a backend by.
//
// It is a distinct type rather than a plain string so the DSN cannot be passed
// in its place: an untyped constant ("prism") converts implicitly and reads
// naturally, while a string variable holding a DSN does not compile.
//
// Why Open requires it instead of defaulting: every service on this fleet —
// hopper, prism, promoter, forager, cyclotron, gauntlet — connects to the same
// database as the same `hopper` role. With application_name unset they are one
// undifferentiated block in pg_stat_activity. On 2026-08-21 the publisher sat
// at 90 of max_connections=100 with 64 of those idle, and there was no way to
// tell which service was holding them; the answer had to be inferred from pool
// sizes. A default here would have been silently accepted by every caller and
// left the same hole, so it is a required argument.
type AppName string

// isLowerHexSHA256 returns true if s is exactly 64 lowercase hex characters.
// SHA256 is case-insensitive by value but case-sensitive as a TEXT column,
// so enforcing a single canonical form prevents accidental UNIQUE-constraint
// bypass via mixed-case duplicates.
func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// MinSampleSize is the smallest file worth a row. Below it there is nothing to
// classify — a marker, a newline, a stub — and every such file costs the same
// row, the same queue slot, and the same worker round-trip as a real sample.
// The corpus walk applies a stricter floor of its own (minFileSize); this is
// the floor every other ingest path shares.
const MinSampleSize = 6

// ArchivePathOf returns the on-disk archive path of a member — everything
// before the first "!!" delimiter — or "" for a top-level (non-member) path.
// Nesting is one level in practice, so the first delimiter is the archive
// boundary.
func ArchivePathOf(samplePath string) string {
	before, _, ok := strings.Cut(samplePath, "!!")
	if !ok {
		return ""
	}
	return before
}

// Errors returned by StreamArchiveMember
// so HTTP callers can map them to status codes before any bytes are written.
var (
	// ErrArchiveMemberNotFound is returned when innerPath is absent.
	ErrArchiveMemberNotFound = errors.New("path not found in archive")
	// ErrArchiveMemberTooLarge is returned when the member exceeds maxBytes.
	ErrArchiveMemberTooLarge = errors.New("file too large")
	// ErrArchiveEncrypted is returned when an archive could not be opened or
	// decoded with any known password (almost always an encrypted sample whose
	// password is not in the list, or a corrupt archive).
	ErrArchiveEncrypted = errors.New("could not decrypt archive")
	// ErrUnsupportedArchive is returned when the container, a nested container,
	// or its compression is a type StreamArchiveMember does not handle. Wraps
	// every "unsupported …" path so the HTTP layer maps them all to 415 rather
	// than letting the nested/compression variants leak into a 500.
	ErrUnsupportedArchive = errors.New("unsupported archive")
)

func streamTarMember(r io.Reader, innerPath string, maxBytes int64, setLen func(int64), w io.Writer) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: %s", ErrArchiveMemberNotFound, innerPath)
		}
		if err != nil {
			return fmt.Errorf("tar entry: %w", err)
		}
		if !archivePathMatches(hdr.Name, innerPath) {
			continue
		}
		if hdr.Size > maxBytes {
			return fmt.Errorf("%w (>%d bytes)", ErrArchiveMemberTooLarge, maxBytes)
		}
		setLen(hdr.Size)
		if _, err := io.Copy(w, io.LimitReader(tr, hdr.Size)); err != nil {
			return fmt.Errorf("stream entry: %w", err)
		}
		return nil
	}
}

func streamZipMember(src io.ReaderAt, size int64, innerPath string, maxBytes int64, setLen func(int64), w io.Writer) error {
	zr, err := zip.NewReader(src, size)
	if err != nil {
		return fmt.Errorf("zip open: %w", err)
	}
	for _, f := range zr.File {
		if !archivePathMatches(f.Name, innerPath) {
			continue
		}
		if maxBytes >= 0 && f.UncompressedSize64 > uint64(maxBytes) {
			return fmt.Errorf("%w (>%d bytes)", ErrArchiveMemberTooLarge, maxBytes)
		}
		if f.UncompressedSize64 > math.MaxInt64 {
			return fmt.Errorf("%w (>%d bytes)", ErrArchiveMemberTooLarge, maxBytes)
		}
		n := int64(f.UncompressedSize64)
		if f.Flags&zipEncrypted != 0 {
			return streamWithPasswords("zip", setLen, w, func(pw string, out io.Writer) (int64, error) {
				return n, decryptZipMember(f, pw, out)
			})
		}
		// Stored entries are raw bytes in the archive: copy the file region
		// directly so io.Copy to a TCP socket uses sendfile(2). io.LimitReader
		// over an *os.File is recognised by the kernel-copy fast path; a
		// bytes.Reader (tests) falls through to the generic copy below.
		if file, ok := src.(*os.File); ok && f.Method == zip.Store {
			if off, derr := f.DataOffset(); derr == nil {
				if _, serr := file.Seek(off, io.SeekStart); serr == nil {
					setLen(n)
					if _, cerr := io.Copy(w, io.LimitReader(file, n)); cerr != nil {
						return fmt.Errorf("stream entry: %w", cerr)
					}
					return nil
				}
			}
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("zip entry open: %w", err)
		}
		setLen(n)
		_, cerr := io.Copy(w, io.LimitReader(rc, n))
		_ = rc.Close() //nolint:errcheck // read-only stream, close error ignored
		if cerr != nil {
			return fmt.Errorf("stream entry: %w", cerr)
		}
		return nil
	}
	return fmt.Errorf("%w: %s", ErrArchiveMemberNotFound, innerPath)
}

// archivePathMatches accepts an exact match or a match after stripping the
// conventional one-level "package/" or "./" prefix that npm/pypi archives
// wrap their content in. Cleave records the post-strip path so the inner-
// path string we get rarely matches the in-archive header verbatim.
// Cleave also percent-escapes the characters Windows forbids in a file name
// ("RRD%3A%3ASimple.3.gz"), so want matches unescaped too.
func archivePathMatches(headerName, want string) bool {
	headerName = strings.TrimPrefix(headerName, "./")
	if headerName == want {
		return true
	}
	_, rest, nested := strings.Cut(headerName, "/")
	if nested && rest == want {
		return true
	}
	if !strings.Contains(want, "%") {
		return false
	}
	name, err := url.PathUnescape(want)
	return err == nil && (headerName == name || nested && rest == name)
}

// IncomingQuery selects one page of the hot-pool drain feed.
type IncomingQuery struct {
	// Before is the grace-period cutoff: only rows catalogued before this are
	// returned, so a file the walk saw seconds ago and may still be writing is
	// left alone.
	Before time.Time
	// After resumes where a previous page stopped. The zero value starts at the
	// oldest row.
	After IncomingCursor
	Class IncomingClass
	Limit int
}

// IncomingCursor is a keyset position in the drain feed, matching its sort
// order. It exists so a drain can step past rows it has already dealt with —
// including ones it could not move.
//
// That second part is the point. A location whose bytes are gone but whose row
// survives is refused on every attempt and stays at the head of an oldest-first
// feed forever. Without a cursor those accumulate until a whole page is nothing
// but refusals, at which point the drain concludes there is no actionable work
// and stops — permanently, because a restart re-reads the same head. The hot
// pool then fills with nobody watching.
type IncomingCursor struct {
	FirstSeenAt time.Time
	SHA256      string
	Path        string
}

// IsZero reports whether the cursor is unset, meaning "start at the oldest row".
func (c IncomingCursor) IsZero() bool { return c.FirstSeenAt.IsZero() && c.SHA256 == "" }

// IncomingClass selects which half of the hot pool a drain feed returns.
//
// The two are not interchangeable work. An IncomingUnknown sample is live work:
// it has not been judged yet, moving it to pending/ is a real cross-pool byte
// copy, and it will be slower to re-read when a worker finally gets to it. An
// IncomingClassified sample is finished — it already belongs in good/, bad/,
// sighted/, inconclusive/, or dual-use/, it is only still on the hot pool because nothing ever
// relocated it, and moving it is usually free: its destination pool already
// holds the same bytes, so the move publishes by hard link instead of copying.
//
// A drain should therefore always evict the classified half first. Measured
// 2026-09-01, that half was 4.0M rows and 914 GB of a 3.4 TB pool — a fifth of
// the pool that no amount of draining the unknown half would ever reclaim.
type IncomingClass string

const (
	IncomingUnknown    IncomingClass = "unknown"
	IncomingClassified IncomingClass = "classified"
)

// IncomingLocation is one drainable observation in the hot pool: where the
// bytes are, when hopper first saw them there, and the label that decides where
// they belong. Label is what a caller echoes back as its ruling, which is why
// this carries it rather than reusing [SampleLocation].
type IncomingLocation struct {
	FirstSeenAt time.Time
	Mtime       *time.Time
	SHA256      string
	Path        string
	Label       string
}

// ErrRescanNotEligible reports a rescan request that queued nothing: the SHA
// names no sample, or the sample was analyzed within the cooldown window.
// Callers should treat it as a soft user-facing error (HTTP 429 / 404), not a
// system failure.
var ErrRescanNotEligible = errors.New("hopper: sample not eligible for rescan")

// Pull-based work scheduling.

// ClaimJob is a work item returned to a litmus worker.
type ClaimJob struct {
	// CreatedAt is samples.created_at: when hopper's row for this sample was
	// inserted, i.e. when the work entered the queue. Selected by every tier
	// query so the hand-out age metric can say how deep in the backlog a claim
	// came from — the difference between "we are current" and "we are handing
	// out week-old work" is invisible in queue depth alone, because depth and
	// throughput can both hold steady while age climbs.
	//
	// Not created_at's cousin fetched_at: that is when the collector fetched
	// the artifact, which for a hopper-load backfill walk predates the row by
	// however long the corpus sat on disk. Queue lag is measured from the
	// moment hopper knew about the sample, which is created_at.
	//
	// Server-side only — workers have no use for it, and putting it on the wire
	// would be a compatibility surface for nothing. First in the struct only to
	// keep the pointer-bearing prefix short (fieldalignment).
	CreatedAt time.Time `json:"-"`

	SHA256   string `json:"sha256"`
	Path     string `json:"path"`
	FileType string `json:"file_type"`

	// Tier names the claim tier this job was drawn from ("unanalyzed",
	// "rescan_age", "sighted", …). Stamped by the API server's claimJobs, not
	// by the tier queries. It separates backlog from deliberate rescans in the
	// hand-out age histogram: a stale-traits job is by definition an old row,
	// and averaged in with fresh work it would make the backlog look
	// permanently months behind.
	//
	// On the wire since 2026-09-08, because the worker needs it. Hopper spends a
	// whole priority ladder deciding a sighted sample goes first, and the worker
	// then re-sorts everything it was handed by shortest-job-first. With the
	// tier withheld, that discarded the priority one step before it mattered:
	// a 12.4 MB sighted tarball sorts last under SJF and waited out the 900s
	// anti-starvation bound instead of starting immediately. Cheap to send, and
	// a worker that does not understand the field simply ignores it.
	Tier string `json:"tier,omitempty"`

	SizeBytes int64 `json:"size_bytes"`

	// HasProvenance reports whether hopper holds a provenance sidecar for this
	// sample, so the worker fetches /v1/files/{sha256}/provenance for its registry
	// record only when there is one — avoiding a wasted round-trip on the
	// majority of samples that carry none. Stamped per claim batch, not selected
	// by each tier query. Omitted from the wire when false.
	HasProvenance bool `json:"has_provenance,omitempty"`

	// Fetched reports that this sample is bytes a scan downloaded from a URL
	// (see [Fetch.FetchedByScan]): the worker scans it without following its
	// URLs, which the scan that fetched it already followed. Without this a
	// page that names its own URL is fetched again on every scan of it, each
	// fetch a new sample: the Dropbox error-page loop of 2026-12-11. Omitted
	// from the wire when false.
	Fetched bool `json:"fetched,omitempty"`

	// HasLLMInput reports, on a job of tier "missing_llm", that hopper holds
	// the input a worker's LLM pass needs for this sample, uploaded by the
	// worker that scanned it without one: fetch it from
	// /v1/files/{sha256}/llm-input and run the LLM pass alone instead of the
	// whole analysis. Stamped by the queue's read of that tier only; false on
	// every other tier. Omitted from the wire when false.
	HasLLMInput bool `json:"has_llm_input,omitempty"`
}

// WorkerClaim describes one in-flight job claim, used by the dashboard to
// show what each worker is currently working on.
type WorkerClaim struct {
	ClaimedAt time.Time
	Worker    string
	Path      string
}

// RescanDepths is how much re-analysis work is queued, split by the claim tier
// that drains it. The three are genuinely different populations, not one number
// cut three ways, so an operator surface that collapses them hides the thing it
// is being read for.
//
// It exists because the dashboard's "Rescan queue" card used to count the
// stale-traits tier alone, and reported
// "0 pending / stale traits disabled" while 123,921 rows sat in the repair
// tier and were in fact being handed out. A card naming a whole class of work
// and counting one tier of it is worse than no card: it reads as authoritative
// and is wrong in the direction that stops anyone investigating.
type RescanDepths struct {
	// Forced is tier 0: rescan_priority = 2, an operator or prism's per-file
	// rescan button. Drained ahead of the unanalyzed backlog.
	Forced int64
	// Repair is tier 1b: rescan_priority = 1, bulk background re-analysis.
	// Drained behind the unanalyzed backlog.
	Repair int64
	// Age is tier 3: servable samples whose last analysis is older than
	// rescanAge. No companion "enabled" flag: unlike the stale-traits tier it
	// replaced, this one cannot be switched off by a missing traits version, so
	// zero here means caught up and nothing else.
	Age int64
	// MissingLLM is tier 2b: samples that fired at a real level, carry no LLM
	// rationale, and have not been offered for one yet.
	//
	// Counted here rather than left to its own surface because a tier absent
	// from the depth card is a tier nobody notices has stopped -- which is
	// precisely how its predecessor ran for months at zero. It is re-analysis
	// work drained by the claim ladder, so it belongs in the same total the
	// HopperRescanNotDraining alert watches.
	MissingLLM int64
}

// Total is the whole re-analysis backlog across tiers.
func (d RescanDepths) Total() int64 { return d.Forced + d.Repair + d.Age + d.MissingLLM }

// SightingClaim is what a source is actually asserting.
//
// Named for its table because Claim in this package is already an identity
// assertion about bytes. Sources disagree about how strong a statement they are
// making, and the ledger used to flatten it: a malware feed naming a typosquat
// and a capability scanner noting that a deployment skill can reach the shell
// both arrived as one undifferentiated row, and both counted toward
// corroboration.
type SightingClaim string

const (
	// ClaimMalicious means the subject is malware. The default, because it is
	// what every row written before this column existed meant.
	ClaimMalicious SightingClaim = "malicious"
	// ClaimSuspicious means a source flagged it without committing to malice.
	// Never sufficient on its own.
	ClaimSuspicious SightingClaim = "suspicious"
	// ClaimVulnerable means a security defect in the versions named by
	// Affected. The package is legitimate; some releases are not. Not malware,
	// and must never be counted as it.
	ClaimVulnerable SightingClaim = "vulnerable"
)

// A Sighting is one source's claim about one subject, as the source made it:
// an outside threat feed, scanner, blog or advisory cited it.
//
// Subject is either a lowercase-hex sha256 or a PURL. For a PURL the canonical
// form is the VERSION-LESS purl_base (pkg:npm/lodash, not pkg:npm/lodash@1.2.3):
// it is what samples.purl_base holds and what prism queries, so both the
// corroborated-flag match and per-subject reads are clean exact-equality lookups. A
// source that flagged specific versions names them in Affected, never in
// Subject. The zero value is a harmless no-op that AddSightings skips.
//
// The two timestamps answer different questions and must not be conflated.
// PublishedAt is the SOURCE's date and is zero for the many feeds that publish
// none — an undated blocklist knows nothing about when an entry appeared.
// FirstSeen is when the claim entered OUR world, which for those feeds is the
// only date that exists, and is what "reported in the last 48 hours" means.
type Sighting struct {
	Discovery *store.SightingTiming `json:"discovery,omitempty"`
	// Record is the document the source made the claim in, kept so what is
	// fetched because of the claim can carry it as provenance. Nil when the
	// writer kept none. Acquirers read it; lookups never do.
	Record *SightingRecord `json:",omitempty"`
	// FirstSeen is when the claim entered our world. Set by the store; a
	// writer cannot backdate it, except that a source's first BULK import is
	// backdated rather than stamped now — see AddSightings. Ignored on write.
	FirstSeen time.Time
	// PublishedAt is when the source says it published the claim. Zero when
	// the source publishes no date, which is most blocklists.
	PublishedAt time.Time
	Source      string // 'aikido','osv','socket','clamav','cyclotron:bleepingcomputer'
	// Relayer is the component that wrote this copy of the source's claim
	// (forager, gauntlet, cyclotron, ...). It is provenance, not a voice:
	// corroboration counts Source/Operator and never Relayer.
	Relayer string
	// Operator is the body of evidence the source speaks for. Two sources
	// sharing one are ONE voice: osv.dev and the OSSF malicious-packages
	// project publish the same corpus, and counting them separately is how a
	// single opinion becomes "independently corroborated". Defaults to Source
	// when a writer supplies none.
	Operator string
	Subject  string // a sha256, or a version-less PURL (purl_base)
	// Affected is the version constraint as the source wrote it; empty means
	// the subject as a whole. Part of the key, because one source can make two
	// separate claims about one package — ossf carries one report for
	// the @whalent/agent package has one for 0.3.230-0.3.302 and another for
	// 0.3.358 — and a key
	// without it silently keeps whichever was written last.
	Affected string
	URL      string // advisory / blog / report link (optional)
	Note     string // source's own words: 'malware','MAL-2024-1234' (optional)
	// FileName is what the artifact was called where this source saw it.
	// Evidence, never identity: the same payload reaches a malware repository
	// under a hundred names, and building a subject from one of them is what
	// put 1,050 unmatchable rows in this table.
	FileName string
	// Handle is the source's opaque retrieval identifier, when fetching the
	// artifact requires more than its digest or package coordinates. It is a
	// retrieval hint, never identity, and is empty for nearly every source.
	Handle string
	Claim  SightingClaim
	// Basis is how the source arrived at this claim, as the producer's source
	// definition judged it at the moment of writing.
	//
	// Stamped by the writer for the same reason Operator is: the judgement
	// belongs beside the source definition it is a judgement about, and that
	// definition lives in a module hopper does not — and must not — depend on.
	// A copy of it here would be a second opinion that drifts, which is exactly
	// what TrustedBadSources was.
	//
	// It is the source's basis AS OF the write. A source reclassified later
	// keeps the old value until its next snapshot re-pushes, which is the same
	// staleness Operator already accepts and heals the same way. Empty reads as
	// [BasisPredicted]; see [Basis.Firsthand].
	Basis Basis
}

// MaxSightingRecordBytes bounds a sighting's document. A source's document
// about one claim is an advisory or a list entry, a few kilobytes; the bound
// keeps a million-row ledger from carrying whole feeds. A larger document is
// dropped and the claim kept.
const MaxSightingRecordBytes = 64 << 10

// SightingRecord is the document a source made a claim in: the source's own
// JSON for that one claim (Raw), the shape it has (Format, e.g. "osv.v1"),
// and the endpoint it came from (URL). It becomes the feed record of the
// provenance of whatever is fetched because of the claim.
type SightingRecord struct {
	Format string          `json:"format"`
	URL    string          `json:"url,omitempty"`
	Raw    json.RawMessage `json:"raw"`
}

// sightingFamilies maps sighting sources that repackage a shared upstream
// corpus to one family name, so corroboration counts distinct evidence, not
// distinct mirrors. Measured 2026-07: ghsa and supplychain
// (supplychainattack.org, curated "predominantly from the GitHub Advisory
// Database" per its own description) shared 131 of supplychain's 145
// subjects; OSV.dev's MAL- records ARE the OSSF malicious-packages corpus.
// aikido and ossf overlap on 41 subjects but have distinct pipelines — kept
// separate for now; re-measure if aikido corroborations look inflated.
var sightingFamilies = map[string]string{
	"ghsa":        "github-advisories",
	"supplychain": "github-advisories",
	"osv":         "ossf-malpkgs",
	"ossf":        "ossf-malpkgs",
}

// SightingFamily returns the evidence family a sighting source belongs to.
//
// Superseded by Sighting.Operator, which arrives with the claim from the source
// that made it rather than from a table here that has to be kept in step with
// one somewhere else. Retained to default the column for writers that supply no
// operator, and for promoter until it reads the column; delete both when it
// does.
// Sources without a mapping are their own family (including per-feed
// "cyclotron:<url>" sources and "clamav"). Promotion rules that require N
// independent sources must count distinct families, not distinct sources —
// two mirrors of the same advisory database are one piece of evidence.
func SightingFamily(source string) string {
	if fam, ok := sightingFamilies[source]; ok {
		return fam
	}
	return source
}

// valid reports whether the sighting carries the minimum to be stored: a source
// and a subject that is a sha256 or a PURL. Callers should normalize a sha256 to
// lowercase before this; a PURL is matched by its "pkg:" prefix.
func (s *Sighting) valid() bool {
	if s.Source == "" || s.Subject == "" {
		return false
	}
	return isSHA256Hex(s.Subject) || strings.HasPrefix(s.Subject, "pkg:")
}

// normalizeSubject folds a sighting subject onto the ledger's keying
// convention so every consumer's exact-equality join (corroborated flag,
// per-subject reads, promoter's family counting, the sha-cited sweep) hits:
// sha256 subjects lowercase, PURL subjects on the canonical version-less
// purl_base spelling — the same normalization samples.purl_base carries
// (pkgparse.CanonicalizePURL + VersionlessPURL). AddSightings preserves a
// version supplied in Subject by moving it to Affected before calling this;
// producers that already separate identity and scope can set Affected directly.
// Anything else is passed through for valid() to reject.
//
// A PURL whose name component is itself a sha256 is folded back to the bare
// digest. Hash corpora cite BYTES, and a producer that pairs a digest with an
// ecosystem mints pkg:<eco>/<64 hex> without noticing — a 64-character hex
// string is a legal package name in every registry that takes free-form names,
// so nothing upstream refuses it. The result matches no package and no file:
// 1,050 such rows accumulated from bazaar and triage, 901 of them naming
// samples we hold, and 767 of those were convicted malware that then read as
// UNCORROBORATED to the queue whose job is overturning convictions.
//
// Coerced rather than rejected, deliberately. The citation is real and the
// digest is right there in the string; refusing it would discard evidence
// abuse.ch correctly reported.
func normalizeSubject(subject string) string {
	subject = strings.TrimSpace(subject)
	if lower := strings.ToLower(subject); isSHA256Hex(lower) {
		return lower
	}
	if sha, ok := digestWearingAPURL(subject); ok {
		return sha
	}
	if canon := pkgparse.VersionlessPURL(pkgparse.CanonicalizePURL(subject)); canon != "" {
		return canon
	}
	return subject
}

// digestWearingAPURL reports the sha256 inside a purl whose name component is a
// digest, e.g. pkg:npm/<64 hex>. Any version, qualifier or subpath is ignored:
// the digest identifies the bytes and the rest is noise a producer added.
func digestWearingAPURL(subject string) (string, bool) {
	if !strings.HasPrefix(subject, "pkg:") {
		return "", false
	}
	name := subject[strings.LastIndex(subject, "/")+1:]
	if i := strings.IndexAny(name, "@?#"); i >= 0 {
		name = name[:i]
	}
	if lower := strings.ToLower(name); isSHA256Hex(lower) {
		return lower, true
	}
	return "", false
}

// AddSightings idempotently upserts external-corroboration records and flips
// samples.corroborated true for any sample whose sha256 or purl_base a newly
// changed sighting matches. Subjects are normalized onto the ledger's keying
// convention first (see normalizeSubject), so producers may send whatever
// spelling they hold. Re-recording an unchanged sighting is a no-op (the
// delta-guarded upsert writes nothing), so a producer may safely re-push a whole
// feed snapshot on every poll. Invalid entries (missing source, or a subject
// that is neither a sha256 nor a PURL) are skipped. Returns the number of
// sightings inserted or updated.
// sightingSeedBatch is how many rows one source must contribute at once for its
// first appearance to count as a backlog import rather than as news.
//
// The number is standing in for a distinction we cannot observe directly: a
// list walk arrives in bulk, a per-hash lookup arrives one row at a time. Adopt
// a blocklist and its whole history lands in a single batch; look up one digest
// in VirusTotal and one row lands.
//
// The asymmetry is deliberate. Mistaking news for a backlog costs one batch of
// freshness on a source's very first walk; mistaking a backlog for news
// presented 103,825 rows as "reported in the last 48 hours" the day this ledger
// was last bulk-loaded. Err toward seeding.
const sightingSeedBatch = 25

// backdated is the first_seen a backfilled claim gets: what the source says,
// or the epoch. "This predates our records" is the honest answer when a backlog
// carries no dates of its own, and now() would be a lie that reads as a
// zero-day. The store's live-sightings health check (liveUnacquired in
// store/health.go) recognises backfill by exactly this rule, so the two change
// together.
func backdated(published time.Time) time.Time {
	if published.IsZero() {
		return time.Unix(0, 0).UTC()
	}
	return published
}

// PrepareSightings applies the ledger's rules to sightings before they are
// stored, by either store: an exact versioned PURL scopes its claim to that
// version, subjects are normalized, an unscoped claim on pkg:pypi/litellm is
// refused, invalid rows are dropped, an unsaid claim is malicious, a source
// with no operator speaks for its own family, relayer defaults to the
// writer's name, and a repeated (source, subject, affected) keeps its first.
func PrepareSightings(s []Sighting, relayer string) ([]Sighting, error) {
	// Dedupe by the full key within the batch — first occurrence wins.
	// Producers naturally repeat it (two versions of one package share a
	// purl_base; normalization can collapse two spellings into one subject),
	// and Postgres rejects an upsert that touches the same row twice
	// (SQLSTATE 21000).
	seen := make(map[[3]string]struct{}, len(s))
	valid := s[:0:0]
	var dropped int
	for i := range s {
		x := s[i]
		if x.Relayer == "" {
			x.Relayer = relayer
		}
		// A document that is not JSON, names no shape, or is too large to
		// keep costs the claim nothing: the claim stands without it.
		if r := x.Record; r != nil && (r.Format == "" || len(r.Raw) > MaxSightingRecordBytes || !json.Valid(r.Raw)) {
			x.Record = nil
			dropped++
		}
		// A producer may supply an exact versioned PURL directly. The ledger
		// keys package identity on its version-less base, so preserve the
		// version as the claim scope before normalizeSubject removes it. Writers
		// that already supplied Affected remain authoritative.
		// The scheme is matched in any case, as normalizeSubject accepts it:
		// "PKG:NPM/x@1.2.3" must not lose its scope and convict every version.
		if subject := strings.TrimSpace(x.Subject); x.Affected == "" && len(subject) > 4 && strings.EqualFold(subject[:4], "pkg:") {
			if version := pkgparse.PURLVersion(pkgparse.CanonicalizePURL(x.Subject)); version != "" {
				x.Affected = version
			}
		}
		x.Subject = normalizeSubject(x.Subject)
		scope := strings.TrimSpace(x.Affected)
		if x.Subject == "pkg:pypi/litellm" && (scope == "" || scope == AllVersions) {
			return nil, fmt.Errorf("%w: source=%q relayer=%q", ErrUnscopedLiteLLM, x.Source, x.Relayer)
		}
		if !x.valid() {
			continue
		}
		// Defaults that keep a writer from having to know about columns it
		// does not care about: an unsaid claim is the malicious one every row
		// meant before the column existed, and a source with no stated
		// operator speaks only for itself.
		switch x.Claim {
		case ClaimSuspicious, ClaimVulnerable:
			// as stated
		default:
			// Empty, or a word this package does not recognise. Malicious is
			// what every row written before the column existed meant, and a
			// claim we cannot read is not a licence to invent a weaker one.
			x.Claim = ClaimMalicious
		}
		if x.Operator == "" {
			x.Operator = SightingFamily(x.Source)
		}
		key := [3]string{x.Source, x.Subject, x.Affected}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		valid = append(valid, x)
	}
	if dropped > 0 {
		slog.Warn("sightings: documents dropped: empty format, not JSON, or over the bound",
			"dropped", dropped, "rows", len(s), "relayer", relayer, "max_bytes", MaxSightingRecordBytes)
	}
	return valid, nil
}

// ErrUnscopedLiteLLM marks a sighting-integrity failure. LiteLLM has known bad
// releases, but the package as a whole is not malware; a blank or wildcard
// scope means a producer lost the version information. AddSightings rejects the
// entire batch so the corruption is loud and cannot partly land.
var ErrUnscopedLiteLLM = errors.New("hopper: pkg:pypi/litellm sighting has blank or wildcard scope")

// TopTrait is one entry in a sample's top_traits column: a suspicious-or-worse
// trait id with its criticality level. The column stores up to three as a
// compact JSON array (`[{"id":"objectives/exfil/dns-tunnel","crit":5}]`, ""
// when none reach the bar) so the feed can name a row's headline traits
// without touching the cleave blob.
type TopTrait struct {
	ID   string          `json:"id"`
	Dep  json.RawMessage `json:"dep,omitempty"`
	Crit int             `json:"crit"`
}

// MaxMemberLitmusClass returns the highest [LitmusClass] across an envelope's
// per-member entries, falling back to the envelope's own class when it carries
// no member array.
//
// This is the question TriageHighest's population actually asks. That selector
// keys on a hot MEMBER's litmus_class but returns the member's ROOT ARCHIVE, so
// a consumer holding a fresh scan of the archive cannot answer "does this still
// belong in the queue" from the envelope-level class alone -- the archive
// aggregate is not the member's class. Taking the max over members restores the
// predicate: the archive qualifies while any member still scores hostile.
//
// Each member is resolved through the same merge forMember performs, so a member
// carrying no class of its own inherits the envelope's level exactly as it would
// as a member of its own.
func MaxMemberLitmusClass(envelope []byte) int {
	idx := newLitmusMemberIndex(envelope)
	if idx == nil {
		return LitmusClass(envelope)
	}
	// best starts at ClassUnknown so an envelope whose members are all unstated
	// reports that, rather than reporting the benign it never established.
	seen := false
	best := ClassUnknown
	consider := func(slice []byte) {
		if len(slice) == 0 {
			return
		}
		seen = true
		if c := LitmusClass(slice); c > best {
			best = c
		}
	}
	for i := range idx.byIndex {
		consider(idx.forMember(i))
	}
	for id := range idx.byID {
		consider(idx.forMember(id))
	}
	if !seen {
		return LitmusClass(envelope)
	}
	return best
}

// TrustedBadSources are the sighting sources that independently host or curate
// malware rather than merely predict it — forager's straight-to-bad feeds
// (ThreatFeed Category "bad") plus the hash corpora it records via
// RecordHashSightings. A claim from any one of them is strong enough on its own
// to dispute a good label; vendor-prediction feeds (aikido, socket, safedep, …)
// are not listed and only count toward the two-independent-sources bar.
//
// A FALLBACK, not the authority. parallax owns this judgement now — it sits on
// the source definitions themselves (parallax.Info, StandsAlone), which is
// where a claim about a source belongs and where a newly added one carries it
// automatically. hopper cannot read that: everything imports hopper, so hopper
// imports almost nothing. Every caller of a query taking this list should pass
// sources.StandsAlone() instead; this exists for the ones that have no parallax
// to ask, and will drift the day somebody adds a source and only tells one of
// the two. Prefer the parallax list wherever there is a choice.
var TrustedBadSources = []string{
	"bazaar",    // MalwareBazaar: hosts the bytes
	"virussign", // VirusSign: hosts the bytes
	"malshare",  // MalShare: hosts the bytes
	"vxug",      // vx-underground: hosts the bytes
	"osm",       // opensourcemalware.com: curated malware-report registry
	"osv",       // OSV MAL-* advisories
	"ghsa",      // GitHub malware advisories
	"extsentry", // browser-extension malware registry
	"vsxsentry", // VS Code extension malware registry
}

// AcquisitionProvider is one service artifacts are fetched from, and how much
// un-attempted work is waiting for it.
type AcquisitionProvider struct {
	// Provider is the registry a package would come from (npm, pypi, cargo), or
	// for a digest the corpus that holds the bytes (triage, bazaar, virustotal).
	Provider string
	Queued   int
}

// ClassUnknown is the criticality of a sample whose envelope states no verdict
// this package can read: no `class`, and no level in any live spelling.
//
// It is NOT hostile. The derivation returned 2 for this case for a long time,
// on the stated grounds that a missing level meant manual-threshold mode and
// manual mode meant hostile. The second half is untrue: scan's Model::decide
// returns no level for benign and suspicious verdicts in that mode exactly as
// it does for hostile ones, so the absent level says nothing about the verdict.
// Measured 2026-09-08, the guess was also nearly unused — 4 of 1,208 sampled
// level-less rows lacked an explicit class, the rest stating their verdict
// outright — while it silently convicted every envelope whose level a caller
// merely failed to parse.
//
// Negative so it orders below every real class: a consumer taking a maximum
// treats it as "no evidence" without special-casing, and one testing `>= 2`
// gets false. cyclotron reached the same value independently.
const ClassUnknown = -1

// LitmusClass derives a sample's criticality class (0=benign, 1=suspicious,
// 2=hostile, [ClassUnknown]=unstated) from its litmus envelope at the default
// [CriticalLevel] cutoff. Older envelopes carry 'class' directly; v6/v7 use 'lvl'/'l', the strictest grid level at which
// the file fires, and an archived envelope nests that under 'ml'. A negative
// level never fires (benign); <= CriticalLevel is hostile; <= SuspiciousCeiling
// is suspicious; looser is benign. A nil, empty, or unparseable result is
// benign — nothing was ever scored, which is a different fact from a scored
// sample whose verdict cannot be read.
func LitmusClass(result []byte) int {
	if len(result) == 0 {
		return 0
	}
	var env struct {
		Class *int `json:"class"`
		Lvl   *int `json:"lvl"`
		L     *int `json:"l"`
		ML    *struct {
			Lvl *int `json:"lvl"`
		} `json:"ml"`
	}
	if json.Unmarshal(result, &env) != nil {
		return 0
	}
	if env.Class != nil {
		return *env.Class
	}
	lvl := env.Lvl
	if env.ML != nil && env.ML.Lvl != nil {
		lvl = env.ML.Lvl
	}
	if lvl == nil {
		lvl = env.L
	}
	switch {
	case lvl == nil:
		return ClassUnknown
	case *lvl < 0:
		return 0
	case *lvl <= CriticalLevel:
		return 2
	case *lvl <= SuspiciousCeiling:
		return 1
	default:
		return 0
	}
}

// newLitmusMemberIndex parses a parent litmus envelope into its per-member
// entries. An empty or unparseable envelope yields nil (a valid, all-nil index).
func newLitmusMemberIndex(parent []byte) *litmusMemberIndex {
	if len(parent) == 0 {
		return nil
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(parent, &envelope); err != nil {
		return nil
	}
	rawFiles := envelope["files"]
	if len(rawFiles) == 0 {
		rawFiles = envelope["fs"]
	}
	var files []map[string]json.RawMessage
	if err := json.Unmarshal(rawFiles, &files); err != nil {
		return nil
	}
	idx := &litmusMemberIndex{meta: envelope, byIndex: files}
	for _, f := range files {
		var got int
		if err := json.Unmarshal(f["id"], &got); err != nil {
			continue
		}
		if idx.byID == nil {
			idx.byID = make(map[int]map[string]json.RawMessage, len(files))
		}
		if _, exists := idx.byID[got]; !exists {
			idx.byID[got] = f // first entry wins, matching the former linear scan
		}
	}
	return idx
}

// SuspiciousCeiling is the loosest fired-level (FP per 100M benigns) that still
// reads as suspicious. A firing at or below CriticalLevel is hostile; above
// CriticalLevel and up to (and including) SuspiciousCeiling is suspicious;
// anything looser is treated as benign informational noise rather than a
// suspicious verdict.
//
// Set to L3000 — an EXPERIMENTAL widening (2026-07) to surface as much of the
// weak-signal tail as the calibration curve supports (recall peaks at L4000 then
// collapses ~8pp at L5000, so L3000 is the loosest robustly-stable point). This
// overrides the prior L100 precision elbow from hopper's own fired-level analysis
// (L100 ~91% precision vs good, L250 ~31%; L250+ adds more false positives than
// true positives), so it knowingly re-admits a low-precision tail — re-measure
// the elbow and tighten back if the suspicious bucket floods. Mirrors scan's
// SUSPICIOUS_LEVEL_CEILING and promoter/prism's SuspiciousCeiling; keep the
// cross-repo group in sync.
const SuspiciousCeiling = 3000

// litmusMemberIndex holds a parent litmus envelope parsed once so each member's
// slice can be extracted in O(1). Re-parsing the whole envelope per member (the
// former behavior) is O(N²) over an archive's members — a transient-allocation
// firehose for large archives. A nil *litmusMemberIndex is valid and yields nil
// for every member.
type litmusMemberIndex struct {
	meta    map[string]json.RawMessage // envelope-level metadata applied to every member
	byID    map[int]map[string]json.RawMessage
	byIndex []map[string]json.RawMessage
}

// forMember returns the litmus slice for the member at id, preferring an entry
// whose "id" field matches and falling back to the positional entry. Returns nil
// when there is no such member or it carries no findings.
func (idx *litmusMemberIndex) forMember(id int) []byte {
	if idx == nil {
		return nil
	}
	member := idx.byID[id]
	if member == nil && id >= 0 && id < len(idx.byIndex) {
		member = idx.byIndex[id]
	}
	if member == nil || len(member["prob"]) == 0 {
		return nil
	}

	out := make(map[string]json.RawMessage, len(member)+4)
	// Pass through envelope-level metadata that applies to every member.
	// `lvl` is the per-100M severity level. For older
	// litmus outputs we also carry `level`/`threshold`/`thresholds` so
	// already-stored results stay readable; these are no-ops on v2 envelopes.
	for _, key := range []string{"v", "version", "thresholds", "threshold", "level", "lvl", "l", "conf", "analyzed_at"} {
		if v := idx.meta[key]; len(v) != 0 {
			out[key] = v
		}
	}
	maps.Copy(out, member)
	b, err := json.Marshal(out)
	if err != nil {
		return nil
	}
	return b
}
