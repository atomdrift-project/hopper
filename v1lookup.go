package hopper

import (
	"cmp"
	"encoding/hex"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/store"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// LookupRecord is what the corpus knows about one artifact, projected to the
// shape /v1/lookup answers with.
//
// There is deliberately no decision here and no threshold to produce one.
// Turning a level into allow/block is the one rule in this system where a
// second implementation is a security bug rather than a duplication, and it
// belongs to whoever holds the policy. Hopper reports what it stored.
//
// Every field is always present — null where unknown, [] where empty — so a
// caller writes one code path against a shape that does not move.
type LookupRecord struct {
	Discovery *Discovery `json:"discovery,omitempty"`
	// SHA256 is the bytes this record describes, and is nil when it describes
	// none: a record standing on threat-feed citations for a package nothing
	// has analyzed names a package, not an artifact. Null rather than "",
	// because this field is the identity a caller compares when two spellings
	// must be proven to be one thing — and every empty string compares equal
	// to every other.
	SHA256 *string `json:"sha256"`
	PURL   *string `json:"purl"`
	// FiresAt is the tightest false-positive budget per 100 million benign
	// files at which this artifact grades hostile: lower is worse, -1 fires
	// at no level at all, and null means no numeric marker applies. The
	// merged value may be assigned by a juror rather than measured; use
	// OwnAssignedClass when it stands. A review can settle the merged marker:
	// cleared is -1, convicted is 0.
	FiresAt *int    `json:"fires_at"`
	Cutoff  *uint16 `json:"cutoff,omitempty"`
	// OwnFiresAt is atomscan's level for these bytes before threat-feed
	// citations or the artifacts it points at tightened it into FiresAt:
	// what a reader weighs against its own analysis. Null when atomscan has
	// not judged the bytes.
	OwnFiresAt *int `json:"own_fires_at"`
	// OwnAssignedClass is the explicit own grade when re-thresholding OwnFiresAt would misread it.
	OwnAssignedClass string  `json:"own_assigned_class,omitempty"`
	EngineVersion    *string `json:"engine_version"`
	// TraitsVersion is the analyzer-judgment hash this verdict was produced
	// under — hopper's invalidation key. Distinct from EngineVersion (the scan
	// build): a build can change without the judgment changing, and this field
	// changes exactly when re-analysis could learn something. It exists so a
	// scan worker can skip re-analyzing a dependency the corpus already holds
	// at the worker's own traits version (the 2026-08-23 renewal storm:
	// thousands of dependency re-scans per hour whose stores all logged
	// "re-analysis learned nothing").
	TraitsVersion *string `json:"traits_version"`
	// TraitsAt is when that ruleset's traits were written: later than a
	// reader's own means newer rules, on whichever feed, since every feed
	// dates a ruleset by its rules (the open-source roll-up by the commit it
	// promotes). Null when no upload said, which a reader must not take for
	// newer.
	TraitsAt *string `json:"traits_at"`
	// AnalyzedAt is the last successful analysis, in UTC.
	AnalyzedAt *string `json:"analyzed_at"`
	// IngestedAt is when hopper first received the bytes, RFC 3339: how long
	// the corpus has known them. A client sizes how long it keeps an answer
	// by it — a sample first seen minutes ago may yet be found out — and a
	// record not about bytes hopper holds leaves it out.
	IngestedAt *string `json:"ingested_at,omitempty"`
	// Reason is the sentence a person reads about the artifact: what an
	// operator said it is when ruling on it (store.Describe), while the
	// artifact keeps the label that ruling left, else the analysis's own. A
	// ruling's is "<identity>: <description>", or for a file ruled good its
	// identity alone (store.Reason).
	Reason *string `json:"reason"`
	// Reviewed is the review that settled these bytes, absent when none did.
	Reviewed *LookupReview   `json:"reviewed,omitempty"`
	Findings []LookupFinding `json:"findings"`
	// Evidence is the source material about this hash or release, including
	// claims that do not contribute to a verdict.
	Evidence      []LookupEvidence `json:"evidence,omitempty"`
	VerdictSource string           `json:"verdict_source,omitempty"`
	// Severity is set for a reference verdict with no measured level.
	Severity string `json:"severity,omitempty"`
	// Files lists the artifacts stored for a versioned PURL.
	Files []store.LookupArtifact `json:"files,omitempty"`
	// State distinguishes a verdict, pending local analysis, and reference data.
	State string `json:"state"`
	// RaisedBy lists what made the level tighter than the artifact's own: a
	// release or URL it points at, or a file it holds, that atomscan holds
	// hostile or the ledger convicts. Absent when nothing did.
	RaisedBy []LookupRaiser `json:"raised_by,omitempty"`
	// RaisedTruncated reports that a bound stopped the search for raisers:
	// more existed than were examined or listed.
	RaisedTruncated bool `json:"raised_truncated,omitempty"`
	// EvidenceTruncated reports that the result omits additional source evidence.
	EvidenceTruncated      bool `json:"evidence_truncated,omitempty"`
	UncorroboratedSighting bool `json:"uncorroborated_sighting,omitempty"`
}

// LookupEvidence describes one source's evidence. Raw source documents and
// acquisition handles are kept in the ledger for the acquisition workflow.
type LookupEvidence struct {
	FirstSeen   time.Time        `json:"first_seen,omitzero"`
	PublishedAt time.Time        `json:"published_at,omitzero"`
	Reference   *LookupReference `json:"reference,omitempty"`
	Source      string           `json:"source"`
	Subject     string           `json:"subject,omitempty"`
	Operator    string           `json:"operator,omitempty"`
	Claim       SightingClaim    `json:"claim,omitempty"`
	Basis       Basis            `json:"basis,omitempty"`
	Affected    string           `json:"affected,omitempty"`
	URL         string           `json:"url,omitempty"`
	Note        string           `json:"note,omitempty"`
	FileName    string           `json:"file_name,omitempty"`
}

// LookupReview is a person's ruling on an artifact, which outranks what the
// scanners measured: ReviewGood sets FiresAt to -1 and ReviewBad to 0, while
// ReviewDualUse leaves the level as measured — the artifact does what it
// looks like, and whether that is acceptable is the caller's to say.
// OwnFiresAt and RaisedBy still say what the analysis measured and found, so
// a reader can tell a ruling that confirms the analysis from one that
// overturns it. Reason does too, unless the reviewer described the artifact:
// then it is their description (see [LookupRecord]).
type LookupReview struct {
	// Label is ReviewGood, ReviewBad or ReviewDualUse.
	Label string `json:"label"`
	// Source names the review, as the label's source spells it.
	Source string `json:"source"`
}

// The labels a [LookupReview] carries.
const (
	ReviewGood    = "good"
	ReviewBad     = "bad"
	ReviewDualUse = "dual-use"
)

// LookupRaiser is one thing that raised a record.
type LookupRaiser struct {
	SHA256  *string `json:"sha256,omitempty"`
	FiresAt *int    `json:"fires_at"`
	Cutoff  *uint16 `json:"cutoff,omitempty"`
	// Kind is dependency, command or url_fetch for a reference, member for a
	// file the artifact holds.
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	// Path is where a member sits inside the artifact: its path in each
	// archive on the way down, joined by "!!". Empty for a reference.
	Path string `json:"path,omitempty"`
	// Why is RaisedDetected when atomscan holds it hostile, RaisedCorroborated
	// when the ledger convicts it.
	Why string `json:"why"`
}

// Why a raiser raised.
const (
	RaisedDetected     = "detected"
	RaisedCorroborated = "corroborated"
)

// The states of a [LookupRecord].
const (
	StateAnalyzed  = "analyzed"
	StatePending   = "pending"
	StateReference = "reference"
)

// LookupFinding is one of the artifact's strongest traits. crit is 4
// suspicious, 5 hostile; id is stable and descriptive enough to show someone.
//
// Sourced from the stored verdict's summary, the worst three traits at
// crit >= 4. Where each matched comes from atomscan's stored report, read
// only for an answer that has such a trait (see [placeFindings]). Reason carries the sentence a person actually
// reads.
type LookupFinding struct {
	ID string `json:"id"`
	// Off is the byte in the artifact where the trait first matched, and Line
	// its 1-based line in a text file (0 in a binary). Both are absent where
	// the stored report kept no context around the match: nothing there a
	// reader could be shown.
	Off *int64 `json:"off,omitempty"`
	// Desc is a sentence a person reads: the rule's own line for a trait the
	// analyzer fired, when the stored verdict carries one (older verdicts
	// name the trait by id alone), and the evidence itself for a finding that
	// is not the analyzer's, where Reason is either taken by a measured
	// verdict or would be the only place the evidence could go. See
	// [feedFinding].
	Desc string `json:"desc,omitempty"`
	Crit int    `json:"crit"`
	Line int64  `json:"line,omitempty"`
}

// RecordOfStore projects a verdict-store record onto the wire.
func RecordOfStore(r *store.Record) *LookupRecord {
	sha := hex.EncodeToString(r.SHA256)
	out := &LookupRecord{
		SHA256:           &sha,
		FiresAt:          r.FiresAt,
		Cutoff:           r.DefaultFPR,
		OwnAssignedClass: r.AssignedClass,
		Findings:         []LookupFinding{},
		State:            StatePending,
	}
	if r.FiresAt != nil {
		own := *r.FiresAt
		out.OwnFiresAt = &own
	}
	if r.Analyzed {
		out.State = StateAnalyzed
	}
	for _, f := range r.Findings {
		out.Findings = append(out.Findings, LookupFinding{ID: f.ID, Desc: f.Desc, Crit: f.Crit})
	}
	if strings.HasPrefix(r.Name, "pkg:") {
		// The version goes before any qualifier, as a PURL spells it.
		purl := r.Name
		if r.Version != "" {
			purl = pkgparse.PURLWithVersion(r.Name, r.Version)
		}
		out.PURL = &purl
	}
	reason := cmp.Or(store.Reason(r.Label, r.Identity, r.Description), r.Reason) // a reviewer's description outranks the analysis's
	for dst, v := range map[**string]string{&out.EngineVersion: r.Engine, &out.TraitsVersion: r.Ruleset, &out.Reason: reason} {
		if v != "" {
			*dst = &v
		}
	}
	if !r.ScannedAt.IsZero() {
		at := r.ScannedAt.UTC().Format(time.RFC3339)
		out.AnalyzedAt = &at
	}
	if !r.RulesetAt.IsZero() {
		at := r.RulesetAt.UTC().Format(time.RFC3339)
		out.TraitsAt = &at
	}
	if !r.IngestedAt.IsZero() {
		at := r.IngestedAt.UTC().Format(time.RFC3339)
		out.IngestedAt = &at
	}
	return out
}

// SightingsOfStore converts the verdict store's ledger rows for the rule
// that weighs them.
func SightingsOfStore(rows []store.Sighting) []Sighting {
	out := make([]Sighting, len(rows))
	for i := range rows {
		g := &rows[i]
		out[i] = Sighting{
			FirstSeen: g.FirstSeen, PublishedAt: g.PublishedAt, Source: g.Source, Relayer: g.Relayer,
			Operator: g.Operator, Subject: g.Subject, Affected: g.Affected, URL: g.URL, Note: g.Note,
			FileName: g.FileName, Handle: g.Handle, Claim: SightingClaim(g.Claim), Basis: Basis(g.Basis),
		}
	}
	return out
}
