package hopper

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/atomdrift-project/hopper/store"
)

// lookupRaisers bounds the raisers one answer lists, as store.Raise bounds
// its own.
const lookupRaisers = 32

// LookupStore answers /v1/lookup from the verdict store for an artifact named
// by a lowercase sha256, a version-less package URL and version, or both, by
// the rule in PLAN.md ("Raising a class at lookup"):
//
//   - the artifact's own record, and what the ledger says of it, which
//     tightens its level by the ladder (Corroborate);
//   - then what it points at or holds that is hostile: detected by atomscan,
//     or convicted by the ledger at a hostile rung (Convicts). The tightest
//     of their levels and its own is the answer's, and each is listed in
//     raised_by;
//   - then a review's ruling on the artifact, which outranks all of it
//     (applyReview).
//
// An artifact nothing stored stands on the ledger alone (FromLedger);
// ErrNotFound when the ledger says nothing either. hopper's API and the
// services that read the store directly answer through it, so a lookup reads
// the same wherever it is asked.
func LookupStore(ctx context.Context, st *store.Store, sha, base, version string) (*LookupRecord, error) {
	record, err := lookupLocalStore(ctx, st, sha, base, version)
	return addKnownHashEvidence(ctx, st, record, err, sha, base, version)
}

func lookupLocalStore(ctx context.Context, st *store.Store, sha, base, version string) (*LookupRecord, error) {
	var rec *store.Record
	err := store.ErrNotFound
	if sha != "" {
		digest, derr := hex.DecodeString(sha)
		if derr != nil {
			return nil, fmt.Errorf("lookup: %w", derr)
		}
		rec, err = st.BySHA256(ctx, digest)
	}
	if errors.Is(err, store.ErrNotFound) && base != "" {
		rec, err = st.ByRelease(ctx, store.NameOf(base), version)
	}
	if errors.Is(err, store.ErrNotFound) {
		return LookupLedger(ctx, st, sha, base, version)
	}
	if err != nil {
		return nil, err
	}

	ledger, err := storeLedger(ctx, st, hex.EncodeToString(rec.SHA256), rec.Name)
	if err != nil {
		// A stored verdict can still speak for itself when the ledger is unavailable.
		slog.WarnContext(ctx, "lookup: ledger read failed", "sha256", hex.EncodeToString(rec.SHA256), "error", err)
	}
	return answerFromStore(ctx, rec, ledger,
		func() ([]byte, error) { return st.Report(ctx, rec.SHA256) },
		func() (*store.Raised, error) { return st.Raise(ctx, rec.ID) })
}

// LookupLedger is LookupStore for an artifact nothing stored: what the ledger
// alone says of it, or ErrNotFound.
func LookupLedger(ctx context.Context, st *store.Store, sha, base, version string) (*LookupRecord, error) {
	rows, err := storeLedger(ctx, st, sha, base)
	if err != nil {
		return nil, err
	}
	if r := FromLedger(rows, sha, base, version); r != nil {
		return r, nil
	}
	return nil, ErrNotFound
}

// LookupFile is LookupStore for a file already read whole (store.File): it
// reads only what the file contains and points at, when it does either.
func LookupFile(ctx context.Context, st *store.Store, f *store.File) (*LookupRecord, error) {
	return answerFromStore(ctx, f.Record, SightingsOfStore(f.Sightings),
		func() ([]byte, error) {
			if f.Report == nil {
				return nil, store.ErrNotFound
			}
			return f.Report, nil
		},
		func() (*store.Raised, error) {
			if !f.Holds && !f.Refers {
				return &store.Raised{}, nil
			}
			return st.Raise(ctx, f.ID)
		})
}

// answerFromStore answers a lookup of the file rec records. ledger is what
// the ledger says of it; report reads its stored report, and raise what makes
// it hostile beyond its own verdict.
func answerFromStore(
	ctx context.Context, rec *store.Record, ledger []Sighting,
	report func() ([]byte, error), raise func() (*store.Raised, error),
) (*LookupRecord, error) {
	out := RecordOfStore(rec)
	Corroborate(out, ledger, rec.Version)
	addLookupEvidence(out, ledger)
	// Where the traits matched, for an answer a reader will be shown: one
	// with a suspicious or hostile trait. Best-effort: a report that cannot be
	// read leaves the findings unplaced, never the answer unanswered.
	if slices.ContainsFunc(out.Findings, func(f LookupFinding) bool { return f.Crit >= 4 }) {
		raw, err := report()
		if err == nil {
			placeFindings(out.Findings, raw)
		} else if !errors.Is(err, store.ErrNotFound) {
			slog.WarnContext(ctx, "lookup: report read failed",
				"sha256", hex.EncodeToString(rec.SHA256), "error", err)
		}
	}

	raised, err := raise()
	if err != nil {
		// Not best-effort: an answer missing a raise reads as cleaner than the
		// artifact is, so the caller gets an error to fail closed on.
		return nil, err
	}
	why := make([]string, 0, len(raised.By)+len(raised.Cited))
	for range raised.By {
		why = append(why, RaisedDetected)
	}
	for i := range raised.Cited {
		c := &raised.Cited[i]
		if level, ok := Convicts(SightingsOfStore(c.Sightings), c.Version); ok {
			r := c.Raiser
			r.FiresAt = &level
			raised.By, why = append(raised.By, r), append(why, RaisedCorroborated)
		}
	}
	if len(raised.By) > lookupRaisers {
		raised.By, why, raised.Truncated = raised.By[:lookupRaisers], why[:lookupRaisers], true
	}
	// The raise starts from the corroborated level: the ledger's word on the
	// artifact itself is part of its own.
	rec.FiresAt = out.FiresAt
	rec.RaiseBy(raised)
	out.FiresAt = rec.FiresAt
	for i, r := range raised.By {
		lr := LookupRaiser{FiresAt: r.FiresAt, Cutoff: r.Cutoff, Kind: r.Kind, Name: r.Name, Version: r.Version, Path: r.Path, Why: why[i]}
		if len(r.SHA256) > 0 {
			d := hex.EncodeToString(r.SHA256)
			lr.SHA256 = &d
		}
		out.RaisedBy = append(out.RaisedBy, lr)
	}
	out.RaisedTruncated = raised.Truncated
	applyReview(out, rec.Label, rec.LabelSource)
	return out, nil
}

// storedReport is what [placeFindings] reads of atomscan's stored report:
// each trait's spans, and the context windows kept around them, whose bytes
// are byte text (one code point per byte, U+0100 for NUL).
type storedReport struct {
	Ctx    []storedWindow `json:"ctx"`
	Traits []storedTrait  `json:"traits"`
}

// storedWindow is a context window: the bytes from offset Ln, which start on
// line Line of a text file (nil in a binary).
type storedWindow struct {
	Line *int64 `json:"line"`
	S    string `json:"s"`
	Ln   int64  `json:"ln"`
}

// storedTrait is a trait that fired, and the [offset, length] spans it matched.
type storedTrait struct {
	ID    string     `json:"id"`
	Spans [][2]int64 `json:"spans"`
}

// placeFindings says where each finding matched, from report: the first span
// of its trait, and the line that byte falls on. A place is given only where
// a context window holds it, which is the evidence a reader is shown; a span
// with none (an archive's own bytes, a whole-file fact) is left unplaced. A
// window in a binary has no lines, so its place is the offset alone.
func placeFindings(findings []LookupFinding, report []byte) {
	var r storedReport
	if err := json.Unmarshal(report, &r); err != nil {
		return
	}
	for i := range findings {
		f := &findings[i]
		t := slices.IndexFunc(r.Traits, func(t storedTrait) bool { return t.ID == f.ID })
		if t < 0 || len(r.Traits[t].Spans) == 0 {
			continue
		}
		off := r.Traits[t].Spans[0][0]
		for _, w := range r.Ctx {
			at := off - w.Ln
			bytes := []rune(w.S)
			if at < 0 || at >= int64(len(bytes)) {
				continue
			}
			f.Off = &off
			if w.Line != nil {
				f.Line = *w.Line + int64(strings.Count(string(bytes[:at]), "\n"))
			}
			break
		}
	}
}

// applyReview settles a record a review ruled on (store.Served), on top of
// everything measured and raised; see [LookupReview]. The ruling travels as
// its label, which a reader renders in its own words; the reason is the
// reviewer's description when they gave one (RecordOfStore), else the
// analysis's. A pool's label changes nothing.
func applyReview(out *LookupRecord, label, source string) {
	switch store.Served(label, source) {
	case ReviewGood:
		out.FiresAt = new(-1)
	case ReviewBad:
		out.FiresAt = new(0)
	case ReviewDualUse:
	default:
		return // no review, or one that settled nothing (inconclusive)
	}
	out.Reviewed = &LookupReview{Label: label, Source: source}
}

// storeLedger reports a failed read separately from a successful empty read.
func storeLedger(ctx context.Context, st *store.Store, sha, name string) ([]Sighting, error) {
	var subjects []string
	if sha != "" {
		subjects = append(subjects, sha)
	}
	if name != "" {
		subjects = append(subjects, store.NameOf(name))
	}
	found, err := st.Sightings(ctx, subjects)
	if err != nil {
		return nil, err
	}
	var rows []store.Sighting
	for _, subject := range subjects {
		rows = append(rows, found[subject]...)
	}
	return SightingsOfStore(rows), nil
}

const lookupEvidenceLimit = 32

func addLookupEvidence(record *LookupRecord, rows []Sighting) {
	record.EvidenceTruncated = len(rows) > lookupEvidenceLimit
	for i := range min(len(rows), lookupEvidenceLimit) {
		s := &rows[i]
		record.Evidence = append(record.Evidence, LookupEvidence{
			Source: s.Source, Subject: s.Subject, Operator: s.Operator, Claim: s.Claim, Basis: s.Basis,
			Affected: s.Affected, URL: s.URL, Note: s.Note, FileName: s.FileName,
			FirstSeen: s.FirstSeen, PublishedAt: s.PublishedAt,
		})
	}
}

// SightingsFromStore reads the verdict store's ledger for each subject, asked
// in the ledger's spelling and answered under the caller's: a scoped package's ordinary spelling must not be told
// nothing is known while its rows sit under the canonical one.
func SightingsFromStore(ctx context.Context, st *store.Store, subjects []string) (map[string][]Sighting, error) {
	spelled := make([]string, len(subjects))
	for i, subject := range subjects {
		spelled[i] = subject
		if strings.HasPrefix(subject, "pkg:") {
			spelled[i] = store.NameOf(subject)
		}
	}
	found, err := st.Sightings(ctx, spelled)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]Sighting, len(subjects))
	for i, subject := range subjects {
		if rows := found[spelled[i]]; len(rows) > 0 {
			out[subject] = SightingsOfStore(rows)
		}
	}
	return out, nil
}

// SightingsInAncestryFromStore answers /v1/sightings/ancestry from the
// verdict store: the sightings that name the file with digest root, or any
// archive holding it, by digest or by a release they cover. The nearest files
// with any are the answer, one witness being enough to refuse calling the
// file benign. An unknown file is ErrNotFound; an ancestry too large to walk is an
// error, never a clear answer.
func SightingsInAncestryFromStore(ctx context.Context, st *store.Store, root string) (*SightingsAncestry, error) {
	digest, err := hex.DecodeString(root)
	if err != nil {
		return nil, fmt.Errorf("sightings ancestry: %w", err)
	}
	chain, err := st.Ancestry(ctx, digest)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("sightings ancestry: unknown file %s: %w", root, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	subjects := make([]string, 0, 2*len(chain))
	for _, a := range chain {
		subjects = append(subjects, hex.EncodeToString(a.SHA256))
		if a.Name != "" {
			subjects = append(subjects, a.Name)
		}
	}
	ledger, err := SightingsFromStore(ctx, st, subjects)
	if err != nil {
		return nil, err
	}
	out := &SightingsAncestry{Checked: true, Sightings: []AncestrySighting{}}
	for i, a := range chain {
		if len(out.Sightings) > 0 && a.Depth > chain[i-1].Depth {
			break
		}
		sha := hex.EncodeToString(a.SHA256)
		for j := range ledger[sha] {
			out.Sightings = append(out.Sightings, AncestrySighting{SHA256: sha, Sighting: ledger[sha][j]})
		}
		if a.Name == "" {
			continue
		}
		for j := range ledger[a.Name] {
			if s := &ledger[a.Name][j]; s.Covers(a.Version) {
				out.Sightings = append(out.Sightings, AncestrySighting{SHA256: sha, Sighting: *s})
			}
		}
	}
	return out, nil
}

// AddSightingsToStore records sightings in the verdict store's ledger by the
// rules PrepareSightings applies, relayed by relayer: /v1/sightings's write. A
// source's first bulk arrival is its backlog, not news, and is dated as
// BackfillSightingsToStore dates it.
func AddSightingsToStore(ctx context.Context, st *store.Store, sightings []Sighting, relayer string) (int, error) {
	return addSightingsToStore(ctx, st, sightings, relayer, false)
}

// BackfillSightingsToStore is AddSightingsToStore for a source's walk of its
// history: every claim is dated when the source published it, or the epoch,
// and a claim stored already moves back to that date.
func BackfillSightingsToStore(ctx context.Context, st *store.Store, sightings []Sighting, relayer string) (int, error) {
	return addSightingsToStore(ctx, st, sightings, relayer, true)
}

func addSightingsToStore(ctx context.Context, st *store.Store, sightings []Sighting, relayer string, backfill bool) (int, error) {
	prepared, err := PrepareSightings(sightings, relayer)
	if err != nil {
		return 0, err
	}
	backlog := map[string]bool{}
	if !backfill {
		bulk := map[string]int{}
		for i := range prepared {
			bulk[prepared[i].Source]++
		}
		for source, n := range bulk {
			if n < sightingSeedBatch {
				continue
			}
			known, err := st.SourceKnown(ctx, source)
			if err != nil {
				return 0, err
			}
			backlog[source] = !known
		}
	}
	rows, err := discoveryStoreRows(prepared, backlog, backfill)
	if err != nil {
		return 0, err
	}
	return st.AddSightings(ctx, rows)
}

// prepareSnapshot prepares a complete listing. PrepareSightings drops a row it
// cannot key, which would certify a listing hopper did not record in full, so
// one refuses the snapshot. A repeat does not: listings carry them (Microsoft's
// removal table names an extension once per removal), and the claim is recorded
// either way.
func prepareSnapshot(sightings []Sighting) ([]Sighting, error) {
	for i := range sightings {
		s := sightings[i]
		s.Subject = normalizeSubject(s.Subject)
		if !s.valid() {
			return nil, fmt.Errorf("discovery snapshot contained an invalid sighting: source=%q subject=%q", s.Source, s.Subject)
		}
	}
	return PrepareSightings(sightings, "forager")
}

// DiscoverySnapshot validates and records a completed public listing.
func DiscoverySnapshot(ctx context.Context, st *store.Store, poll DiscoveryPoll, sightings []Sighting, backfill bool) (int, error) {
	prepared, err := prepareSnapshot(sightings)
	if err != nil {
		return 0, err
	}
	rows, err := discoveryStoreRows(prepared, nil, backfill)
	if err != nil {
		return 0, err
	}
	return st.AddDiscoverySnapshot(ctx, poll.Source, poll.Revision, poll.StartedAt, rows)
}

// DiscoveryBatch validates and records one batch of a streaming discovery poll.
func DiscoveryBatch(
	ctx context.Context, st *store.Store, poll DiscoveryPoll, completeSnapshot bool, sightings []Sighting, backfill bool,
) (int, error) {
	prepared, err := PrepareSightings(sightings, "forager")
	if err != nil {
		return 0, err
	}
	rows, err := discoveryStoreRows(prepared, nil, backfill)
	if err != nil {
		return 0, err
	}
	return st.AddDiscoveryBatch(ctx, poll.Source, poll.Revision, poll.StartedAt, completeSnapshot, rows)
}

func discoveryStoreRows(prepared []Sighting, backlog map[string]bool, backfill bool) ([]store.Sighting, error) {
	rows := make([]store.Sighting, len(prepared))
	for i := range prepared {
		g := &prepared[i]
		rows[i] = store.Sighting{
			Discovery: g.Discovery, PublishedAt: g.PublishedAt, Source: g.Source, Relayer: g.Relayer, Operator: g.Operator,
			Subject: g.Subject, Affected: g.Affected, URL: g.URL, Note: g.Note, FileName: g.FileName,
			Handle: g.Handle, Claim: string(g.Claim), Basis: string(g.Basis),
		}
		if g.Record != nil {
			record, err := json.Marshal(g.Record)
			if err != nil {
				return nil, fmt.Errorf("sighting record: %w", err)
			}
			rows[i].Record = string(record)
		}
		if backfill || backlog[g.Source] {
			rows[i].FirstSeen = backdated(g.PublishedAt)
		}
	}
	return rows, nil
}
