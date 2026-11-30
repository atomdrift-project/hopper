package hopper

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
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
		if r := FromLedger(storeLedger(ctx, st, sha, base), sha, base, version); r != nil {
			return r, nil
		}
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	out := RecordOfStore(rec)
	Corroborate(out, storeLedger(ctx, st, hex.EncodeToString(rec.SHA256), rec.Name), rec.Version)

	raised, err := st.Raise(ctx, rec.ID)
	if err != nil {
		// Not best-effort: an answer missing a raise reads as cleaner than the
		// artifact is, so the caller gets an error to fail closed on.
		return nil, err
	}
	why := make([]string, 0, len(raised.By)+len(raised.Cited))
	for range raised.By {
		why = append(why, RaisedDetected)
	}
	for _, c := range raised.Cited {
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
		lr := LookupRaiser{FiresAt: r.FiresAt, Kind: r.Kind, Name: r.Name, Version: r.Version, Why: why[i]}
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

// applyReview settles a record a review ruled on (store.Reviewed), on top of
// everything measured and raised; see [LookupReview]. The reason becomes the
// review's: a verdict a person overturned is not explained by the analysis
// they overturned. A pool's label changes nothing.
func applyReview(out *LookupRecord, label, source string) {
	if !store.Reviewed(source) {
		return
	}
	var reason string
	switch label {
	case ReviewGood:
		out.FiresAt, reason = new(-1), "Cleared by review: not malicious."
	case ReviewBad:
		out.FiresAt, reason = new(0), "Confirmed malicious by review."
	case ReviewDualUse:
		reason = "Reviewed as dual-use: legitimate, but capable of misuse."
	default:
		return // inconclusive: a review that settled nothing
	}
	out.Reason = &reason
	out.Reviewed = &LookupReview{Label: label, Source: source}
}

// storeLedger returns what the ledger says about a digest and a package,
// spelled as the ledger spells them. Best-effort, as the legacy path's is: an
// outage leaves an answer as the analysis made it, and cannot invent a
// conviction.
func storeLedger(ctx context.Context, st *store.Store, sha, name string) []Sighting {
	var subjects []string
	if sha != "" {
		subjects = append(subjects, sha)
	}
	if name != "" {
		subjects = append(subjects, store.NameOf(name))
	}
	found, err := st.Sightings(ctx, subjects)
	if err != nil {
		slog.WarnContext(ctx, "lookup: ledger read failed", "subjects", len(subjects), "error", err)
		return nil
	}
	var rows []store.Sighting
	for _, subject := range subjects {
		rows = append(rows, found[subject]...)
	}
	return SightingsOfStore(rows)
}

// SightingsFromStore reads the verdict store's ledger for each subject, asked
// in the ledger's spelling and answered under the caller's, as the legacy
// ledger answers: a scoped package's ordinary spelling must not be told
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
// rules the legacy ledger applies (PrepareSightings), relayed by relayer:
// /v1/sightings's write. A source's first bulk arrival is its backlog, not
// news, and is dated as BackfillSightingsToStore dates it (see seedTimes).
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
	rows := make([]store.Sighting, len(prepared))
	for i := range prepared {
		g := &prepared[i]
		rows[i] = store.Sighting{
			PublishedAt: g.PublishedAt, Source: g.Source, Relayer: g.Relayer, Operator: g.Operator,
			Subject: g.Subject, Affected: g.Affected, URL: g.URL, Note: g.Note, FileName: g.FileName,
			Handle: g.Handle, Claim: string(g.Claim), Basis: string(g.Basis),
		}
		if backfill || backlog[g.Source] {
			rows[i].FirstSeen = backdated(g.PublishedAt)
		}
	}
	return st.AddSightings(ctx, rows)
}
