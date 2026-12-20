package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// post-triage closes the triage loop. After an operator (or an /xtriage-*
// run) sorts mislabeled samples into misplaced-good/ (actually benign) and
// misplaced-bad/ (actually hostile) and fixes the cleave rules, this:
//
//  1. (default) re-uploads fresh analysis for the triaged directories by
//     shelling out to `scan --hopper <url> <dir>` so the corrected verdicts
//     land before the labels flip;
//  2. hashes each misplaced file and POSTs {sha256, verdict} to the master's
//     /v1/triage/rulings, which moves the on-disk artifact into its corrected pool
//     bucket (<verdict>/mislabeled-<old-label>/) and flips the DB label.
//
// The client is deliberately thin and stateless: it ships SHA-256s, never
// file bytes. The master already holds the artifact on /data/samples — this
// relocates it in place. That keeps the master the sole authority over the
// data pool and the writable database, which matters when post-triage runs
// on a remote dev box (where the cleave work happens) rather than on the
// master itself.

const (
	defaultMisplacedGood = "/tmp/triage/misplaced-good"
	defaultMisplacedBad  = "/tmp/triage/misplaced-bad"
	// maxTriageVerdicts caps a single /v1/triage/rulings request. Triage runs move
	// dozens of files; this is a generous backstop against a malformed batch.
	maxTriageVerdicts    = 10_000
	maxIncomingLocations = 1_000
)

type incomingLocation struct {
	// FirstSeenAt is the drain's sort key: when hopper first catalogued this
	// path. Mtime is advisory — it is what the producer wrote, is absent on
	// direct-inserted rows, and is attacker-controlled for archive members, so
	// a client may log or display it but must not order or age off it.
	FirstSeenAt time.Time  `json:"first_seen_at"`
	Mtime       *time.Time `json:"mtime,omitempty"`
	SHA256      string     `json:"sha256"`
	Path        string     `json:"path"`
	// Label is the sample's current classification. For a classified row it is
	// also the ruling that relocates it: a caller echoes it back to move the
	// sample into the pool it already belongs in, without reclassifying it.
	Label string `json:"label"`
}

type incomingLocationsResponse struct {
	Locations     []incomingLocation `json:"locations"`
	CursorVersion int                `json:"cursor_version"`
}

// handleIncomingLocations exposes a bounded, oldest-first work feed for the
// hot-pool controller. It returns exact catalog paths so a later move is a
// compare-and-swap against one physical observation, not samples.path.
//
// Oldest is by first_seen_at, and ?before= is a first_seen_at cutoff: it is the
// grace period that keeps a file the walk catalogued seconds ago — possibly
// still being written — out of a drain batch.
//
// ?after_seen= / ?after_sha= resume a paged sweep, and ?class= picks which half
// of the pool to serve: "unknown" (the default) is
// unjudged work whose only legal move is to pending/ or review/; "classified"
// is finished samples that are only still here because nothing relocated them.
// See hopper.IncomingClass for why a drain should take the classified half
// first.
func (s *apiServer) handleIncomingLocations(w http.ResponseWriter, r *http.Request) {
	before := time.Now().UTC()
	if raw := r.URL.Query().Get("before"); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			v1Error(w, http.StatusBadRequest, "invalid_before", "before is not an RFC 3339 timestamp.")
			return
		}
		before = parsed
	}
	limit := 128
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > maxIncomingLocations {
			v1Error(w, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 1000.", "max", 1000)
			return
		}
		limit = parsed
	}
	class := hopper.IncomingUnknown
	if raw := r.URL.Query().Get("class"); raw != "" {
		class = hopper.IncomingClass(raw)
	}
	// Keyset resume. A client that has already dealt with a page — including
	// rows the server refused to move — passes the last one back, so refusals
	// cannot pile up at the head and starve it of work.
	var after hopper.IncomingCursor
	if raw := r.URL.Query().Get("after_seen"); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			v1Error(w, http.StatusBadRequest, "invalid_after_seen", "after_seen is not an RFC 3339 timestamp.")
			return
		}
		after.FirstSeenAt = parsed
		after.SHA256 = r.URL.Query().Get("after_sha")
		after.Path = r.URL.Query().Get("after_path")
	}
	locations, err := s.incoming(r.Context(), hopper.IncomingQuery{
		Before: before, After: after, Class: class, Limit: limit,
	})
	if errors.Is(err, hopper.ErrNotFound) || (err != nil && strings.Contains(err.Error(), "unknown incoming class")) {
		v1Error(w, http.StatusBadRequest, "invalid_class", `class must be "unknown" or "classified".`)
		return
	}
	if err != nil {
		slog.Error("list incoming locations failed", "error", err)
		v1Error(w, http.StatusInternalServerError, "internal", "Listing incoming locations failed.")
		return
	}
	resp := incomingLocationsResponse{Locations: make([]incomingLocation, 0, len(locations)), CursorVersion: 2}
	for _, loc := range locations {
		// A missing mtime no longer drops the row. It once did, back when mtime
		// was the sort key and a NULL had no place in the order; that silently
		// hid every direct-inserted location — the majority of the hot pool —
		// from the only thing that drains it.
		item := incomingLocation{
			FirstSeenAt: loc.FirstSeenAt.UTC(),
			SHA256:      loc.SHA256,
			Path:        loc.Path,
			Label:       loc.Label,
		}
		if loc.Mtime != nil {
			mtime := loc.Mtime.UTC()
			item.Mtime = &mtime
		}
		resp.Locations = append(resp.Locations, item)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp) //nolint:errcheck,errchkjson // best-effort response
}

// triageVerdict is one corrected classification for the sample identified by
// SHA256. Exactly one of Verdict or Ruling is set:
//
//   - Verdict ("good"|"bad") is the operator post-triage flow: the file moves
//     into a <verdict>/mislabeled-<old-label>/ bucket (basename only) and is
//     relabeled.
//   - Ruling ("good"|"bad"|"sighted"|"inconclusive"|"dual-use") is the classification flow
//     (promoter, or the demote-sighted backfill): the file moves into the
//     ruling's pool tree with its source subpath preserved and is relabeled.
//   - Ruling ("pending"|"review") is a workflow move within the unknown-class
//     pools: the file moves to that pool and keeps its DB label/source/skip.
//     See rulingPlan.
type triageVerdict struct {
	SHA256  string `json:"sha256"`
	Verdict string `json:"verdict,omitempty"`
	Ruling  string `json:"ruling,omitempty"`
	Source  string `json:"source,omitempty"`   // overrides the recorded label_source (e.g. "cyclotron:bad")
	OldPath string `json:"old_path,omitempty"` // exact catalog location; required by storage lifecycle clients
	// Identity says what the sample is ("RegScale compliance CLI") and
	// Description why it got this ruling ("shell commands come only from its
	// own config"), for readers to show ahead of the LLM's reading
	// (store.Describe). Optional, and Identity only with Description; recorded
	// once the ruling holds.
	Identity    string `json:"identity,omitempty"`
	Description string `json:"description,omitempty"`
}

// Promotion pool layout. hopper owns where a ruled sample lands; the client
// (promoter, or the demote-sighted backfill) sends only the abstract ruling.
// The subpath beneath the sample's source tree is preserved into the
// destination tree, so pending/foraged/npm/foo.tgz promotes to
// good/foraged-promote/npm/foo.tgz and bad/foraged/npm/foo.tgz demotes to
// sighted/foraged/npm/foo.tgz.
const (
	promoteGoodTree = "good/foraged-promote"
	promoteBadTree  = "bad/foraged-quarantine"
	sightedTree     = "sighted/foraged"
	// Reviewed pools have no discovery tree beneath them like sighted/foraged:
	// a sample lands here by operator judgement from anywhere in the pool, so
	// the root is the whole destination and the subpath rule below applies
	// unchanged.
	inconclusiveTree = inconclusivePool
	dualUseTree      = dualUsePool
)

// promoteSrcRoots are the trees a ruled sample may start from; the first
// matching prefix is stripped to preserve the subpath. The trailing slashes
// keep path components distinct, and keep bad/foraged/
// from shadowing bad/foraged-quarantine/.
//
// uploads/ is here because a scanner push is a discovery too — a fetched
// dependency is often the first time anyone has seen those bytes, so its
// producer component belongs to the source tree rather than to the subpath the
// destination preserves.
// The destination trees are roots too, because a ruling is not final: a sample
// promoted to good/foraged-promote/npm/foo.tgz and later demoted, or demoted to
// bad/foraged-quarantine and later acquitted, re-enters rulingPlan from its
// destination. Without them that round trip re-nested an already-preserved
// subpath under the previous ruling's tree. sightedTree needs no separate entry
// — it is also a discovery root, which is why round trips through the sighted
// pool never doubled up.
var promoteSrcRoots = []string{
	// All hot-pool layouts share one storage lifecycle root. Strip only that
	// root so an incoming/bad/foraged/... acquisition keeps its full suffix.
	uploadBucket + "/",
	pendingPool + "/foraged/",
	pendingPool + "/",
	reviewPool + "/",
	legacyUnknownPool + "/foraged/",
	sightedTree + "/",
	"bad/foraged/",
	legacyUnknownPool + "/scan/",
	legacyUnknownPool + "/prism/",
	legacyUnknownPool + "/forager/",
	legacyUnknownPool + "/uploads/", // legacy root: rows written before the per-producer trees
	uploadDirScan + "/",
	uploadDirPrism + "/",
	uploadDirForager + "/",
	promoteGoodTree + "/",
	promoteBadTree + "/",
	inconclusiveTree + "/",
	dualUseTree + "/",
	purgatoryPool + "/", // legacy source tree
}

// placement is a triage item's resolved destination: the new relative path and
// the label + label_source to record.
type placement struct {
	newRel string
	label  string
	source string
}

// rulingPlan resolves a promoter ruling to its placement: the destination path
// (subpath preserved beneath the ruling's tree) plus the label change to apply.
// "sighted" demotes a feed-claimed sample out of bad/ into the sighted pool,
// pending re-promotion by evidence. "pending", "review" and "broken" are
// path-only workflow moves inside label="unknown" storage. ok is false for an
// unrecognized ruling.
func rulingPlan(_ *hopper.Sample, oldRel, ruling string) (placement, bool) {
	sub := rulingSubpath(oldRel)
	switch hopper.CanonicalLabel(ruling) {
	case "good":
		return placement{newRel: filepath.Join(promoteGoodTree, sub), label: "good", source: "promoter"}, true
	case "bad":
		return placement{newRel: filepath.Join(promoteBadTree, sub), label: "bad", source: "promoter"}, true
	case "sighted":
		return placement{newRel: filepath.Join(sightedTree, sub), label: "sighted", source: "promoter"}, true
	case "inconclusive":
		return placement{newRel: filepath.Join(inconclusiveTree, sub), label: "inconclusive", source: "triage"}, true
	case "dual-use":
		return placement{newRel: filepath.Join(dualUseTree, sub), label: "dual-use", source: "triage"}, true
	case "unknown":
		// Takes a label off: the file returns to the pending pool, which
		// promoter walks, so a wrongly ruled sample is triaged again instead
		// of parked. The source is cleared — nobody has ruled on it now.
		return placement{newRel: filepath.Join(pendingPool, sub), label: "unknown"}, true
	case "pending":
		return workflowPlan(oldRel, pendingPool, false)
	case "review":
		return workflowPlan(oldRel, reviewPool, false)
	case "broken":
		return workflowPlan(oldRel, reviewPool, true)
	}
	return placement{}, false
}

// rulingSubpath resolves the part of oldRel to preserve beneath the ruling's
// destination tree. A promoteSrcRoots prefix is stripped whole, because those
// roots carry a discovery or shard component the destination tree replaces.
// Everything else keeps its whole path below the pool root.
//
// That fallback is not the same as the basename. The pools grow trees nobody
// enumerated above — the mislabeled-<label>/ buckets triagePlan itself writes,
// for one — and a basename both discards the provenance the subpath records
// and piles unrelated samples into the destination root. Reviewed pools use a
// bare pool root, so their destinations need the same suffix preservation.
// Only a single-component path has nothing left below its root to preserve.
func rulingSubpath(oldRel string) string {
	for _, root := range promoteSrcRoots {
		if rest, ok := strings.CutPrefix(oldRel, root); ok {
			if rest != "" {
				return rest
			}
			break
		}
	}
	if _, rest, ok := strings.Cut(oldRel, "/"); ok && rest != "" {
		return rest
	}
	return filepath.Base(oldRel)
}

// workflowPlan moves an unknown-class sample between workflow pools while
// preserving the source suffix below the workflow root. It deliberately has no
// producer-specific cases: review/foraged is just review/<suffix>.
//
// broken files the sample under review/broken/<suffix>: the review subtree for
// samples whose analysis repeatedly took the scanner down. It is part of the
// review queue, so a human sees it, and outside every tree promoter walks, so
// it is not re-sent to the scanner that died on it. The broken/ component is dropped
// before it is (re)applied, so re-filing never nests it and any other workflow
// move takes the sample back to its ordinary <pool>/<suffix>.
func workflowPlan(oldRel, dstRoot string, broken bool) (placement, bool) {
	newRel, err := hopper.RebasePoolPath(filepath.ToSlash(oldRel), dstRoot)
	if err != nil {
		return placement{}, false
	}
	suffix := strings.TrimPrefix(strings.TrimPrefix(newRel, dstRoot+"/"), brokenDir+"/")
	if suffix == "" {
		return placement{}, false
	}
	if broken {
		suffix = brokenDir + "/" + suffix
	}
	return placement{newRel: filepath.FromSlash(dstRoot + "/" + suffix)}, true
}

// brokenDir is the review/ subtree the "broken" ruling files samples under.
const brokenDir = "broken"

// triageRequest is the JSON body for POST /v1/triage/rulings.
type triageRequest struct {
	Verdicts []triageVerdict `json:"verdicts"`
	DryRun   bool            `json:"dry_run"`
}

// triageResult reports the outcome for one verdict. Status is one of:
// "moved" (relocated + relabeled), "plan" (dry-run, would move),
// "noop" (already in the corrected pool), "not_found" (unknown sha, or a
// workflow ruling for a file with no path to move), "absent" (the DB row is
// real but its bytes are not on this host — a partial mirror; the verdict is
// deferred, re-submit once the full corpus is attached), or "error".
//
// An archive member, or any other file with no path of its own, has nothing
// to relocate: a ruling that carries a label is "moved" (or "plan") with no
// paths, and changes the label alone. See relabelInPlace.
type triageResult struct {
	SHA256        string `json:"sha256"`
	Status        string `json:"status"`
	OldPath       string `json:"old_path,omitempty"`
	NewPath       string `json:"new_path,omitempty"`
	Error         string `json:"error,omitempty"`
	BytesFreed    int64  `json:"bytes_freed,omitempty"`
	SourceRemoved bool   `json:"source_removed,omitempty"`
}

// triageResponse is the JSON body returned by POST /v1/triage/rulings.
type triageResponse struct {
	Results []triageResult `json:"results"`
	Moved   int            `json:"moved"`
	Noop    int            `json:"noop"`
	Absent  int            `json:"absent"` // rows whose bytes are not on this host (deferred)
	Failed  int            `json:"failed"`
}

// handleTriage applies a batch of corrected verdicts. The cross-site CSRF
// guard rejects browser form posts. The heavy lifting — disk move + DB flip —
// is in relocateTriaged.
func (s *apiServer) handleTriage(w http.ResponseWriter, r *http.Request) {
	if err := checkBrowserCSRF(r); err != nil {
		v1Error(w, http.StatusForbidden, "cross_site", err.Error())
		return
	}
	if !s.ready.Load() || s.results == nil || s.dataRoot == "" {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}

	var req triageRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20)) // verdicts are tiny; 4 MiB is plenty
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		v1Error(w, http.StatusBadRequest, "invalid_body", "The body is not a ruling request: "+err.Error())
		return
	}
	if len(req.Verdicts) == 0 {
		v1Error(w, http.StatusBadRequest, "no_verdicts", "The request holds no verdicts.")
		return
	}
	if len(req.Verdicts) > maxTriageVerdicts {
		v1Error(w, http.StatusRequestEntityTooLarge, "too_many_verdicts",
			fmt.Sprintf("At most %d verdicts per request.", maxTriageVerdicts), "max", maxTriageVerdicts)
		return
	}

	resp := triageResponse{Results: make([]triageResult, 0, len(req.Verdicts))}
	for _, v := range req.Verdicts {
		res := s.applyRuling(r.Context(), v, req.DryRun)
		switch res.Status {
		case "moved", "plan":
			resp.Moved++
		case "noop":
			resp.Noop++
		case "absent":
			resp.Absent++
		default:
			resp.Failed++
		}
		resp.Results = append(resp.Results, res)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp) //nolint:errcheck,errchkjson // best-effort response
}

// applyRuling applies one ruling, then records the description it carries.
// The description is recorded after the ruling so that it is tied to the
// label the ruling left. A ruling with nothing left to change ("noop") still
// records it, so repeating a ruling adds or corrects its description, and a
// description that cannot be recorded fails the result, so the caller repeats
// it. One that could never be recorded is refused before anything moves.
func (s *apiServer) applyRuling(ctx context.Context, v triageVerdict, dryRun bool) triageResult {
	v.Identity, v.Description = strings.TrimSpace(v.Identity), strings.TrimSpace(v.Description)
	if msg := describable(v.Identity, v.Description); msg != "" {
		return triageResult{SHA256: v.SHA256, Status: "error", Error: msg}
	}
	res := s.relocateTriaged(ctx, v, dryRun)
	if v.Description == "" || dryRun || (res.Status != "moved" && res.Status != "noop") {
		return res
	}
	if err := s.results.Describe(ctx, digestOf(res.SHA256), v.Identity, v.Description); err != nil {
		res.Status, res.Error = "error", "record description: "+err.Error()
	}
	return res
}

// describable says why a ruling's identity and description could not be
// recorded, "" when they can (or when there are none).
func describable(identity, description string) string {
	for _, text := range []string{identity, description} {
		if len(text) > store.MaxDescription || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			return fmt.Sprintf("identity and description must be UTF-8 text of at most %d bytes", store.MaxDescription)
		}
	}
	if identity != "" && description == "" {
		return "an identity needs a description: say why the sample got this ruling"
	}
	return ""
}

// relocateTriaged resolves one exact catalog location, then delegates the
// durable filesystem and catalog transition to hopper.MoveLocation, recorded
// in s.catalog().
func (s *apiServer) relocateTriaged(ctx context.Context, verdict triageVerdict, dryRun bool) triageResult {
	verdict.Ruling = hopper.CanonicalLabel(verdict.Ruling)
	res := triageResult{SHA256: verdict.SHA256}
	sha := strings.ToLower(strings.TrimSpace(verdict.SHA256))
	if !validSHA256(sha) {
		res.Status, res.Error = "error", "invalid sha256"
		return res
	}
	res.SHA256 = sha
	if (verdict.Verdict == "") == (verdict.Ruling == "") {
		res.Status, res.Error = "error", `exactly one of "verdict" or "ruling" must be set`
		return res
	}

	samp, err := s.triageSample(ctx, sha)
	if errors.Is(err, hopper.ErrNotFound) {
		res.Status = "not_found"
		return res
	}
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		return res
	}
	// A member's only path is inside its archive ("pkg.zip!!inner", or none at
	// all in the verdict schema), and moving the archive is not what a ruling
	// on the member asks for.
	if verdict.OldPath == "" && (samp.Path == "" || hopper.ArchivePathOf(samp.Path) != "") {
		return s.relabelInPlace(ctx, samp, verdict, dryRun, res)
	}

	oldRel := verdict.OldPath
	if oldRel == "" {
		oldRel = relativeSamplePath(s.dataRoot, samp.Path)
	}
	res.OldPath = oldRel

	confirms := confirmsPoolLabel(samp, verdict)

	// Stateless clients omit old_path and can use the terminal label/tree as
	// their idempotency key. Exact-location clients retain the old row until
	// source cleanup, so they must proceed through MoveLocation on retries.
	if verdict.OldPath == "" && !confirms && alreadyRuled(samp.Label, oldRel, verdict) {
		res.Status = "noop"
		return res
	}

	plan, err := s.triagePlan(samp, oldRel, verdict)
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		return res
	}
	res.NewPath = plan.newRel
	if oldRel == plan.newRel && (plan.label == "" || plan.label == samp.Label) && !confirms {
		res.Status = "noop"
		return res
	}

	oldAbs, err := s.resolveDataPath(oldRel)
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		return res
	}
	newRel, err := s.disambiguateDest(plan.newRel, sha, oldAbs)
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		return res
	}
	plan.newRel, res.NewPath = newRel, newRel
	newAbs, err := s.resolveDataPath(plan.newRel)
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		return res
	}

	if verdict.OldPath != "" {
		// Two exact path probes, not the sha's whole location list: this asks
		// only whether either end of the move is catalogued, and a sha that is
		// duplicated across millions of paths must not make that question
		// proportional to its fan-out. See TopLevelLocationsRecorded.
		oldRecorded, newRecorded, err := s.catalog().TopLevelLocationsRecorded(ctx, sha, oldRel, plan.newRel)
		if err != nil {
			res.Status, res.Error = "error", "lookup locations: "+err.Error()
			return res
		}
		if !oldRecorded && !newRecorded {
			res.Status, res.Error = "not_found", "exact source location is not recorded"
			return res
		}
	}

	oldExists, err := pathExists(oldAbs)
	if err != nil {
		res.Status, res.Error = "error", "stat source: "+err.Error()
		return res
	}
	newExists, err := pathExists(newAbs)
	if err != nil {
		res.Status, res.Error = "error", "stat destination: "+err.Error()
		return res
	}
	if !oldExists && !newExists {
		if !dryRun && verdict.OldPath == "" {
			if recovered := s.recoverAbsent(ctx, sha); recovered != "" {
				res.Status, res.Error = "error", recovered
				return res
			}
		}
		res.Status, res.Error = "absent", "bytes not on this host; re-submit once the full corpus is attached"
		return res
	}

	if dryRun {
		if !oldExists && newExists {
			res.Status = "noop"
		} else {
			res.Status = "plan"
		}
		return res
	}

	// A decision supersedes any filesystem marker at the old location. Removing
	// it before prepare prevents a crash from leaving contradictory metadata
	// beside the retained source location.
	removeMarkers(oldAbs)
	var relabel *hopper.LocationRelabel
	// A ruling that agrees with the label the sample already carries is a
	// relocation, not a reclassification. Rewriting label_source anyway would
	// overwrite the attribution of whoever actually made the call: a sample
	// cyclotron judged would come back reading "promoter" purely because
	// something moved its bytes off a full disk.
	if plan.label != "" && (plan.label != samp.Label || confirms) {
		relabel = &hopper.LocationRelabel{Label: plan.label, Source: plan.source}
	}
	result, err := hopper.MoveLocation(ctx, s.catalog(), hopper.MoveLocationOptions{
		DataRoot: s.dataRoot,
		SHA256:   sha,
		OldPath:  oldRel,
		NewPath:  plan.newRel,
		Relabel:  relabel,
	})
	if err != nil {
		res.Status, res.Error = "error", "move location: "+err.Error()
		return res
	}
	if !result.Relocated {
		res.Status, res.Error = "error", "move location did not record destination"
		return res
	}
	// The destination holds the bytes catalogued under sha, and the catalog
	// now records it there. Most moves cross datasets and so make a new inode,
	// which the walk would otherwise classify and hash: two full reads of a
	// file whose answer is already known.
	if s.hashes != nil {
		if info, err := os.Lstat(newAbs); err == nil && info.Mode().IsRegular() {
			s.hashes.store(ctx, fileKey(info), sha, true)
		}
	}
	res.BytesFreed = result.BytesFreed
	res.SourceRemoved = result.SourceRemoved
	res.Status = "moved"
	return res
}

// recoverAbsent looks for a file whose newest path is gone at every path the
// store records for it, forgetting each it is not at (see openStorePaths), so
// a stale path is not offered on every sweep. It returns the error to report
// when the bytes turned up elsewhere, "" when they did not.
func (s *apiServer) recoverAbsent(ctx context.Context, sha string) string {
	l, err := s.results.LabelOf(ctx, digestOf(sha))
	if err != nil {
		return ""
	}
	f, err := s.openStorePaths(ctx, sha, l.Paths)
	if err != nil {
		return ""
	}
	if err := f.f.Close(); err != nil {
		return "close recovered file: " + err.Error()
	}
	return "another location recovered; retry ruling"
}

// confirmsPoolLabel reports whether verdict is an operator's verdict that
// agrees with a label a pool set (harvest, forager, a feed). That is still a
// review: it is recorded in place, so lookups serve the label as reviewed
// (store.Reviewed), rather than dropped as a no-op that leaves the pool's
// word standing.
func confirmsPoolLabel(samp *hopper.Sample, verdict triageVerdict) bool {
	return verdict.Verdict != "" && samp.Label == verdict.Verdict && !store.Reviewed(samp.LabelSource)
}

// relabelInPlace applies a ruling to a file with no path of its own: an
// archive member read out of its holder, or a row recorded without a
// location. Nothing is relocated, so a ruling that carries a label changes
// the catalog alone and reports "moved" ("plan" on a dry run) with no paths,
// which every client reads as applied. A workflow ruling only moves a file
// between pools, so it has nothing to do here and stays not_found.
func (s *apiServer) relabelInPlace(ctx context.Context, samp *hopper.Sample, verdict triageVerdict, dryRun bool, res triageResult) triageResult {
	if workflowRuling(verdict.Ruling) {
		res.Status, res.Error = "not_found", "sample has no on-disk path"
		return res
	}
	// Only the plan's label and source apply: its path is for a file on disk.
	plan, err := s.triagePlan(samp, "", verdict)
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		return res
	}
	if plan.label == samp.Label && !confirmsPoolLabel(samp, verdict) {
		res.Status = "noop"
		return res
	}
	if dryRun {
		res.Status = "plan"
		return res
	}
	ok, err := s.setLabel(ctx, res.SHA256, hopper.LocationRelabel{Label: plan.label, Source: plan.source})
	switch {
	case err != nil:
		res.Status, res.Error = "error", "relabel: "+err.Error()
	case !ok:
		res.Status = "not_found"
	default:
		res.Status = "moved"
	}
	return res
}

// workflowRuling reports whether ruling only moves a file between the
// unknown-class pools, leaving its label alone.
func workflowRuling(ruling string) bool {
	return ruling == "pending" || ruling == "review" || ruling == "broken"
}

// alreadyRuled reports whether a sample labelled label at oldRel already
// carries what verdict asks for: the label, and for the rulings whose pools
// are trees of their own, a place in that tree.
func alreadyRuled(label, oldRel string, verdict triageVerdict) bool {
	switch {
	case verdict.Verdict != "":
		return label == verdict.Verdict
	case verdict.Ruling == "good", verdict.Ruling == "bad":
		return label == verdict.Ruling
	case verdict.Ruling == "sighted":
		return label == "sighted" && strings.HasPrefix(oldRel, sightedTree+"/")
	case verdict.Ruling == "inconclusive":
		return label == "inconclusive" && strings.HasPrefix(oldRel, inconclusiveTree+"/")
	case verdict.Ruling == "dual-use":
		return label == "dual-use" && strings.HasPrefix(oldRel, dualUseTree+"/")
	case verdict.Ruling == "unknown":
		return label == "unknown" && strings.HasPrefix(oldRel, pendingPool+"/")
	}
	return false
}

// disambiguateDest finalizes a destination against what is already on disk.
// Every pool, including pending and review, may already contain a different
// package build with the same human-readable path. Preserve both by suffixing
// the basename with a deterministic SHA prefix, independently of whether the
// move also changes the sample's classification.
//
// An occupant is told apart from the source at oldAbs by metadata where it
// can be: the same inode is this sample, a different size is another one. Only
// a separate file of the same size, or an occupant with no source left to
// compare against, is hashed.
func (s *apiServer) disambiguateDest(newRel, sha, oldAbs string) (string, error) {
	// Reserve space for both the digest qualifier and provenance suffix.
	// Existing forager files can have basenames too long to append a sidecar.
	dir, base := filepath.Split(newRel)
	const maxBase = 255 - len(hopper.ProvenanceSidecarSuffix) - 26
	if len(base) > maxBase {
		ext := filepath.Ext(base)
		if len(ext) > 16 {
			ext = ""
		}
		cut := maxBase - len(ext)
		for cut > 0 && !utf8.RuneStart(base[cut]) {
			cut--
		}
		newRel = filepath.Join(dir, base[:cut]+"."+sha[:12]+ext)
	}
	newAbs, err := s.resolveDataPath(newRel)
	if err != nil {
		return "", err
	}
	occupant, err := os.Stat(newAbs)
	if errors.Is(err, os.ErrNotExist) {
		return newRel, nil
	}
	if err != nil {
		return "", fmt.Errorf("stat destination: %w", err)
	}
	if src, err := os.Stat(oldAbs); err == nil {
		if os.SameFile(src, occupant) {
			return newRel, nil
		}
		if src.Size() != occupant.Size() {
			return shaSuffixedRel(newRel, sha), nil
		}
	}
	same, err := fileMatchesSHA256(newAbs, sha)
	if err != nil {
		return "", fmt.Errorf("hash destination: %w", err)
	}
	if same {
		return newRel, nil
	}
	return shaSuffixedRel(newRel, sha), nil
}

// triagePlan resolves a triage item to its destination path, target label, and
// label_source. A Ruling uses promoter's pool-tree placement (subpath
// preserved); a Verdict uses the operator mislabeled-bucket placement.
func (*apiServer) triagePlan(samp *hopper.Sample, oldRel string, v triageVerdict) (placement, error) {
	if v.Ruling != "" {
		plan, ok := rulingPlan(samp, oldRel, v.Ruling)
		if !ok {
			return placement{}, errors.New(`ruling must be "good", "bad", "sighted", "inconclusive", ` +
				`"dual-use", "unknown", "pending", "review", or "broken" ("purgatory" aliases "inconclusive")`)
		}
		if workflowRuling(v.Ruling) && samp.Label != "unknown" {
			return placement{}, errors.New(`workflow ruling requires label "unknown"`)
		}
		// A client-supplied source attributes the relabel to its author (e.g.
		// "cyclotron:bad", "sighted-backfill") instead of the default "promoter".
		if v.Source != "" {
			plan.source = v.Source
		}
		return plan, nil
	}

	switch v.Verdict {
	case "good", "bad":
	default:
		return placement{}, errors.New(`verdict must be "good" or "bad"`)
	}
	// A verdict that agrees with the label is not a rescue from a wrong one:
	// the file stays where it is, and only the attribution becomes triage's.
	if v.Verdict == samp.Label {
		return placement{newRel: oldRel, label: v.Verdict, source: "triage"}, nil
	}
	// Bucket records the wrong label the file is being rescued from, so a
	// good→bad correction lands in bad/mislabeled-good and bad→good in
	// good/mislabeled-bad, and a purgatory row in mislabeled-inconclusive.
	wrong := cmp.Or(hopper.CanonicalLabel(samp.Label), "unknown")
	newRel := filepath.Join(v.Verdict, "mislabeled-"+wrong, filepath.Base(oldRel))
	return placement{newRel: newRel, label: v.Verdict, source: "triage"}, nil
}

// shaSuffixedRel disambiguates rel's basename with the sample's sha prefix:
// dir/foo.tgz → dir/foo.<sha12>.tgz. Lets same-named, different-content
// samples coexist while staying human-attributable.
func shaSuffixedRel(rel, sha string) string {
	dir, base := filepath.Split(rel)
	ext := filepath.Ext(base)
	return filepath.Join(dir, strings.TrimSuffix(base, ext)+"."+sha[:12]+ext)
}

// fileMatchesSHA256 reports whether path's content hashes to sha
// (lowercase hex).
func fileMatchesSHA256(path, sha string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close() //nolint:errcheck // read-only handle
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == sha, nil
}

// pathExists reports whether path exists, distinguishing a real stat error
// (e.g. permission denied) from a clean "not there".
func pathExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// removeMarkers deletes the ._<base>.BENIGN / ._<base>.BAD sibling markers of
// a file, best effort. A triage verdict is recorded in the database, so any
// on-disk marker is now redundant and a stale one would contradict the move.
func removeMarkers(samplePath string) {
	dir := filepath.Dir(samplePath)
	base := filepath.Base(samplePath)
	for _, suffix := range []string{markerBenign, markerBad} {
		p := filepath.Join(dir, markerPrefix+base+suffix)

		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("remove stale marker failed", "path", p, "error", err)
		}
	}
}

// writeTriageResult prints one ruling's outcome, for the mv and post-triage
// clients.
func writeTriageResult(r triageResult) {
	switch {
	case r.Status != "moved" && r.Status != "plan":
		writeStdoutf("  %-9s %s  %s\n", r.Status, r.SHA256, r.Error)
	case r.OldPath == "":
		writeStdoutf("  %-9s %s  label only: no path on disk\n", r.Status, r.SHA256)
	default:
		writeStdoutf("  %-9s %s  %s -> %s\n", r.Status, r.SHA256, r.OldPath, r.NewPath)
	}
}

// Client: `hopper post-triage`.
func cmdPostTriage(ctx context.Context) error {
	f := flag.NewFlagSet("post-triage", flag.ExitOnError)
	baseURL := f.String("url", "http://hopper-api:8081/", "hopper master API base URL") //nolint:revive // unsecure-url-scheme: internal cluster HTTP
	var misplacedGood, misplacedBad stringListFlag
	f.Var(&misplacedGood, "misplaced-good",
		"dir of files re-classified benign (was bad); repeatable or comma-separated")
	f.Var(&misplacedBad, "misplaced-bad",
		"dir of files re-classified hostile (was good); repeatable or comma-separated")
	noUpload := f.Bool("no-upload", false, "skip pushing fresh analysis (default: scan fs --hopper each misplaced dir first)")
	scanBin := f.String("scan", "atomscan", "path to the scan (atomscan) binary used for --upload")
	dryRun := f.Bool("dry-run", false, "ask the master to report the planned moves without touching anything")
	parseFlags(f, os.Args[2:])

	// Default to the skill-produced dirs ONLY when the operator named neither
	// side AND gave no positional dirs. The moment they point at a specific
	// dir — misplaced (flip these) or positional (rescan-only these) — we act
	// on exactly what they listed: naming a good dir must not silently sweep a
	// bad dir, and a plain `post-triage <dir>` rescan must not flip anything.
	if len(misplacedGood) == 0 && len(misplacedBad) == 0 && len(f.Args()) == 0 {
		misplacedGood = stringListFlag{defaultMisplacedGood}
		misplacedBad = stringListFlag{defaultMisplacedBad}
	}

	// 1. Push corrected analysis up the existing /v1/work/result path first, so the
	//    fresh verdicts are stored before the labels flip. Remote-native: scan
	//    already talks to the master over HTTP.
	//
	//    The misplaced dirs are scanned unconditionally: they hold exactly the
	//    samples whose label is about to flip, so their stored analysis is the
	//    stale data this whole step exists to refresh. /xtriage-* relocated them
	//    out of the triage dir, so scanning only the positional dirs would skip
	//    them. Positional args add any extra directories to re-scan.
	scanDirs := dedupExistingDirs(slices.Concat(misplacedGood, misplacedBad, f.Args()))
	switch {
	case *noUpload:
		// operator opted out
	case *dryRun:
		// A dry run must not mutate the master; the scan upload renews stored
		// results, so skip it and only preview the moves below.
		slog.Info("dry-run: skipping scan upload", "dirs", scanDirs)
	default:
		if len(scanDirs) == 0 {
			slog.Warn("nothing to re-scan: no misplaced dirs and no positional dirs exist")
		}
		sidecars := len(scanDirs) > 0 && scanSupportsSidecars(ctx, *scanBin)
		for _, dir := range scanDirs {
			if err := runScanUpload(ctx, *scanBin, *baseURL, dir, sidecars); err != nil {
				return fmt.Errorf("scan upload %s: %w", dir, err)
			}
		}
	}

	// 2. Collect verdicts from the selected misplaced directories.
	var verdicts []triageVerdict
	for _, dir := range misplacedGood {
		v, err := collectVerdicts(dir, "good")
		if err != nil {
			return err
		}
		verdicts = append(verdicts, v...)
	}
	goodCount := len(verdicts)
	for _, dir := range misplacedBad {
		v, err := collectVerdicts(dir, "bad")
		if err != nil {
			return err
		}
		verdicts = append(verdicts, v...)
	}
	bad := verdicts[goodCount:]
	if len(verdicts) == 0 {
		if len(misplacedGood) == 0 && len(misplacedBad) == 0 {
			writeStdoutf("rescan-only: uploaded fresh analysis, no labels to flip\n")
		} else {
			writeStdoutf("no misplaced files found in %v or %v\n",
				[]string(misplacedGood), []string(misplacedBad))
		}
		return nil
	}
	writeStdoutf("collected %d verdict(s): %d good, %d bad\n",
		len(verdicts), len(verdicts)-len(bad), len(bad))

	// 3. POST to the master, which performs the move + label flip on its disk.
	resp, err := postTriage(ctx, *baseURL, triageRequest{Verdicts: verdicts, DryRun: *dryRun})
	if err != nil {
		return err
	}

	for _, r := range resp.Results {
		writeTriageResult(r)
	}
	verb := "moved"
	if *dryRun {
		verb = "planned"
	}
	writeStdoutf("\nSummary: %d %s, %d noop, %d failed\n", resp.Moved, verb, resp.Noop, resp.Failed)
	if resp.Failed > 0 {
		return fmt.Errorf("post-triage: %d verdict(s) failed", resp.Failed)
	}
	return nil
}

// dedupExistingDirs returns the input dirs that exist and are directories,
// in order, with duplicates (by cleaned path) removed. Non-existent entries
// are dropped silently so an operator who only sorted one direction — or who
// passes no extra positional dirs — gets a clean run.
func dedupExistingDirs(dirs []string) []string {
	seen := make(map[string]struct{}, len(dirs))
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		clean := filepath.Clean(d)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		if info, err := os.Stat(clean); err == nil && info.IsDir() {
			out = append(out, clean)
		}
	}
	return out
}

// scanSidecarFlag keeps the forager capture records in a sample tree (a
// ProvenanceSidecarSuffix file beside each sample) from being uploaded as
// samples of their own: under it, scan still analyzes each record but files it
// on hopper only when hostile. Builds that predate the flag skip such records
// outright and refuse an unknown flag, so it is passed only to a scan that
// lists it.
const scanSidecarFlag = "--enable-sidecar"

// runScanUpload shells out to `scan fs --hopper <url> [--enable-sidecar] <dir>`,
// streaming its output through. `fs` is the filesystem-scan subcommand;
// --hopper (alias --upload) renews each result on the master by POSTing to
// <url>/v1/work/result.
func runScanUpload(ctx context.Context, scanBin, baseURL, dir string, sidecars bool) error {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("not a directory: %s", dir)
	}
	args := scanUploadArgs(baseURL, dir, sidecars)
	writeStdoutf("scan %s\n", strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, scanBin, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// scanUploadArgs is the argument list for re-scanning dir onto baseURL, with
// sidecar handling when the scan supports it.
func scanUploadArgs(baseURL, dir string, sidecars bool) []string {
	args := []string{"fs", "--hopper", baseURL}
	if sidecars {
		args = append(args, scanSidecarFlag)
	}
	return append(args, dir)
}

// scanSupportsSidecars reports whether scanBin's path scan lists
// scanSidecarFlag in its help. A scan that cannot be asked is treated as an
// older build without it.
func scanSupportsSidecars(ctx context.Context, scanBin string) bool {
	out, err := exec.CommandContext(ctx, scanBin, "fs", "--help").Output()
	if err != nil {
		slog.Warn("could not read scan's flags; assuming an older build", "scan", scanBin, "flag", scanSidecarFlag, "error", err)
		return false
	}
	supported := bytes.Contains(out, []byte(scanSidecarFlag))
	slog.Info("scan flag support", "scan", scanBin, "flag", scanSidecarFlag, "supported", supported)
	return supported
}

// collectVerdicts hashes every regular, non-marker file directly under dir
// (recursively) and tags it with verdict. A missing dir is not an error — it
// just contributes nothing, so an operator who only sorted one direction can
// run post-triage unchanged.
func collectVerdicts(dir, verdict string) ([]triageVerdict, error) {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var out []triageVerdict
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") || isMarkerFile(name) || isForagerSidecar(name) {
			return nil
		}
		sum, err := hashFileSHA256(path)
		if err != nil {
			return fmt.Errorf("hash %s: %w", path, err)
		}
		out = append(out, triageVerdict{SHA256: sum, Verdict: verdict})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer closeFileBestEffort(path, f)
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func postTriage(ctx context.Context, baseURL string, req triageRequest) (*triageResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	url := strings.TrimRight(baseURL, "/") + "/v1/triage/rulings"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	// Marks the request as a non-browser client for the CSRF guard.
	httpReq.Header.Set("Sec-Fetch-Site", "same-origin")
	// /v1/triage/rulings requires a bearer token on a master deployed with
	// --token-file, loopback callers included.
	authorizeRequest(httpReq)
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort close
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10)) //nolint:errcheck // diagnostic only
		return nil, fmt.Errorf("/v1/triage/rulings: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var out triageResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &out, nil
}
