package main

// mv relabels one sample by SHA-256, and says what it is.
//
// post-triage is the batch form of this: it walks the directories an
// /xtriage-* run sorted, hashes every file, and flips them all. mv is for the
// one sample an operator has looked at: it takes its identifier directly and
// sends the same request to the same endpoint. The master does the work: POST
// /v1/triage/rulings moves the on-disk artifact into its corrected pool bucket
// and flips the DB label in one operation, which is why "mv" is the honest
// name — a relabel here is a move, and a move is a relabel. Nothing is copied
// over the wire.
//
// -description records what the operator found the sample to be. Readers
// (prism) show it ahead of the LLM's reading while the sample keeps the label
// it was given here. It is required for every target that says what the
// sample is; "unknown", "pending" and "review" only send a sample back to be
// looked at again and say nothing, so for them it is optional. Repeating an mv with a new
// description replaces the old one.
//
// An archive member has no file of its own to move: the master changes its
// label where it stands, and leaves the archive, and the archive's label,
// alone.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/atomdrift-project/hopper"
)

// mvTargets maps the -target value to the field of triageVerdict that carries
// it. The two flows differ in where the sample lands, not just in spelling:
//
//   - verdict ("good"/"bad") is the operator correction — the file moves to
//     <target>/mislabeled-<old-label>/<basename> so the bucket records what it
//     was rescued from, and the label flips with source "triage".
//   - ruling ("sighted"/"inconclusive"/"dual-use"/"pending"/"review"/"broken") is the classification
//     flow — the file moves into that pool's tree with its source subpath
//     preserved. Reviewed inconclusive and dual-use samples must not train either
//     way. "pending", "review" and "broken" are path-only workflow moves and
//     the master rejects them for anything not currently labeled "unknown";
//     "broken" files the sample under review/broken/. "unknown" takes the
//     label off any sample and returns its file to pending/, where promoter
//     triages it again.
//
// Correcting a mislabeled sample is the first flow, which is why -target=good
// and -target=bad send a verdict rather than the identically-spelled ruling.
var mvTargets = map[string]string{
	"good":         "verdict",
	"bad":          "verdict",
	"sighted":      "ruling",
	"purgatory":    "ruling",
	"inconclusive": "ruling",
	"dual-use":     "ruling",
	"unknown":      "ruling",
	"pending":      "ruling",
	"review":       "ruling",
	"broken":       "ruling",
}

func mvTargetNames() string {
	return "good, bad, sighted, inconclusive, dual-use, unknown, pending, review, broken (purgatory is an alias for inconclusive)"
}

// mvParking are the targets that only park a sample for later, and so need
// no description.
var mvParking = map[string]bool{"unknown": true, "pending": true, "review": true}

func cmdMv(ctx context.Context) error {
	f := flag.NewFlagSet("mv", flag.ExitOnError)
	baseURL := f.String("url", "http://hopper-api:8081/", "hopper master API base URL") //nolint:revive // unsecure-url-scheme: internal cluster HTTP
	target := f.String("target", "", "corrected label: "+mvTargetNames())
	identity := f.String("identity", "", `what the sample is, e.g. "RegScale compliance CLI" (optional)`)
	description := f.String("description", "",
		"why the sample gets this ruling, shown ahead of the LLM's reading (required unless -target is unknown, pending or review)")
	source := f.String("source", "", "override the recorded label_source (default: triage/promoter)")
	dryRun := f.Bool("dry-run", false, "ask the master to report the planned move without touching anything")
	parseFlags(f, os.Args[2:])

	name := strings.ToLower(strings.TrimSpace(*target))
	kind, ok := mvTargets[name]
	if !ok {
		if *target == "" {
			return errors.New("mv: -target is required (" + mvTargetNames() + ")")
		}
		return fmt.Errorf("mv: unknown -target %q (want one of: %s)", *target, mvTargetNames())
	}
	label := hopper.CanonicalLabel(name)

	if f.NArg() != 1 {
		return fmt.Errorf("mv: want exactly one SHA-256, got %d argument(s)", f.NArg())
	}
	sha := strings.ToLower(strings.TrimSpace(f.Arg(0)))
	if !validSHA256(sha) {
		return fmt.Errorf("mv: %q is not a SHA-256", f.Arg(0))
	}

	ident, desc := strings.TrimSpace(*identity), strings.TrimSpace(*description)
	if desc == "" && !mvParking[label] {
		return fmt.Errorf("mv: -description is required for -target %s: say why the sample gets it", label)
	}
	if msg := describable(ident, desc); msg != "" {
		return errors.New("mv: " + msg)
	}

	v := triageVerdict{SHA256: sha, Source: *source, Identity: ident, Description: desc}
	if kind == "verdict" {
		v.Verdict = label
	} else {
		v.Ruling = label
	}

	resp, err := postTriage(ctx, *baseURL, triageRequest{Verdicts: []triageVerdict{v}, DryRun: *dryRun})
	if err != nil {
		return err
	}
	for _, r := range resp.Results {
		writeTriageResult(r)
	}
	if len(resp.Results) != 1 {
		return fmt.Errorf("mv: the master answered %d results for one sample", len(resp.Results))
	}
	switch st := resp.Results[0].Status; st {
	case "moved", "plan", "noop":
		return nil
	default:
		return fmt.Errorf("mv: %s to %s: %s", sha, label, st)
	}
}
