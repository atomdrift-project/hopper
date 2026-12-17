package main

// demote-unsighted takes the bad label off package releases that nothing in
// the ledger accuses.
//
// Until promoter's fix of 2026-12-11 it counted every malicious claim filed
// under a package's version-less purl_base as evidence against each release of
// that package. Two feeds naming @nx/devkit 20.9.0 and 21.5.0 were therefore two
// families against 17.2.8, and a clean release went to the bad pool. This
// command finds the releases that bug convicted: bad-labelled releases in the
// given ecosystems whose package carries malicious claims, every one of them
// naming other exact releases, and that no claim convicts under hopper's own
// rule (hopper.AssessRelease: the claim names the file, names this release, or
// says every release). It takes their label off (-target=unknown, the
// default), returning them to pending/ so promoter triages them again.
//
// Two kinds of release are left alone. One whose package no feed accuses was
// convicted on other evidence (a hostile scan, a pulled package), which the
// bug did not touch. One whose package also carries a range or an unscoped
// claim may be inside it: hopper will not resolve a range, and neither does
// this.
//
// The default is a look: it lists what it would move and moves nothing.
// -apply sends the moves through the master, as mv does.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// unsightedSample is one bad-labelled release no claim convicts.
type unsightedSample struct {
	SHA256      string
	Name        string // version-less purl, as names spells it
	Version     string
	LabelSource string
	ID          int64
}

func cmdDemoteUnsighted(ctx context.Context) error {
	f := flag.NewFlagSet("demote-unsighted", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	baseURL := f.String("url", "http://hopper-api:8081/", "hopper master API base URL") //nolint:revive // unsecure-url-scheme: internal cluster HTTP
	ecosystems := f.String("ecosystems", "", "comma-separated purl types to walk, e.g. npm,pypi (required)")
	sources := f.String("source", "promoter", "comma-separated label_source values to consider; empty for every source")
	target := f.String("target", "unknown", "where the misconvicted releases go: unknown (back to pending/ for triage), "+
		"inconclusive, sighted or good")
	types := f.String("types", strings.Join(packageFileTypes, ","), "comma-separated file types to read; the walk uses the labelled-route index, "+
		"which a name filter alone cannot")
	apply := f.Bool("apply", false, "move the samples; default is a read-only look")
	parseFlags(f, os.Args[2:])

	ecos := splitList(*ecosystems)
	if len(ecos) == 0 {
		return errors.New("demote-unsighted: -ecosystems is required (e.g. npm,pypi)")
	}
	switch *target {
	case "unknown", "inconclusive", "sighted", "good":
	default:
		return fmt.Errorf("demote-unsighted: -target %q: want unknown, inconclusive, sighted or good", *target)
	}
	fileTypes := splitList(*types)
	if len(fileTypes) == 0 {
		return errors.New("demote-unsighted: -types is empty")
	}

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		return err
	}
	defer pool.Close()

	found, err := findUnsighted(ctx, pool, st, ecos, splitList(*sources), fileTypes)
	if err != nil {
		return err
	}
	for _, s := range found {
		writeStdoutf("%s  %s@%s  %s\n", s.SHA256, s.Name, s.Version, s.LabelSource)
	}
	writeStdoutf("\n%d bad release(s) in %s convicted only by claims about other releases\n", len(found), strings.Join(ecos, ","))
	if !*apply || len(found) == 0 {
		return nil
	}

	verdicts := make([]triageVerdict, 0, len(found))
	for _, s := range found {
		v := triageVerdict{SHA256: s.SHA256}
		if *target != "unknown" {
			v.Source = "demote-unsighted"
		}
		if *target == "good" {
			v.Verdict = "good"
		} else {
			v.Ruling = *target
		}
		verdicts = append(verdicts, v)
	}
	var moved, noop, absent, failed int
	for chunk := range chunkVerdicts(verdicts, maxTriageVerdicts) {
		resp, err := postTriage(ctx, *baseURL, triageRequest{Verdicts: chunk})
		if err != nil {
			return err
		}
		for _, r := range resp.Results {
			writeTriageResult(r)
		}
		moved += resp.Moved
		noop += resp.Noop
		absent += resp.Absent
		failed += resp.Failed
	}
	writeStdoutf("\nSummary: %d moved to %s, %d noop, %d absent, %d failed\n", moved, *target, noop, absent, failed)
	if failed > 0 {
		return fmt.Errorf("demote-unsighted: %d sample(s) failed", failed)
	}
	return nil
}

// packageFileTypes are the file types package releases are stored as.
var packageFileTypes = []string{"npm", "whl", "python_sdist", "gz", "tar.gz", "tgz", "zip", "conda", "egg"}

// findUnsighted reads the bad-labelled releases of the given purl types and
// file types, and keeps those the bug convicted (see misconvicted).
//
// The read goes through file_type, which the labelled-route index covers; a
// filter on the package name alone walks every release of every package.
//
// The ledger is read one release at a time. store.Sightings caps the rows of
// one read, and a batch of releases from popular packages can pass that cap;
// a truncated read would look like an absent accusation and demote a release
// somebody did name.
func findUnsighted(ctx context.Context, pool *pgxpool.Pool, st *store.Store, ecosystems, sources, fileTypes []string) ([]unsightedSample, error) {
	prefixes := make([]string, len(ecosystems))
	for i, e := range ecosystems {
		prefixes[i] = "pkg:" + e + "/%"
	}
	rows, err := pool.Query(ctx, `SELECT s.id, encode(s.sha256, 'hex'), n.name, s.version, coalesce(s.label_source, '')
		FROM samples s JOIN names n ON n.id = s.name_id
		WHERE s.label = 'bad' AND s.file_type = ANY ($1) AND n.name LIKE ANY ($2)
			AND (cardinality($3::text[]) = 0 OR s.label_source = ANY ($3))
		ORDER BY s.id`, fileTypes, prefixes, sources)
	if err != nil {
		return nil, fmt.Errorf("demote-unsighted: read samples: %w", err)
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (unsightedSample, error) {
		var s unsightedSample
		err := row.Scan(&s.ID, &s.SHA256, &s.Name, &s.Version, &s.LabelSource)
		return s, err
	})
	if err != nil {
		return nil, fmt.Errorf("demote-unsighted: read samples: %w", err)
	}
	var out []unsightedSample
	for _, s := range candidates {
		claims, err := st.Sightings(ctx, []string{s.SHA256, s.Name})
		if err != nil {
			return nil, fmt.Errorf("demote-unsighted: sightings of %s: %w", s.SHA256, err)
		}
		if misconvicted(claims[s.SHA256], claims[s.Name], s.Version) {
			out = append(out, s)
		}
	}
	return out, nil
}

// misconvicted reports whether a release fits the bug: its package carries
// malicious claims, each naming exact releases, none of them this one, and no
// claim about the file convicts it either.
func misconvicted(fileClaims, packageClaims []store.Sighting, version string) bool {
	rows := append(append([]store.Sighting(nil), fileClaims...), packageClaims...)
	if len(hopper.AssessRelease(hopper.SightingsOfStore(rows), version).Operators) > 0 {
		return false
	}
	named := false
	for i := range packageClaims {
		c := &packageClaims[i]
		if c.Claim != string(hopper.ClaimMalicious) {
			continue
		}
		if !exactReleases(c.Affected) {
			return false
		}
		named = true
	}
	return named
}

// exactReleases reports whether a claim's scope is a list of exact releases,
// as opposed to a range, every release, or nothing at all.
func exactReleases(affected string) bool {
	tokens := splitList(affected)
	for _, v := range tokens {
		v = strings.TrimSpace(strings.TrimPrefix(v, "="))
		if v == "" || strings.ContainsAny(v, "<>=^~* ") {
			return false
		}
	}
	return len(tokens) > 0
}

// splitList splits a comma-separated flag into trimmed, non-empty values.
func splitList(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// chunkVerdicts yields consecutive slices of at most size elements.
func chunkVerdicts(verdicts []triageVerdict, size int) func(func([]triageVerdict) bool) {
	return func(yield func([]triageVerdict) bool) {
		for start := 0; start < len(verdicts); start += size {
			end := min(start+size, len(verdicts))
			if !yield(verdicts[start:end]) {
				return
			}
		}
	}
}
