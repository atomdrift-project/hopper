package main

import (
	"context"

	"github.com/atomdrift-project/hopper"
)

// lookup answers /v1/lookup for an artifact named by a lowercase sha256, a
// version-less package URL and version, or both (hopper.LookupStore).
func (s *apiServer) lookup(ctx context.Context, sha, base, version string) (*hopper.LookupRecord, error) {
	return hopper.LookupStore(ctx, s.results, sha, base, version)
}

// addSightingsToStore records sightings in the verdict store's ledger
// (hopper.AddSightingsToStore), or as a source's history (hopper.BackfillSightingsToStore).
func (s *apiServer) addSightingsToStore(ctx context.Context, sightings []hopper.Sighting, backfill bool) (int, error) {
	if backfill {
		return hopper.BackfillSightingsToStore(ctx, s.results, sightings, string(cliAppName()))
	}
	return hopper.AddSightingsToStore(ctx, s.results, sightings, string(cliAppName()))
}
