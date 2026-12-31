package hopper

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"

	"github.com/atomdrift-project/hopper/store"
)

// LookupReference identifies a file in a specific release of a catalog.
type LookupReference struct {
	Dataset    string              `json:"dataset"`
	Release    string              `json:"release"`
	Identities []ReferenceIdentity `json:"identities"`
	Truncated  bool                `json:"truncated,omitempty"`
}

// ReferenceIdentity is one source association returned for a matched digest.
type ReferenceIdentity = store.ReferenceIdentity

func addKnownHashEvidence(
	ctx context.Context, st *store.Store, record *LookupRecord, localErr error, sha, base, version string,
) (*LookupRecord, error) {
	if sha == "" || localErr != nil && !errors.Is(localErr, ErrNotFound) ||
		record != nil && (record.SHA256 == nil || *record.SHA256 != sha) {
		return record, localErr
	}
	digest, err := hex.DecodeString(sha)
	if err != nil {
		return nil, err
	}
	matches, blocked, err := st.KnownHashMatches(ctx, digest, record == nil)
	if err != nil {
		if record != nil {
			slog.WarnContext(ctx, "lookup: known hash read failed", "error", err)
			return record, nil
		}
		return nil, err
	}
	if len(matches) == 0 {
		return record, localErr
	}
	if record == nil && blocked {
		// A record or sighting arrived while the earlier lookup was in flight.
		record, err = lookupLocalStore(ctx, st, sha, base, version)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if record != nil && (record.SHA256 == nil || *record.SHA256 != sha) {
			return record, nil
		}
	}
	if record == nil {
		record = &LookupRecord{SHA256: &sha, State: StateReference, Findings: []LookupFinding{}}
		if !blocked {
			for _, m := range matches {
				if m.Source == "nsrl" || m.Source == "openbsd" {
					record.Severity = "benign"
					record.VerdictSource = m.Source
					break
				}
			}
		}
	}
	for _, m := range matches {
		record.Evidence = append(record.Evidence, LookupEvidence{Source: m.Source, Subject: sha, Reference: &LookupReference{
			Dataset: m.Dataset, Release: m.Release, Identities: m.Identities, Truncated: m.Truncated,
		}})
	}
	return record, nil
}
