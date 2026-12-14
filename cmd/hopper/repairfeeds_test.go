package main

import (
	"slices"
	"strings"
	"testing"
)

// Every tier the repair walks is one the fixed parser reads as an upload
// coordinate, and the trees it found misread in production are among them.
func TestRuledUploadTiers(t *testing.T) {
	tiers := ruledUploadTiers()
	for _, want := range []string{
		"good/foraged-promote/scan/pkg/", "bad/foraged-quarantine/scan/pkg/",
		"sighted/foraged/scan/pkg/", "review/foraged-bad-review/scan/pkg/",
	} {
		if !slices.Contains(tiers, want) {
			t.Errorf("tiers %q miss %q", tiers, want)
		}
	}
	for _, tier := range tiers {
		// The label the walk gives the pool the tier is in (see cmdLoad).
		label, _, _ := strings.Cut(tier, "/")
		if label == reviewPool {
			label = "unknown"
		}
		p := extractPathProvenance(tier+"npm/x/1.0.0/x-1.0.0.tgz", label)
		if p.ecosystem != "npm" || p.feed != "" || p.version != "1.0.0" {
			t.Errorf("%s reads as %+v, want an npm coordinate with no feed", tier, p)
		}
	}
}
