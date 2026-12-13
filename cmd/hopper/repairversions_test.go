package main

import (
	"slices"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

func TestVersionFixes(t *testing.T) {
	rows := []store.VersionRow{
		// No sidecar name: the forager path spells the scoped package.
		{
			ID: 1, Version: "3.0-4.7.0", Label: "unknown",
			Path: "pending/forager/javascript/npmjs.org/_/@girs/abi-3.0/@girs-abi-3.0-4.7.0.tgz",
		},
		// The sidecar's name wins over the path.
		{
			ID: 2, Version: "1ds-vue-mcp-1.1.6", Name: "@1doc/1ds-vue-mcp", Label: "good",
			Path: "good/foraged-promote/javascript/npmjs.org/_/elsewhere/@1doc-1ds-vue-mcp-1.1.6.tgz",
		},
		// Correct already, and a prerelease that only looks glued.
		{
			ID: 3, Version: "4.7.0", Label: "unknown",
			Path: "pending/forager/javascript/npmjs.org/_/@girs/abi-3.0/@girs-abi-3.0-4.7.0.tgz",
		},
		{ID: 4, Version: "1.0.0-beta.2", Name: "mypkg", Label: "unknown", Path: "pending/mypkg-1.0.0-beta.2.tgz"},
		// No name to anchor on.
		{ID: 5, Version: "3.0-4.7.0", Label: "unknown", Path: "pending/sha/x/@girs-abi-3.0-4.7.0.tgz"},
	}
	want := []store.VersionFix{{ID: 1, From: "3.0-4.7.0", To: "4.7.0"}, {ID: 2, From: "1ds-vue-mcp-1.1.6", To: "1.1.6"}}
	if got := versionFixes(rows); !slices.Equal(got, want) {
		t.Errorf("versionFixes = %+v, want %+v", got, want)
	}
}
