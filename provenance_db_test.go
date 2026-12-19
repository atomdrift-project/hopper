package hopper

import (
	"testing"
)

// TestSidecarMergeRefresh covers the merge policy the provenance-only handler
// applies before the unconditional write: the registry snapshot refreshes from
// the incoming sidecar while the original discovery wrapper (Feed) is preserved,
// and a discovery channel the prior sidecar lacked is adopted from the newer one.
func TestSidecarMergeRefresh(t *testing.T) {
	feed := &MetadataRecord{SourceID: "npm-firehose", Format: "npm.event", Status: MetadataComplete}
	oldReg := &MetadataRecord{SourceID: "npm-old", Format: "npm.packument", Status: MetadataComplete}
	newReg := &MetadataRecord{SourceID: "npm-new", Format: "npm.packument", Status: MetadataComplete}

	// Prior sidecar discovered via a feed; a re-fetch refreshes only the registry.
	prior := Sidecar{Feed: feed, Registry: oldReg, Package: PackageRef{Feed: "npm"}}
	prior.MergeRefresh(&Sidecar{Registry: newReg}) // incoming carries no Feed
	if prior.Feed != feed {
		t.Error("discovery wrapper (Feed) must be preserved across a registry refresh")
	}
	if prior.Package.Feed != "npm" {
		t.Errorf("package.feed = %q, want preserved npm", prior.Package.Feed)
	}
	if prior.Registry != newReg {
		t.Error("registry snapshot must be refreshed from the newer sidecar")
	}

	// A prior sidecar without a feed adopts one observed later.
	noFeed := Sidecar{Registry: oldReg}
	noFeed.MergeRefresh(&Sidecar{Feed: feed, Package: PackageRef{Feed: "aikido"}})
	if noFeed.Feed != feed || noFeed.Package.Feed != "aikido" {
		t.Error("a feed observed later should be adopted when none existed")
	}
	if noFeed.Registry != oldReg {
		t.Error("a newer sidecar without a registry must not erase the existing one")
	}

	// A prior sidecar that named no package URL takes the newer one's package,
	// keeping its own discovery channel; one that did name it stands.
	unnamed := Sidecar{Package: PackageRef{Name: "@std/path", Feed: "jsr"}}
	named := PackageRef{Ecosystem: "jsr", Name: "@std/path", Version: "1.1.4", PURL: "pkg:jsr/%40std/path@1.1.4", Feed: "scan"}
	unnamed.MergeRefresh(&Sidecar{Package: named})
	want := named
	want.Feed = "jsr"
	if unnamed.Package != want {
		t.Errorf("package = %+v, want %+v", unnamed.Package, want)
	}
	unnamed.MergeRefresh(&Sidecar{Package: PackageRef{Name: "other", PURL: "pkg:npm/other@1"}})
	if unnamed.Package != want {
		t.Errorf("package = %+v, want the first one named, %+v", unnamed.Package, want)
	}

	// A prior sidecar without a fetch URL adopts one observed later, without overwriting an existing one.
	noURL := Sidecar{}
	noURL.MergeRefresh(&Sidecar{Fetch: Fetch{URL: "http://198.51.100.7/dropper"}})
	if noURL.Fetch.URL != "http://198.51.100.7/dropper" {
		t.Errorf("fetch.url = %q, want adopted URL", noURL.Fetch.URL)
	}
	noURL.MergeRefresh(&Sidecar{Fetch: Fetch{URL: "http://198.51.100.8/other"}})
	if noURL.Fetch.URL != "http://198.51.100.7/dropper" {
		t.Errorf("fetch.url = %q, want first URL preserved", noURL.Fetch.URL)
	}
}
