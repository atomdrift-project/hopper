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
		// OpenBSD: the sidecar's name is the file's, so it cannot anchor a split.
		{
			ID: 6, Version: "433-25.12", Name: "rtl_433-25.12", PURL: "pkg:openbsd/rtl_433-25.12", Label: "good",
			Path: "good/foraged-promote/openbsd/openbsd.org/_/rtl_433-25.12/rtl_433-25.12.tgz",
		},
		// Cut short, with no separator left, and already respelled.
		{ID: 7, Version: "166", PURL: "pkg:openbsd/zoem", Label: "good", Path: "good/zoem-11_166.tgz"},
		// Right already, flavor and all.
		{ID: 8, Version: "2.1p1-nbs", PURL: "pkg:openbsd/ttyp0-2.1p1-nbs", Label: "good", Path: "good/ttyp0-2.1p1-nbs.tgz"},
		// A PURL's escape, a port's suffix and tag, an Arch package's arch.
		{ID: 9, Version: "v4.4.0%2Bincompatible", PURL: "pkg:golang/github.com/gofrs/uuid", Filed: "pkg:golang/github.com/gofrs/uuid", Path: "pending/uuid-v4.4.0.zip"},
		{ID: 10, Version: "v7.48_GH0", Name: "math/xbyak", PURL: "pkg:freebsd/xbyak", Filed: "pkg:freebsd/xbyak", Path: "pending/herumi-xbyak-v7.48_GH0.tar.gz"},
		{ID: 11, Version: "2.4.0-1-x86_64.pkg", Name: "acl", PURL: "pkg:alpm/arch/acl", Filed: "pkg:alpm/arch/acl", Path: "pending/acl-2.4.0-1-x86_64.pkg.tar.zst"},
		{ID: 16, Version: "2.2.0-py312h1234567_0", Name: "numpy", PURL: "pkg:conda/numpy", Filed: "pkg:conda/numpy", Path: "pending/numpy-2.2.0-py312h1234567_0.conda"},
		// Rows found on 2026-12-19: a tag's first number read as a name, and
		// Firefox files newer than the poll or the claim that fetched them.
		{ID: 17, Version: "1.17.0", Name: "openimageio", PURL: "pkg:homebrew/openimageio", Filed: "pkg:homebrew/openimageio", Path: "good/v3.1.17.0.tar.gz"},
		{ID: 18, Version: "6.3.5", Name: "gf-diagnostico-usuarios", PURL: "pkg:firefox/gf-diagnostico-usuarios", Filed: "pkg:firefox/gf-diagnostico-usuarios", Path: "bad/gf_diagnostico_usuarios-6.3.6.xpi"},
		{ID: 19, Version: "2.39", Name: "commentgpt", PURL: "pkg:firefox/commentgpt", Filed: "pkg:firefox/commentgpt", Path: "bad/commentgpt-2.39.xpi"},
		// Names that lost a part; the version stands.
		{ID: 12, Version: "1.9.0", Name: "ring/ring-core", PURL: "pkg:clojars/ring-core", Filed: "pkg:clojars/ring-core", Path: "pending/ring-ring-core-1.9.0.jar"},
		{ID: 13, Version: "3.13.1", Name: "lang/python/3", PURL: "pkg:openbsd/3", Filed: "pkg:openbsd/3", Path: "pending/Python-3.13.1.tgz"},
		// Whole already.
		{ID: 14, Version: "1.9.0", Name: "ring", PURL: "pkg:clojars/ring", Filed: "pkg:clojars/ring", Path: "pending/ring-ring-1.9.0.jar"},
		{ID: 15, Version: "5.9_5", Name: "zsh", PURL: "pkg:freebsd/zsh", Filed: "pkg:freebsd/zsh", Path: "good/zsh-5.9_5~2$tnqy9zmo.pkg"},
		// No name to anchor on.
		{ID: 5, Version: "3.0-4.7.0", Label: "unknown", Path: "pending/sha/x/@girs-abi-3.0-4.7.0.tgz"},
	}
	want := []store.VersionFix{
		{ID: 1, From: "3.0-4.7.0", To: "4.7.0"},
		{ID: 2, From: "1ds-vue-mcp-1.1.6", To: "1.1.6"},
		{ID: 6, From: "433-25.12", To: "25.12"},
		{ID: 7, From: "166", To: "11_166"},
		{ID: 9, From: "v4.4.0%2Bincompatible", To: "v4.4.0+incompatible"},
		{ID: 10, From: "v7.48_GH0", To: "7.48", Name: "pkg:freebsd/math/xbyak"},
		{ID: 11, From: "2.4.0-1-x86_64.pkg", To: "2.4.0-1"},
		{ID: 16, From: "2.2.0-py312h1234567_0", To: "2.2.0"},
		{ID: 17, From: "1.17.0", To: "v3.1.17.0"},
		{ID: 18, From: "6.3.5", To: "6.3.6"},
		{ID: 12, From: "1.9.0", To: "1.9.0", Name: "pkg:clojars/ring/ring-core"},
		{ID: 13, From: "3.13.1", To: "3.13.1", Name: "pkg:openbsd/lang/python/3"},
	}
	if got := versionFixes(rows); !slices.Equal(got, want) {
		t.Errorf("versionFixes = %+v, want %+v", got, want)
	}
}

func TestMissingNPMIdentity(t *testing.T) {
	const root = "pending/forager/javascript/npmjs.org/_/"
	row := store.VersionRow{ID: 1, Version: "1.0.2", Path: root + "cuoshuer-engine/cuoshuer-engine-1.0.2.tgz", Unidentified: true}
	want := store.VersionFix{ID: 1, From: "1.0.2", To: "1.0.2", Name: "pkg:npm/cuoshuer-engine", MissingName: true}
	if got := versionFixes([]store.VersionRow{row}); !slices.Equal(got, []store.VersionFix{want}) {
		t.Fatalf("repair = %+v", got)
	}
	if got := foragerNPMIdentity(root+"@girs/abi-3.0/@girs-abi-3.0-4.7.0.tgz", "4.7.0"); got != "pkg:npm/%40girs/abi-3.0" {
		t.Fatalf("scoped name = %q", got)
	}
	for _, p := range []string{
		root + "foo/bar-1.0.2.tgz", root + "foo/foo-1.0.3.tgz", root + "foo/foo-1.0.2.zip",
		"pending/foo-1.0.2.tgz", "pending/forager/javascript/other/_/foo/foo-1.0.2.tgz",
	} {
		if got := foragerNPMIdentity(p, "1.0.2"); got != "" {
			t.Errorf("guessed %s from %s", got, p)
		}
	}
}

// Each line names the package, and an arrow marks only what changes.
func TestDescribeFix(t *testing.T) {
	for _, tt := range []struct {
		filed, want string
		fix         store.VersionFix
	}{
		{"pkg:conda/numpy", "1  pkg:conda/numpy  2.2.0-py312_0 -> 2.2.0", store.VersionFix{ID: 1, From: "2.2.0-py312_0", To: "2.2.0"}},
		{
			"pkg:openbsd/p5-WWW-RobotRules", "2  pkg:openbsd/p5-WWW-RobotRules -> pkg:openbsd/www/p5-WWW-RobotRules  6.03",
			store.VersionFix{ID: 2, From: "6.03", To: "6.03", Name: "pkg:openbsd/www/p5-WWW-RobotRules"},
		},
		{
			"pkg:freebsd/qlipper", "3  pkg:freebsd/qlipper -> pkg:freebsd/deskutils/qlipper  6.1.0_GH0 -> 6.1.0",
			store.VersionFix{ID: 3, From: "6.1.0_GH0", To: "6.1.0", Name: "pkg:freebsd/deskutils/qlipper"},
		},
		{"", "4  (none)  3.0-4.7.0 -> 4.7.0", store.VersionFix{ID: 4, From: "3.0-4.7.0", To: "4.7.0"}},
	} {
		if got := describeFix(tt.fix, tt.filed); got != tt.want {
			t.Errorf("describeFix = %q, want %q", got, tt.want)
		}
	}
}
