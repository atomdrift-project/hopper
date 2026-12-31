package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenBSDImportUsesOldestMatchingIndex(t *testing.T) {
	dir := t.TempDir()
	line := fmt.Appendf(nil, `{"sha256":%q,"paths":["amd64/bsd","arm64/bsd","packages/amd64/pkg.tgz"]}`+"\n",
		hexSum([]byte("binary")))
	sum := hexSum(line)
	if err := os.WriteFile(filepath.Join(dir, sum+".ndjson"), line, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Appendf(nil, `{
		"schema":1,"source":"openbsd","release":"8.0","sha256":%q,"n":1,
		"manifests":[
			{"url":%q},
			{"url":%q,"last_modified":"Thu, 08 Oct 2026 01:00:00 GMT"},
			{"url":%q,"last_modified":"Wed, 07 Oct 2026 23:00:00 GMT"},
			{"url":%q,"last_modified":"Thu, 01 Oct 2026 00:00:00 GMT"}
		]}`, sum, openBSDDistribution+"8.0/amd64/SHA256.sig", openBSDDistribution+"8.0/arm64/SHA256.sig",
		openBSDDistribution+"8.0/packages/amd64/SHA256.sig", openBSDDistribution+"8.0/SHA256.sig")
	path := filepath.Join(dir, "current.json")
	if err := os.WriteFile(path, manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	input, err := openBSDImport(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := input.close(); err != nil {
			t.Error(err)
		}
	})
	row, err := input.next()
	if err != nil || len(row.Identities) != 1 || row.Identities[0].FileName != "pkg.tgz" ||
		row.EvidencedOn == nil || row.EvidencedOn.Format(time.DateOnly) != "2026-10-07" {
		t.Fatalf("OpenBSD member = %+v, %v", row, err)
	}
}

func TestBulkCatalogImportUsesDateFromSelectedWindowsOccurrence(t *testing.T) {
	dir := t.TempDir()
	line := fmt.Appendf(nil, `{"sha256":%q,"identities":[`+
		`{"file_name":"test.dll","application_type":"windows-binary","update":"KB123","evidenced_on":"2022-09-20"},`+
		`{"file_name":"test.dll","application_type":"windows-binary","update":"BASE","evidenced_on":"2021-11-16"}]}`+"\n",
		hexSum([]byte("binary")))
	sum := hexSum(line)
	if err := os.WriteFile(filepath.Join(dir, sum+".ndjson"), line, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Appendf(nil, `{"schema":2,"source":"winbindex","dataset":"current","release":"fixture","n":1,
		"sha256":%q,"manifests":[{"url":"https://example.org/index","sha256":%q,"verification":"https"}]}`, sum, sum)
	path := filepath.Join(dir, "current.json")
	if err := os.WriteFile(path, manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	input, err := bulkCatalogImport(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := input.close(); err != nil {
			t.Error(err)
		}
	})
	row, err := input.next()
	if err != nil || len(row.Identities) != 1 || row.Identities[0].Update != "BASE" || !row.Truncated ||
		row.EvidencedOn == nil || row.EvidencedOn.Format(time.DateOnly) != "2021-11-16" {
		t.Fatalf("Winbindex member = %+v, %v", row, err)
	}
	if _, err := input.next(); !errors.Is(err, io.EOF) {
		t.Fatalf("catalog end = %v", err)
	}
}
