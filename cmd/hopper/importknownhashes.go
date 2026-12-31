package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/atomdrift-project/hopper/store"
)

const referenceIdentityLimit = 32

type knownHashInput struct {
	next    func() (store.KnownHash, error)
	close   func() error
	catalog store.KnownHashCatalog
}

func cmdImportKnownHashes(ctx context.Context) error {
	flags := flag.NewFlagSet("import-known-hashes", flag.ExitOnError)
	dsn := flags.String("db", "", "PostgreSQL DSN (defaults to DATABASE_URL)")
	schema := flags.String("store", "verdict", "verdict schema")
	openbsd := flags.String("openbsd", "", "OpenBSD current.json from Hasher")
	nsrl := flags.String("nsrl", "", "verified NSRL current.json or snapshot.json")
	parseFlags(flags, os.Args[2:])
	if (*openbsd == "") == (*nsrl == "") || flags.NArg() != 0 {
		return errors.New("provide exactly one of --openbsd and --nsrl")
	}
	var input knownHashInput
	var err error
	if *openbsd != "" {
		input, err = openBSDImport(*openbsd)
	} else {
		input, err = openNSRLImport(ctx, *nsrl)
	}
	if err != nil {
		return err
	}
	defer func() {
		if err := input.close(); err != nil {
			slog.WarnContext(ctx, "close reference import", "error", err)
		}
	}()
	catalog := input.catalog
	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *schema)
	if err != nil {
		return err
	}
	defer pool.Close()
	unchanged, err := st.ReplaceKnownHashes(ctx, catalog, input.next)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"source": catalog.Source, "dataset": catalog.Dataset, "release": catalog.Release, "n": catalog.N, "unchanged": unchanged,
	})
}

const openBSDDistribution = "https://cdn.openbsd.org/pub/OpenBSD/"

var (
	openBSDRelease = regexp.MustCompile(`^\d+\.\d+$`)
	openBSDPath    = regexp.MustCompile(`^(?:(?:(?:packages|packages-stable)/)?[a-z0-9]+/)?[A-Za-z0-9][A-Za-z0-9._+@~-]*$`)
)

func openBSDImport(path string) (knownHashInput, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return knownHashInput{}, err
	}
	f, err := os.Open(resolved)
	if err != nil {
		return knownHashInput{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err := errors.Join(err, f.Close()); err != nil {
		return knownHashInput{}, err
	}
	var manifest struct {
		Source    string          `json:"source"`
		Release   string          `json:"release"`
		SHA256    string          `json:"sha256"`
		Manifests json.RawMessage `json:"manifests"`
		N         int64           `json:"n"`
		Schema    int             `json:"schema"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return knownHashInput{}, err
	}
	if manifest.Schema != 1 || manifest.Source != "openbsd" || !openBSDRelease.MatchString(manifest.Release) ||
		!validSHA256(manifest.SHA256) || manifest.N <= 0 || len(manifest.Manifests) == 0 {
		return knownHashInput{}, errors.New("invalid Hasher OpenBSD manifest")
	}
	input, err := os.Open(filepath.Join(filepath.Dir(resolved), manifest.SHA256+".ndjson"))
	if err != nil {
		return knownHashInput{}, err
	}
	catalog := store.KnownHashCatalog{
		Source: "openbsd", Dataset: "release-" + manifest.Release, Release: manifest.Release,
		Snapshot: sha256.Sum256(raw), Provenance: manifest.Manifests, N: manifest.N,
	}
	digest := sha256.New()
	lines := bufio.NewScanner(io.TeeReader(input, digest))
	lines.Buffer(make([]byte, 32<<10), 256<<10)
	next := func() (store.KnownHash, error) {
		var row store.KnownHash
		if !lines.Scan() {
			if err := lines.Err(); err != nil {
				return row, err
			}
			if hex.EncodeToString(digest.Sum(nil)) != manifest.SHA256 {
				return row, errors.New("OpenBSD digest export checksum differs from its manifest")
			}
			return row, io.EOF
		}
		var entry struct {
			SHA256 string   `json:"sha256"`
			Paths  []string `json:"paths"`
		}
		if err := json.Unmarshal(lines.Bytes(), &entry); err != nil {
			return row, err
		}
		if !validSHA256(entry.SHA256) || len(entry.Paths) == 0 {
			return row, errors.New("invalid OpenBSD digest or empty artifact list")
		}
		if _, err := hex.Decode(row.SHA256[:], []byte(entry.SHA256)); err != nil {
			return row, err
		}
		row.Truncated = len(entry.Paths) > referenceIdentityLimit
		for i, path := range entry.Paths {
			if !openBSDPath.MatchString(path) || i > 0 && path <= entry.Paths[i-1] {
				return row, fmt.Errorf("invalid or repeated OpenBSD artifact path %q", path)
			}
			if i >= referenceIdentityLimit {
				continue
			}
			parts := strings.Split(path, "/")
			identity := store.ReferenceIdentity{
				FileName: parts[len(parts)-1], Publisher: "OpenBSD", OperatingSystem: "OpenBSD", OSVersion: manifest.Release,
				ApplicationType: "base", DownloadURL: openBSDDistribution + manifest.Release + "/" + path,
			}
			if len(parts) > 1 {
				identity.Architecture = parts[len(parts)-2]
			}
			if len(parts) == 3 {
				identity.ApplicationType = parts[0]
			}
			row.Identities = append(row.Identities, identity)
		}
		return row, nil
	}
	return knownHashInput{catalog: catalog, next: next, close: input.Close}, nil
}
