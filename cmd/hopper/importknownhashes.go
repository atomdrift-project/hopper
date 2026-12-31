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
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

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
	bulk := flags.String("catalog", "", "bulk catalog current.json from Hasher")
	compact := flags.Bool("compact-existing", false, "copy the existing catalog into single-sighting storage")
	replay := flags.Bool("replay", false, "process the snapshot even if already imported")
	nsrl := flags.String("nsrl", "", "verified NSRL current.json or snapshot.json")
	parseFlags(flags, os.Args[2:])
	selected := 0
	for _, path := range []string{*openbsd, *nsrl, *bulk} {
		if path != "" {
			selected++
		}
	}
	if flags.NArg() != 0 || (*compact && (selected != 0 || *replay)) || (!*compact && selected != 1) {
		return errors.New("provide exactly one of --openbsd, --nsrl, --catalog and --compact-existing")
	}
	if *compact {
		st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *schema)
		if err != nil {
			return err
		}
		defer pool.Close()
		n, err := st.CompactKnownHashes(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]int64{"copied": n})
	}
	var input knownHashInput
	var err error
	switch {
	case *openbsd != "":
		input, err = openBSDImport(*openbsd)
	case *bulk != "":
		input, err = bulkCatalogImport(*bulk)
	default:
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
	replace := st.ReplaceKnownHashes
	if *replay {
		replace = st.ReplayKnownHashes
	}
	unchanged, err := replace(ctx, catalog, input.next)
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
	var sources []struct {
		URL          string `json:"url"`
		LastModified string `json:"last_modified"`
	}
	if err := json.Unmarshal(manifest.Manifests, &sources); err != nil {
		return knownHashInput{}, err
	}
	dates := make(map[string]time.Time, len(sources))
	for _, source := range sources {
		date, err := http.ParseTime(source.LastModified)
		if err == nil {
			dates[source.URL] = date
		}
	}
	prefix := openBSDDistribution + manifest.Release + "/"
	input, err := os.Open(filepath.Join(filepath.Dir(resolved), manifest.SHA256+".ndjson"))
	if err != nil {
		return knownHashInput{}, err
	}
	catalog := store.KnownHashCatalog{
		Source: "openbsd", Dataset: "release-" + manifest.Release, Release: manifest.Release,
		Snapshot: sha256.Sum256(append([]byte("openbsd-representative-identity-v2:"), raw...)), Provenance: manifest.Manifests, N: manifest.N,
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
		var selected string
		var oldest time.Time
		for i, path := range entry.Paths {
			if !openBSDPath.MatchString(path) || i > 0 && path <= entry.Paths[i-1] {
				return row, fmt.Errorf("invalid or repeated OpenBSD artifact path %q", path)
			}
			dir := ""
			if lastSlash := strings.LastIndexByte(path, '/'); lastSlash >= 0 {
				dir = path[:lastSlash+1]
			}
			date := dates[prefix+dir+"SHA256.sig"]
			if selected == "" || !date.IsZero() && (oldest.IsZero() || date.Before(oldest)) {
				selected, oldest = path, date
			}
		}
		parts := strings.Split(selected, "/")
		identity := store.ReferenceIdentity{
			FileName: parts[len(parts)-1], Publisher: "OpenBSD", OperatingSystem: "OpenBSD", OSVersion: manifest.Release,
			ApplicationType: "base", DownloadURL: prefix + selected,
		}
		if len(parts) > 1 {
			identity.Architecture = parts[len(parts)-2]
		}
		if len(parts) == 3 {
			identity.ApplicationType = parts[0]
		}
		if !oldest.IsZero() {
			day := oldest.UTC().Truncate(24 * time.Hour)
			row.EvidencedOn = &day
		}
		row.Identities = []store.ReferenceIdentity{identity}
		row.Truncated = len(entry.Paths) > 1
		return row, nil
	}
	return knownHashInput{catalog: catalog, next: next, close: input.Close}, nil
}

const bulkIdentityLimit = 32

var bulkCoordinate = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)

func bulkCatalogImport(path string) (knownHashInput, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return knownHashInput{}, err
	}
	f, err := os.Open(resolved)
	if err != nil {
		return knownHashInput{}, err
	}
	const maxManifest = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err := errors.Join(err, f.Close()); err != nil {
		return knownHashInput{}, err
	}
	var manifest struct {
		Source    string          `json:"source"`
		Dataset   string          `json:"dataset"`
		Release   string          `json:"release"`
		SHA256    string          `json:"sha256"`
		Manifests json.RawMessage `json:"manifests"`
		Schema    int             `json:"schema"`
		N         int64           `json:"n"`
	}
	if len(raw) > maxManifest || json.Unmarshal(raw, &manifest) != nil ||
		(manifest.Schema != 1 && (manifest.Schema != 2 || manifest.Source != "winbindex")) ||
		!bulkCoordinate.MatchString(manifest.Source) ||
		manifest.Source == "nsrl" || manifest.Source == "openbsd" ||
		!bulkCoordinate.MatchString(manifest.Dataset) || !bulkCoordinate.MatchString(manifest.Release) ||
		!validSHA256(manifest.SHA256) || manifest.N <= 0 {
		return knownHashInput{}, errors.New("invalid Hasher bulk catalog manifest")
	}
	var sources []struct {
		URL          string `json:"url"`
		SHA256       string `json:"sha256"`
		Verification string `json:"verification"`
	}
	if err := json.Unmarshal(manifest.Manifests, &sources); err != nil || len(sources) == 0 {
		return knownHashInput{}, errors.New("bulk catalog lacks input provenance")
	}
	for _, source := range sources {
		if !strings.HasPrefix(source.URL, "https://") || !validSHA256(source.SHA256) || source.Verification == "" {
			return knownHashInput{}, errors.New("invalid bulk catalog input provenance")
		}
	}
	file, err := os.Open(filepath.Join(filepath.Dir(resolved), manifest.SHA256+".ndjson"))
	if err != nil {
		return knownHashInput{}, err
	}
	digest := sha256.New()
	lines := bufio.NewScanner(io.TeeReader(file, digest))
	lines.Buffer(make([]byte, 32<<10), 1<<20)
	catalog := store.KnownHashCatalog{
		Source: manifest.Source, Dataset: manifest.Dataset, Release: manifest.Release,
		Snapshot: sha256.Sum256(raw), Provenance: manifest.Manifests, N: manifest.N,
	}
	next := func() (store.KnownHash, error) {
		var row store.KnownHash
		if !lines.Scan() {
			if err := lines.Err(); err != nil {
				return row, err
			}
			if hex.EncodeToString(digest.Sum(nil)) != manifest.SHA256 {
				return row, errors.New("bulk catalog export checksum differs from its manifest")
			}
			return row, io.EOF
		}
		var record struct {
			SHA256     string `json:"sha256"`
			Identities []struct {
				store.ReferenceIdentity

				EvidencedOn string `json:"evidenced_on"`
			} `json:"identities"`
			Truncated bool `json:"truncated"`
		}
		if err := json.Unmarshal(lines.Bytes(), &record); err != nil {
			return row, err
		}
		if !validSHA256(record.SHA256) || len(record.Identities) == 0 || len(record.Identities) > bulkIdentityLimit ||
			(record.Truncated && len(record.Identities) != bulkIdentityLimit) {
			return row, errors.New("invalid bulk catalog digest or identities")
		}
		var oldest time.Time
		selected := record.Identities[0].ReferenceIdentity
		for i := range record.Identities {
			identity := &record.Identities[i]
			if identity.ApplicationType == "" || (identity.FileName == "" && identity.Product == "") {
				return row, errors.New("incomplete bulk catalog identity")
			}
			if identity.EvidencedOn == "" {
				continue
			}
			date, err := time.Parse(time.DateOnly, identity.EvidencedOn)
			if err != nil || date.IsZero() {
				return row, fmt.Errorf("invalid bulk catalog evidence date %q", identity.EvidencedOn)
			}
			if oldest.IsZero() || date.Before(oldest) {
				oldest, selected = date, identity.ReferenceIdentity
			}
		}
		if _, err := hex.Decode(row.SHA256[:], []byte(record.SHA256)); err != nil {
			return row, err
		}
		if !oldest.IsZero() {
			row.EvidencedOn = &oldest
		}
		row.Identities = []store.ReferenceIdentity{selected}
		row.Truncated = record.Truncated || len(record.Identities) > 1
		return row, nil
	}
	return knownHashInput{catalog: catalog, next: next, close: file.Close}, nil
}
