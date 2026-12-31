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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type referenceCatalogManifest struct {
	Release  string          `json:"release"`
	Snapshot string          `json:"snapshot"`
	Hashes   string          `json:"hashes_sha256"`
	Sources  json.RawMessage `json:"sources"`
	N        int64           `json:"n"`
}

type referenceCatalogInput struct {
	Dataset    string
	DigestPath string
	Catalog    referenceCatalogManifest
}

type referenceGoodExport struct {
	AsOf       time.Time       `json:"as_of"`
	Source     string          `json:"source"`
	Dataset    string          `json:"dataset"`
	Release    string          `json:"release"`
	Snapshot   string          `json:"catalog_snapshot"`
	CatalogSHA string          `json:"catalog_hashes_sha256"`
	HashesSHA  string          `json:"hashes_sha256"`
	Hashes     string          `json:"hashes"`
	Sources    json.RawMessage `json:"sources"`
	Schema     int             `json:"schema"`
	N          int64           `json:"n"`
}

var (
	nsrlBaseline = regexp.MustCompile(`^RDS_\d{4}\.\d{2}\.\d+_(modern|legacy|android|ios)_minimal\.db$`)
	nsrlRelease  = regexp.MustCompile(`^\d{4}\.\d{2}\.\d+$`)
)

func cmdExportReferenceGood(ctx context.Context) error {
	flags := flag.NewFlagSet("export-reference-good", flag.ExitOnError)
	dsn := flags.String("db", "", "PostgreSQL DSN (defaults to DATABASE_URL)")
	schema := flags.String("store", "verdict", "schema holding the verdict tables")
	manifest := flags.String("snapshot", "", "Hasher's NSRL current.json or generation snapshot.json")
	output := flags.String("output", "", "directory for immutable digest exports and current.json")
	parseFlags(flags, os.Args[2:])
	if *manifest == "" || *output == "" || flags.NArg() != 0 {
		return errors.New("provide --snapshot and --output")
	}
	input, err := referenceExportInput(*manifest)
	if err != nil {
		return err
	}
	catalog := input.Catalog
	readOnly, err := forceReadOnlyDSN(databaseDSN(*dsn))
	if err != nil {
		return err
	}
	st, pool, err := openExistingStore(ctx, readOnly, *schema)
	if err != nil {
		return err
	}
	defer pool.Close()
	in, err := os.Open(input.DigestPath)
	if err != nil {
		return err
	}
	defer closeFileBestEffort(input.DigestPath, in)
	stat, err := in.Stat()
	if err != nil {
		return err
	}
	if !stat.Mode().IsRegular() || stat.Size() != 32*catalog.N {
		return errors.New("reference digest export size differs from its snapshot")
	}
	if err := os.MkdirAll(*output, 0o750); err != nil {
		return err
	}
	outputDir, err := filepath.EvalSymlinks(*output)
	if err != nil {
		return err
	}
	outputDir, err = filepath.Abs(outputDir)
	if err != nil {
		return err
	}
	inputDir := filepath.Dir(input.DigestPath)
	if outputDir == inputDir || outputDir == filepath.Dir(inputDir) {
		return errors.New("publish the export in a directory outside the NSRL mirror and generation")
	}
	lock, err := os.OpenFile(filepath.Join(outputDir, "export.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer closeFileBestEffort(lock.Name(), lock)
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("acquire reference export lock: %w", err)
	}
	file, err := os.CreateTemp(outputDir, ".reference-good-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer removeTemporaryFile(file)
	defer func() { closeFileBestEffort(tempPath, file) }()
	inputHash, outputHash := sha256.New(), sha256.New()
	writer := bufio.NewWriterSize(io.MultiWriter(file, outputHash), 1<<20)
	n, asOf, err := st.ExportReferenceGood(ctx, io.TeeReader(in, inputHash), writer)
	if err != nil {
		return err
	}
	if hex.EncodeToString(inputHash.Sum(nil)) != catalog.Hashes {
		return errors.New("reference digest export checksum differs from its snapshot")
	}
	err = errors.Join(writer.Flush(), file.Chmod(0o640), file.Sync(), file.Close())
	file = nil
	if err != nil {
		return err
	}
	checksum := hex.EncodeToString(outputHash.Sum(nil))
	result := referenceGoodExport{
		Schema: 1, Source: "nsrl", Dataset: input.Dataset, Release: catalog.Release,
		Snapshot: catalog.Snapshot, CatalogSHA: catalog.Hashes, HashesSHA: checksum,
		N: n, Hashes: checksum + ".bin", AsOf: asOf, Sources: catalog.Sources,
	}
	if err := os.Rename(tempPath, filepath.Join(outputDir, result.Hashes)); err != nil {
		return err
	}
	if err := publishReferenceExport(outputDir, result); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func referenceExportInput(manifest string) (referenceCatalogInput, error) {
	var snapshot referenceCatalogManifest
	manifest, err := filepath.EvalSymlinks(manifest)
	if err != nil {
		return referenceCatalogInput{}, err
	}
	manifest, err = filepath.Abs(manifest)
	if err != nil {
		return referenceCatalogInput{}, err
	}
	file, err := os.Open(manifest)
	if err != nil {
		return referenceCatalogInput{}, err
	}
	defer closeFileBestEffort(manifest, file)
	if err := json.NewDecoder(io.LimitReader(file, 1<<20)).Decode(&snapshot); err != nil {
		return referenceCatalogInput{}, err
	}
	var sources []struct {
		Member string `json:"member"`
	}
	if err := json.Unmarshal(snapshot.Sources, &sources); err != nil || len(sources) == 0 {
		return referenceCatalogInput{}, errors.New("reference snapshot has no NSRL source chain")
	}
	match := nsrlBaseline.FindStringSubmatch(sources[0].Member)
	if !nsrlRelease.MatchString(snapshot.Release) || !validSHA256(snapshot.Snapshot) || !validSHA256(snapshot.Hashes) ||
		snapshot.N <= 0 || snapshot.N > 1<<40 || match == nil {
		return referenceCatalogInput{}, errors.New("invalid NSRL snapshot manifest")
	}
	dir := filepath.Dir(manifest)
	if filepath.Base(manifest) == "current.json" {
		dir = filepath.Join(dir, snapshot.Snapshot)
	}
	if filepath.Base(dir) != strings.ToLower(snapshot.Snapshot) {
		return referenceCatalogInput{}, errors.New("reference snapshot manifest must be in its generation directory or named current.json")
	}
	return referenceCatalogInput{Catalog: snapshot, Dataset: match[1], DigestPath: filepath.Join(dir, "hashes.bin")}, nil
}

func publishReferenceExport(dir string, export referenceGoodExport) error {
	file, err := os.CreateTemp(dir, ".reference-manifest-*")
	if err != nil {
		return err
	}
	defer removeTemporaryFile(file)
	if err := errors.Join(file.Chmod(0o640), json.NewEncoder(file).Encode(export), file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(dir, "current.json")); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open reference export directory: %w", err)
	}
	return errors.Join(parent.Sync(), parent.Close())
}
