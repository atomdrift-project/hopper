// Package main is the hopper CLI for managing the sample registry.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	_ "net/http/pprof" //nolint:gosec // pprof is bound to the loopback-only listener
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/atomdrift-project/hopper/store"
	"github.com/atomdrift-project/obs"
	"golang.org/x/sync/errgroup"
)

const usageText = `usage: hopper <command>

commands:
  serve              start a local postgres server with hopper schema
  init               create/migrate a hopper database (sqlite or postgres)
  load               load sample files from directories
  ingest-gauntlet    ingest historical Gauntlet run envelopes (NDJSON)
  ingest-reports     ingest cyclotron Markdown reports from a directory
  reset              delete all samples and reports (preserves schema)
  import             transfer samples between hopper databases (sqlite↔postgres)
  false-positives    list known-good files that still score bad
  false-negatives    list known-bad files that still score benign
  benign-review      list marker-benign files cleave still flags as suspicious
  bad-review         list marker-bad files cleave still considers benign
  conflict-review    list samples asserted both good and bad across pools
  backfill           re-derive columns from cleave_result/litmus_result blobs
  backfill-lvl       materialize litmus model levels in small resumable batches (postgres)
  reheal-crit        repair max_crit/suspicious_count zeroed by the pre-v8 cleave trigger (postgres)
  backfill-purl      derive missing samples.purl_base from ecosystem+package (never overwrites; postgres)
  backfill-version   recover missing samples.version from the stored location filename; run this
                     BEFORE reconcile-corroborated (never overwrites; --dry-run; postgres)
  backfill-dataset-metadata  attach registry documents beside dataset artifacts as provenance and adopt
                     their package identity; --purge drops the documents ingested as samples (dry-run; --apply)
  repair-parents     clear samples.parent where the bytes are on disk standalone (--dry-run; postgres)
  drop-sightings     delete the named sources' claims so a re-walk can rebuild them with versions
  reopen-acquisitions  make recovery targets claimable again and re-queue their sightings; a
                     claimed target is otherwise terminal, so this is the ONLY retry path
                     (--unfinished-only; --dry-run; --store)
  reconcile-corroborated  re-derive samples.corroborated from the sightings ledger in both
                     directions, narrowing each claim to the releases it names; a repair
                     tool for history, restores, and the version-blind marking that ran
                     until 2026-09-08 — the triggers keep it correct in normal operation
  canonicalize-purls rewrite stored purl_base and sightings.subject spellings onto the current canonical
                     form, then re-derive samples.corroborated (batched; -dry-run; postgres)
  purge-unsupported  delete analyzed rows cleave could not classify
  normalize-ecosystems  re-canonicalize stored ecosystem labels (dry-run)
  backfill-ecosystems   fill an empty ecosystem from the sample's analyzed file type (dry-run)
  cleanup            delete wonky samples by skip category (interactive)
  dedupe-locations   hard-link duplicate top-level files; --consolidate also retires copies across filesystems
  prune-locations    prune redundant/obsolete locations while preserving traversal edges (--apply to modify)
  prune              drop location rows for files gone from disk, mark orphaned samples missing (run on the full mirror)
  repair-missing     re-check skip='missing' samples against known locations; revive + repoint
                     path if bytes are found (--dry-run by default; --apply to write)
  rescan             queue files for repair-tier re-analysis (--missing-members or SHA-256 args)
  triage             fetch mislabeled samples to /var/tmp/hopper-triage
  post-triage        apply triage verdicts: re-scan, move + flip mislabeled samples
  mv                 relabel SHA-256s (-target=good|bad|sighted|inconclusive|dual-use|pending|review)
  migrate-purgatory  move the legacy pool to inconclusive (dry-run; --apply; run on the corpus host)
  demote-sighted     move uncorroborated feed-claimed samples from bad/ to sighted/ (dry-run; -apply)
  cascade-backfill   propagate good/bad archive labels to their members (dry-run)
  stats              show sample counts
`

func writeStderrf(format string, args ...any) {
	if _, err := fmt.Fprintf(os.Stderr, format, args...); err != nil {
		slog.Debug("stderr write failed", "error", err)
	}
}

func writeStdoutf(format string, args ...any) {
	if _, err := fmt.Printf(format, args...); err != nil {
		slog.Debug("stdout write failed", "error", err)
	}
}

func writeStdout(s string) {
	if _, err := fmt.Print(s); err != nil {
		slog.Debug("stdout write failed", "error", err)
	}
}

func writeStdoutLine(s string) {
	if _, err := fmt.Println(s); err != nil {
		slog.Debug("stdout write failed", "error", err)
	}
}

func runtimeIdentityAttrs() []any {
	attrs := []any{
		"pid", os.Getpid(),
		"go", runtime.Version(),
	}
	if exe, err := os.Executable(); err == nil {
		attrs = append(attrs, "executable", exe)
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			attrs = append(attrs, "module_version", info.Main.Version)
		}
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				if len(setting.Value) > 12 {
					attrs = append(attrs, "vcs_revision", setting.Value[:12])
				} else {
					attrs = append(attrs, "vcs_revision", setting.Value)
				}
			case "vcs.time":
				attrs = append(attrs, "vcs_time", setting.Value)
			case "vcs.modified":
				attrs = append(attrs, "vcs_modified", setting.Value)
			default:
			}
		}
	}
	return attrs
}

func parseFlags(f *flag.FlagSet, args []string) {
	if err := f.Parse(args); err != nil {
		panic(err)
	}
}

func flagWasSet(f *flag.FlagSet, name string) bool {
	seen := false
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == name {
			seen = true
		}
	})
	return seen
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	if s == nil {
		return ""
	}
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(v string) error {
	for part := range strings.SplitSeq(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

// isLoopbackAddr reports whether addr (host:port or ":port") binds only to
// the loopback interface. Empty addr / unresolvable host count as non-
// loopback so the caller emits the safer warning.
func isLoopbackAddr(addr string) bool {
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func localListenAddr(addr string) string {
	if addr == "" {
		return addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.HasPrefix(addr, ":") {
			return "127.0.0.1" + addr
		}
		return addr
	}
	ip := net.ParseIP(host)
	if host == "" || host == "localhost" || ip != nil && ip.IsLoopback() {
		if host == "" {
			return net.JoinHostPort("127.0.0.1", port)
		}
		return addr
	}
	if host == "0.0.0.0" || host == "::" || host == "[::]" || ip == nil || !ip.IsLoopback() {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}

// Extract-cache disk budget defaults. The total is a soft ceiling on cached
// decompressed tars across all parents; perEntry caps a single one so one giant
// image can't consume the whole budget (it falls back to direct streaming).
// Operators override both with HOPPER_EXTRACT_CACHE_BYTES /
// HOPPER_EXTRACT_CACHE_MAX_ENTRY_BYTES; setting the total to 0 disables caching.
const (
	defaultExtractCacheBytes      = 16 << 30 // 16 GiB total
	defaultExtractCacheEntryBytes = 4 << 30  // 4 GiB per archive
)

// envBytes reads a non-negative byte count from env, falling back to def when
// unset, empty, or unparseable. A negative value also falls back to def, so the
// only way to disable a budget is an explicit 0.
func envBytes(name string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		slog.Warn("ignoring invalid byte-count env var; using default", "var", name, "value", v, "default", def)
		return def
	}
	return n
}

func relativeSamplePath(dataRoot, path string) string {
	if dataRoot == "" || path == "" || !filepath.IsAbs(path) {
		return path
	}
	if rel, err := filepath.Rel(dataRoot, path); err == nil && rel != "." &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return rel
	}
	return path
}

func sampleDiskPath(dataRoot, path string) string {
	if path == "" || filepath.IsAbs(path) || dataRoot == "" {
		return path
	}
	return filepath.Join(dataRoot, path)
}

func normalizeForceRescanDirs(dataRoot string, dirs []string) ([]string, error) {
	out := make([]string, 0, len(dirs))
	seen := make(map[string]struct{}, len(dirs))
	for _, dir := range dirs {
		dir = filepath.Clean(dir)
		if filepath.IsAbs(dir) {
			rel, err := filepath.Rel(dataRoot, dir)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("force-rescan path %q is outside data directory %s", dir, dataRoot)
			}
			dir = rel
		}
		dir = filepath.Clean(dir)
		if dir == "." || dir == ".." || strings.HasPrefix(dir, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("invalid force-rescan path %q", dir)
		}
		dir = filepath.ToSlash(dir)
		if _, ok := seen[dir]; ok {
			continue
		}
		seen[dir] = struct{}{}
		out = append(out, dir)
	}
	return out, nil
}

func closeFileBestEffort(name string, f *os.File) {
	if f == nil {
		return
	}
	if err := f.Close(); err != nil {
		slog.Warn("close file failed", "path", name, "error", err)
	}
}

func killProcessBestEffort(reason string, proc *os.Process) {
	if proc == nil {
		return
	}
	if err := proc.Kill(); err != nil {
		slog.Warn(reason, "error", err)
	}
}

func waitCmdBestEffort(reason string, cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if err := cmd.Wait(); err != nil {
		slog.Debug(reason, "error", err)
	}
}

func main() {
	if len(os.Args) < 2 {
		writeStderrf("%s", usageText)
		os.Exit(1)
	}

	logPath, cleanup, err := setupLogging()
	if err != nil {
		writeStderrf("failed to setup logging: %v\n", err)
	} else if logPath != "" {
		fmt.Fprintf(os.Stderr, "log: %s\n", logPath) //nolint:forbidigo // startup info before slog is configured
	}

	// SIGTERM is how systemd, rc scripts and a deploy stop hopper; it shuts
	// down as an interrupt does, so deferred cleanup runs and the local
	// worker, in a process group of its own, is stopped rather than orphaned.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	// Init OTel. DisableSlog so we keep the stderr+file fan-out built by
	// setupLogging and just add the OTLP sink as one more handler.
	// The replica API must not report as the primary: its millisecond replica
	// lookups pushed under job="hopper" would blend into (and cosmetically
	// cure) the primary's latency series. Same binary, distinct identity.
	serviceName := "hopper"
	if len(os.Args) > 1 && os.Args[1] == "serve-replica" {
		serviceName = "hopper-replica"
	}
	obsShutdown, err := obs.Init(ctx, obs.Config{ServiceName: serviceName, DisableSlog: true})
	if err != nil {
		writeStderrf("obs init: %v\n", err)
		os.Exit(1)
	}
	slog.SetDefault(slog.New(obs.TeeSlog(slog.Default().Handler(), serviceName)))

	// Force-exit on a second interrupt so cleanup can't hang forever.
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh // first is handled by NotifyContext
		<-sigCh // second means "exit now"
		slog.Warn("forced exit on second interrupt")
		os.Exit(1)
	}()

	// Dump all goroutine stacks on SIGUSR1 (Linux equivalent of BSD SIGINFO / Ctrl-T).
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGUSR1)
		for range sigCh {
			buf := make([]byte, 1<<20) // 1 MB
			n := runtime.Stack(buf, true)
			_, _ = os.Stderr.Write(buf[:n]) //nolint:errcheck // best-effort debug dump
		}
	}()

	err = run(ctx)
	stop()
	// Flush exporters before file/log cleanup so the last spans/metrics
	// have a chance to ship.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if shutdownErr := obsShutdown(shutdownCtx); shutdownErr != nil {
		slog.Warn("obs shutdown", "error", shutdownErr)
	}
	shutdownCancel()
	if cleanup != nil {
		cleanup()
	}
	if err != nil {
		// The command name (os.Args[1], validated by run's dispatch) pins which
		// subcommand failed; the wrapped err carries the operation-level context.
		cmd := ""
		if len(os.Args) > 1 {
			cmd = os.Args[1]
		}
		slog.Error("command failed", "command", cmd, "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	switch os.Args[1] {
	case "serve":
		return cmdServe(ctx)
	case "serve-replica":
		return cmdServeReplica(ctx)
	case "init":
		return cmdInit(ctx)
	case "import":
		return cmdImport(ctx)
	case "load":
		return cmdLoad(ctx)
	case "ingest-gauntlet":
		return cmdIngestGauntlet(ctx)
	case "ingest-reports":
		return cmdIngestReports(ctx)
	case "dedupe-locations":
		return cmdDedupeLocations(ctx)
	case "reset":
		return cmdReset(ctx)
	case "false-positives":
		return cmdFalsePositives(ctx)
	case "false-negatives":
		return cmdFalseNegatives(ctx)
	case "benign-review":
		return cmdBenignReview(ctx)
	case "bad-review":
		return cmdBadReview(ctx)
	case "conflict-review":
		return cmdConflictReview(ctx)
	case "backfill":
		return cmdBackfill(ctx)
	case "backfill-lvl":
		return cmdBackfillLitmusLevel(ctx)
	case "reheal-crit":
		return cmdRehealCrit(ctx)
	case "repair-parents":
		return cmdRepairParents(ctx)
	case "backfill-dataset-metadata":
		return cmdBackfillDatasetMetadata(ctx)
	case "backfill-version":
		return cmdBackfillVersion(ctx)
	case "backfill-purl":
		return cmdBackfillPURL(ctx)
	case "backfill-claims":
		return cmdBackfillClaims(ctx)
	case "canonicalize-purls":
		return cmdCanonicalizePURLs(ctx)
	case "drop-sightings":
		return cmdDropSightings(ctx)
	case "reopen-acquisitions":
		return cmdReopenAcquisitions(ctx)
	case "reconcile-corroborated":
		return cmdReconcileCorroborated(ctx)
	case "purge-unsupported":
		return cmdPurgeUnsupported(ctx)
	case "normalize-ecosystems":
		return cmdNormalizeEcosystems(ctx)
	case "backfill-ecosystems":
		return cmdBackfillEcosystems(ctx)
	case "cleanup":
		return cmdCleanup(ctx)
	case "prune-locations":
		return cmdPruneLocations(ctx)
	case "prune":
		return cmdPrune(ctx)
	case "repair-missing":
		return cmdRepairMissing(ctx)
	case "rescan":
		return cmdRescan(ctx)
	case "triage":
		return cmdTriage(ctx)
	case "post-triage":
		return cmdPostTriage(ctx)
	case "mv":
		return cmdMv(ctx)
	case "migrate":
		return cmdMigrate(ctx)
	case "migrate-purgatory":
		return cmdMigratePurgatory(ctx)
	case "demote-sighted":
		return cmdDemoteSighted(ctx)
	case "cascade-backfill":
		return cmdCascadeBackfill(ctx)
	case "stats":
		return cmdStats(ctx)
	default:
		writeStderrf("%s", usageText)
		return errors.New("unknown command: " + os.Args[1])
	}
}

func xdgLogDir() string {
	switch runtime.GOOS {
	case "darwin":
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, "Library", "Logs", "hopper")
		}
	case "windows":
		if appdata := os.Getenv("LOCALAPPDATA"); appdata != "" {
			return filepath.Join(appdata, "hopper", "Logs")
		}
	default:
	}
	// Default to XDG_STATE_HOME on Linux/Unix.
	if s := os.Getenv("XDG_STATE_HOME"); s != "" {
		return filepath.Join(s, "hopper")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "state", "hopper")
	}
	return ".hopper" // Fallback
}

// xdgCacheDir returns the OS-appropriate per-user cache directory for
// hopper. Regenerable state only (hash cache) — anything we can't rebuild
// from the DB belongs in state (xdgLogDir), not here.
func xdgCacheDir() string {
	switch runtime.GOOS {
	case "darwin":
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, "Library", "Caches", "hopper")
		}
	case "windows":
		if appdata := os.Getenv("LOCALAPPDATA"); appdata != "" {
			return filepath.Join(appdata, "hopper", "Cache")
		}
	default:
	}
	if c := os.Getenv("XDG_CACHE_HOME"); c != "" {
		return filepath.Join(c, "hopper")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".cache", "hopper")
	}
	return ".hopper" // Fallback
}

// hashCachePath returns the current-convention location of the hash cache
// and, as a side effect, migrates an old ~/.hopper/hashcache.db into it
// the first time we run on a system that had the legacy layout. Keeping
// the migration here (rather than a separate tool) means users upgrading
// the binary transparently carry their hash cache forward.
func hashCachePath() string {
	dir := xdgCacheDir()
	_ = os.MkdirAll(dir, 0o750) //nolint:errcheck // mkdirAllBestEffort idiom
	newPath := filepath.Join(dir, "hashcache.db")

	if _, err := os.Stat(newPath); err == nil {
		return newPath
	}
	if home, err := os.UserHomeDir(); err == nil {
		legacy := filepath.Join(home, ".hopper", "hashcache.db")
		if _, err := os.Stat(legacy); err == nil {
			// Move the cache + its WAL/SHM companions. Best effort: a
			// rename failure (cross-device, permissions) just leaves the
			// legacy file in place and we start fresh in the new spot.
			if err := os.Rename(legacy, newPath); err == nil {
				slog.Info("migrated hash cache", "from", legacy, "to", newPath)
				for _, ext := range []string{"-wal", "-shm"} {
					_ = os.Rename(legacy+ext, newPath+ext) //nolint:errcheck // best-effort cleanup
				}
			}
		}
	}
	return newPath
}

func setupLogging() (logPath string, cleanup func(), err error) {
	if runningUnderSystemd() {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
		return "", func() {}, nil
	}

	dir := xdgLogDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", nil, err
	}

	logPath = filepath.Join(dir, "hopper.log")
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return "", nil, err
	}

	// Use a handler that writes to both stderr and the log file.
	// Console gets Warn+ only; Info/Debug go to the log file.
	stderrLevel := &slog.LevelVar{}
	stderrLevel.Set(slog.LevelWarn)
	fileLevel := &slog.LevelVar{}
	h := &multiHandler{
		h1: slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: stderrLevel}),
		h2: slog.NewJSONHandler(f, &slog.HandlerOptions{Level: fileLevel}),
	}
	slog.SetDefault(slog.New(h))

	return logPath, func() { closeFileBestEffort(logPath, f) }, nil
}

func runningUnderSystemd() bool {
	return os.Getenv("INVOCATION_ID") != "" || os.Getenv("JOURNAL_STREAM") != ""
}

type multiHandler struct {
	h1, h2 slog.Handler
}

func (m *multiHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return m.h1.Enabled(ctx, l) || m.h2.Enabled(ctx, l)
}

func (m *multiHandler) Handle(ctx context.Context, r slog.Record) error { //nolint:gocritic // matches slog.Handler interface
	var err1, err2 error
	if m.h1.Enabled(ctx, r.Level) {
		err1 = m.h1.Handle(ctx, r)
	}
	if m.h2.Enabled(ctx, r.Level) {
		err2 = m.h2.Handle(ctx, r)
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func (m *multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &multiHandler{h1: m.h1.WithAttrs(attrs), h2: m.h2.WithAttrs(attrs)}
}

func (m *multiHandler) WithGroup(name string) slog.Handler {
	return &multiHandler{h1: m.h1.WithGroup(name), h2: m.h2.WithGroup(name)}
}

// redactDSN strips the password from a DSN for safe logging.
func redactDSN(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	return u.Redacted()
}

// databaseDSN returns dsn, else $DATABASE_URL, else the production database.
func databaseDSN(dsn string) string {
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		dsn = "postgres://hopper@hopper-db:5432/hopper"
	}
	return dsn
}

func openDB(ctx context.Context, dsn string) (*hopper.DB, error) {
	dsn = databaseDSN(dsn)
	slog.Info("connecting to database", "dsn", redactDSN(dsn))
	// Named for the subcommand, not "hopper". Two reasons, both learned the hard
	// way on 2026-09-07 when an operator could not run reconcile-corroborated
	// against a publisher whose 97 usable slots were 94 held and 92 of them idle.
	//
	// It picks the right pool. poolSize gives an unrecognised name 4 connections
	// and no minimum, which is what a one-shot task needs; under "hopper" this
	// asked for a MINIMUM of 8 before it would start.
	//
	// And it tells the truth in pg_stat_activity. A maintenance command sharing
	// the serving API's application_name is invisible: the 32 connections
	// attributed to "hopper" could have been the server, a stuck migration, or
	// someone's afternoon backfill, and nothing distinguished them.
	return hopper.Open(ctx, dsn, cliAppName())
}

// cliAppName identifies the running subcommand to the database, as
// "hopper-<subcommand>", falling back to a plain marker when there is none.
// PostgreSQL truncates application_name at 63 bytes, which hopper.AppName
// rejects rather than silently accepts, so the subcommand is bounded here.
func cliAppName() hopper.AppName {
	sub := "cli"
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		if clean := strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
				return r
			}
			return -1
		}, strings.ToLower(os.Args[1])); clean != "" {
			sub = clean
		}
	}
	const maxSub = 40
	if len(sub) > maxSub {
		sub = sub[:maxSub]
	}
	return hopper.AppName("hopper-" + sub)
}

// cmdServeReplica runs the read-only lookup API against a local replica
// database (/v1/lookup, /v1/files/{sha256}/provenance and the other reads),
// with every mutating route answering 403. It exists so read traffic
// (beamline's purl lookups above all) rides the replica's idle disk instead of
// competing with ingestion on the publisher: measured 2026-08-22, the
// publisher's lookup path was millisecond-indexed and cached yet showed a ~7s
// p95, purely from read-tail I/O queueing behind the walk and stores — which
// fired beamline's scan hedge and reflected the load back as redundant scans
// and renewals.
//
// Two independent read-only guards, both load-bearing: a logical-replication
// subscriber is an ORDINARY WRITABLE PRIMARY (pg_is_in_recovery() = false), so
// one stray write silently diverges it from the publisher until the apply
// worker hits the conflict and replication wedges. The route layer 403s
// mutations; the session layer forces default_transaction_read_only=on via
// the DSN and startup fails closed if the setting did not take.
func cmdServeReplica(ctx context.Context) error {
	f := flag.NewFlagSet("serve-replica", flag.ExitOnError)
	dsn := f.String("db", "postgres://hopper@127.0.0.1:5432/hopper",
		"replica database (postgres:// DSN; sessions are forced read-only)")
	apiAddr := f.String("api-addr", "127.0.0.1:8091",
		"listen address for the read-only API; pass 0.0.0.0:8091 to serve the LAN")
	tokenFile := f.String("token-file", "",
		"file holding the bearer token the API requires; empty serves unauthenticated (loopback binds only)")
	dataDir := f.String("data", "",
		"optional corpus root for /v1/files and /data/; empty disables byte serving")
	relayTo := f.String("relay-writes-to", "",
		"primary hopper base URL (e.g. http://hopper-api:8081); when set, client-facing mutations are "+
			"proxied there verbatim instead of answering 403, and lookups honor ?fresh=1 — see relay.go. "+
			"Worker routes are never relayed.")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables; empty answers from the legacy tables")
	relayTokenFile := f.String("relay-token-file", "",
		"file holding a bearer token for the primary; when set the relay replaces the inbound "+
			"Authorization header with it (for deployments where replica and primary tokens differ). "+
			"Empty passes the client's token through.")
	parseFlags(f, os.Args[2:])

	// Force read-only sessions in the DSN itself so every pooled connection
	// starts with default_transaction_read_only=on — no application code path
	// can forget to set it.
	roDSN, err := forceReadOnlyDSN(*dsn)
	if err != nil {
		return fmt.Errorf("serve-replica: %w", err)
	}

	var apiToken *tokenDigest
	if *tokenFile != "" {
		if apiToken, err = loadTokenDigest(*tokenFile); err != nil {
			return fmt.Errorf("serve-replica: %w", err)
		}
	} else if !strings.HasPrefix(*apiAddr, "127.") && !strings.HasPrefix(*apiAddr, "localhost:") {
		return errors.New("serve-replica: refusing a non-loopback --api-addr without --token-file")
	}

	db, err := hopper.Open(ctx, roDSN, "hopper-replica")
	if err != nil {
		return fmt.Errorf("serve-replica: open: %w", err)
	}
	defer db.Close()

	// Fail closed: prove the read-only session guard actually took before
	// serving a single request. A DSN typo here must be fatal, not a warning.
	if err := verifyReadOnlySession(ctx, db); err != nil {
		return err
	}

	// Now that read-only is proven rather than assumed: this process executes
	// no write path, so nothing in it ever invalidates a cached lookup and the
	// TTL becomes the whole staleness bound. Not a flag — the guard above is a
	// better witness than an operator remembering one.
	db.ServesReplica()

	api := &apiServer{
		hopperStart: time.Now().UTC(),
		db:          db,
		tracker:     newWorkerTracker(),
		readOnly:    true,
	}
	if *storeSchema != "" && db.Pool() != nil {
		st, pool, serr := openStore(ctx, roDSN, *storeSchema, defaultStoreMaxConns)
		if serr != nil {
			return fmt.Errorf("serve-replica: %w", serr)
		}
		defer pool.Close()
		api.results = st
		slog.Info("verdict store open", "schema", *storeSchema)
	}
	if *relayTo != "" {
		relay, rerr := newWriteRelay(*relayTo, *relayTokenFile)
		if rerr != nil {
			return fmt.Errorf("serve-replica: %w", rerr)
		}
		api.relay = relay
	}
	if *dataDir != "" {
		root, rerr := filepath.EvalSymlinks(*dataDir)
		if rerr != nil {
			return fmt.Errorf("serve-replica: resolve --data: %w", rerr)
		}
		api.dataRoot = root
		api.allowedDirs = []string{root}
	}
	api.ready.Store(true)

	mux := http.NewServeMux()
	api.registerAPI(mux)
	mux.Handle("GET /_/metrik", obs.MetricsHandler())
	// The same auth-exempt probe trio the primary serves, so monitoring needs
	// no per-flavor configuration. /_/ready proves the one thing this service
	// exists to do — answer lookups from the replica DB — with a bounded ping.
	mux.HandleFunc("GET /_/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok")) //nolint:errcheck // best-effort HTTP response
	})
	mux.HandleFunc("GET /_/ready", func(w http.ResponseWriter, r *http.Request) {
		pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := db.Pool().Ping(pingCtx); err != nil {
			http.Error(w, "replica database unreachable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok")) //nolint:errcheck // best-effort HTTP response
	})
	if err := obs.PoolStats("hopper-replica", db.Pool()); err != nil {
		slog.Warn("serve-replica: pool stats registration", "error", err)
	}

	handler := recoverMiddleware(obs.Middleware(authMiddleware(apiToken, agentMiddleware(mux))))
	slog.Info("read-only replica API listening",
		"addr", *apiAddr, "authenticated", apiToken != nil, "bytes", api.dataRoot != "",
		"relay", *relayTo)
	srv := &http.Server{Addr: *apiAddr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		// WithoutCancel, not Background: the drain must outlive the cancellation
		// that triggered it, but keeping the parent's values means the shutdown
		// still carries this process's trace and logging context.
		shCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx) //nolint:errcheck // best-effort drain on signal
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve-replica: %w", err)
	}
	return nil
}

// forceReadOnlyDSN appends default_transaction_read_only=on to a postgres URL's
// options, preserving any options already present.
func forceReadOnlyDSN(dsn string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", fmt.Errorf("--db must be a postgres:// DSN (got %q)", dsn)
	}
	q := u.Query()
	opts := strings.TrimSpace(q.Get("options") + " -c default_transaction_read_only=on")
	q.Set("options", opts)
	// url.Values.Encode spells a space as '+', which pgx >= 5.11 (like libpq)
	// passes through literally: the server then sees a startup option named
	// "+default_transaction_read_only" and refuses the connection. Encode
	// already escapes a literal plus as %2B, so every remaining '+' is a space.
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return u.String(), nil
}

// verifyReadOnlySession confirms the pooled sessions really are read-only.
func verifyReadOnlySession(ctx context.Context, db *hopper.DB) error {
	var setting string
	if err := db.Pool().QueryRow(ctx,
		`SELECT current_setting('default_transaction_read_only')`).Scan(&setting); err != nil {
		return fmt.Errorf("serve-replica: verify read-only: %w", err)
	}
	if setting != "on" {
		return fmt.Errorf("serve-replica: sessions are NOT read-only (default_transaction_read_only=%q); refusing to serve", setting)
	}
	return nil
}

func cmdServe(ctx context.Context) error {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}

	f := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := f.String("dir", filepath.Join(home, ".hopper"), "data directory")
	port := f.Int("port", 5433, "listen port")
	parseFlags(f, os.Args[2:])

	pgdata := filepath.Join(*dir, "pgdata")
	p := strconv.Itoa(*port)

	// Initialize data directory if needed.
	if _, err := os.Stat(filepath.Join(pgdata, "PG_VERSION")); err != nil {
		slog.Info("initializing postgres")
		out, err := exec.CommandContext(ctx, "initdb",
			"-D", pgdata,
			"--auth=trust",
			"--no-locale",
			"-E", "UTF8",
		).CombinedOutput()
		if err != nil {
			return fmt.Errorf("initdb: %w\n%s", err, out)
		}
	}

	// Start postgres in foreground. Ctrl-c sends SIGINT to the process
	// group, which postgres handles as a graceful shutdown.
	pg := exec.CommandContext(ctx, "postgres", "-D", pgdata, "-p", p)
	pg.Stdout = os.Stdout
	pg.Stderr = os.Stderr
	if err := pg.Start(); err != nil {
		return fmt.Errorf("start postgres: %w", err)
	}

	// Wait for readiness.
	ready := false
	for range 30 {
		if exec.CommandContext(ctx, "pg_isready", "-p", p, "-h", "localhost", "-q").Run() == nil {
			ready = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !ready {
		killProcessBestEffort("failed to kill postgres after readiness timeout", pg.Process)
		return errors.New("postgres did not become ready within 15s")
	}

	// Create database (ignore "already exists" error).
	createdb := exec.CommandContext(ctx, "createdb", "-p", p, "-h", "localhost", "hopper")
	if err := createdb.Run(); err != nil {
		slog.Debug("createdb returned non-fatal error", "error", err)
	}

	// Run migrations.
	dsn := fmt.Sprintf("postgres://localhost:%s/hopper", p)
	db, err := hopper.Open(ctx, dsn, "hopper-migrate")
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	if err := db.Migrate(ctx); err != nil {
		db.Close()
		return fmt.Errorf("migrate: %w", err)
	}
	db.Close()

	slog.Info("hopper ready", "dsn", dsn)

	waitCmdBestEffort("postgres exited", pg)
	return nil
}

func cmdInit(ctx context.Context) error {
	f := flag.NewFlagSet("init", flag.ExitOnError)
	dsn := f.String("db", "", "database (postgres:// DSN or sqlite file path)")
	replica := f.Bool("replica", false,
		"target is a legacy-table replica: build the training indexes rather than the primary-only ones "+
			"(a verdict replica keeps every index store/schema.sql defines; see scripts/replica)")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	// Set before Migrate: the policy is read while the migration list is
	// partitioned, so flipping it afterwards would be too late to matter.
	db.SetReplicaIndexPolicy(*replica)
	if err := db.Migrate(ctx); err != nil {
		return err
	}
	slog.Info("schema up to date", "replica_index_policy", *replica)
	return nil
}

func cmdImport(ctx context.Context) error {
	f := flag.NewFlagSet("import", flag.ExitOnError)
	dstDSN := f.String("db", "", "destination database")
	srcDSN := f.String("from", "", "source database")
	afterSample := f.Int64("after", 0, "resume after this source sample ID (from progress logs)")
	afterReport := f.Int64("after-report", 0, "resume after this source report ID (from progress logs)")
	parseFlags(f, os.Args[2:])

	if *srcDSN == "" {
		return errors.New("pass --from (source database)")
	}

	dst, err := openDB(ctx, *dstDSN)
	if err != nil {
		return err
	}
	defer dst.Close()
	slog.Info("running schema migrations on destination")
	if err := dst.Migrate(ctx); err != nil {
		return err
	}

	slog.Info("opening source database", "dsn", *srcDSN)
	src, err := hopper.Open(ctx, *srcDSN, "hopper-copy-src")
	if err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	defer src.Close()

	slog.Info("starting transfer", "resume_after_sample", *afterSample, "resume_after_report", *afterReport)
	samples, reports, err := hopper.TransferSamples(ctx, dst, src, *afterSample, *afterReport)
	if err != nil {
		return err
	}
	slog.Info("transfer complete", "samples", samples, "reports", reports)
	return nil
}

func cmdIngestReports(ctx context.Context) error {
	f := flag.NewFlagSet("ingest-reports", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	dir := f.String("dir", "reports", "directory containing cyclotron reports named <sha256>.md")
	reportType := f.String("type", "re", "report type to store")
	provider := f.String("provider", "cyclotron", "report provider name")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return err
	}

	stats, err := db.IngestReportsDir(ctx, *dir, *reportType, *provider)
	if err != nil {
		return err
	}
	slog.Info("report ingest complete",
		"dir", *dir,
		"type", *reportType,
		"scanned", stats.Scanned,
		"inserted", stats.Inserted,
		"skipped_existing", stats.SkippedExisting,
		"skipped_missing_sample", stats.SkippedMissingSample,
		"skipped_invalid", stats.SkippedInvalid)
	return nil
}

func cmdReset(ctx context.Context) error {
	f := flag.NewFlagSet("reset", flag.ExitOnError)
	dsn := f.String("db", "", "database (postgres:// DSN or sqlite file path)")
	keepCache := f.Bool("keep-cache", false, "keep the local hash cache (default: deleted so next load re-hashes every file)")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	slog.Info("deleting all samples, sample_locations, and reports")
	if err := db.DeleteAll(ctx); err != nil {
		return err
	}

	// The hash cache maps (dev,inode,size,mtime) → (sha256, inserted).
	// After a DB reset, every entry still says "inserted=true", so the
	// walker would skip inserting any file it's hashed before. Drop the
	// cache — both the current XDG-compliant location and the legacy
	// ~/.hopper/hashcache.db (in case the migration hasn't happened yet
	// on this machine).
	if !*keepCache {
		paths := []string{filepath.Join(xdgCacheDir(), "hashcache.db")}
		if home, err := os.UserHomeDir(); err == nil {
			paths = append(paths, filepath.Join(home, ".hopper", "hashcache.db"))
		}
		for _, p := range paths {
			if err := os.Remove(p); err == nil {
				slog.Info("cleared hash cache", "path", p)
			} else if !errors.Is(err, os.ErrNotExist) {
				slog.Warn("could not remove hash cache", "path", p, "error", err)
			}
			for _, ext := range []string{"-wal", "-shm"} {
				_ = os.Remove(p + ext) //nolint:errcheck // best-effort cleanup
			}
		}
	}

	slog.Info("reset complete")
	return nil
}

func cmdLoad(ctx context.Context) error { //nolint:nolintlint,revive,maintidx,gocognit // complex command setup function.
	f := flag.NewFlagSet("load", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	dataDir := f.String("data", "",
		"data directory containing bad/, good/, sighted/, inconclusive/, dual-use/, incoming/, pending/, review/, or legacy pool subdirectories")
	source := f.String("source", hopper.SourceFilesystem,
		"source tag for top-level rows this walk inserts that no collector already recorded "+
			"(default \"fs\"; forager direct-inserts its own rows as \"forager\")")
	// Deprecated: serving no longer prunes. Pruning location rows for gone files
	// moved to the `hopper prune` subcommand so the ingest loop is never
	// destructive and a partial mirror can't mark present-in-corpus files missing.
	// Accepted (and ignored) so older unit files that still pass it keep booting.
	_ = f.Bool("prune-missing-paths", false, "deprecated no-op; run `hopper prune` instead")
	// Set when this host's data root deliberately does not hold the full corpus
	// (e.g. the historical samples are unavailable). Treats local disk as non-
	// authoritative: locally-absent files are never marked skip='missing', so they
	// stay trainable and the marking never replicates. Reconcile still relabels
	// pool moves among the present files. New/present files still ingest normally.
	datasetIncomplete := f.Bool("dataset-incomplete", false,
		"data root does not hold the full sample set; do not mark locally-absent "+
			"files missing (reconcile still relabels local pool moves)")
	var requiredMounts stringListFlag
	f.Var(&requiredMounts, "require-mount",
		"pool path below --data that must be an active mountpoint before absence is authoritative; may be repeated or comma-separated")
	hashWorkers := f.Int("hash-workers", 8, "concurrent hash/insert workers for file walking")
	cleaveBinFlag := f.String("cleave", "cleave", "path to cleave binary (used for file enumeration)")
	postdocBin := f.String("postdoc", "postdoc", "path to the postdoc worker binary (pass empty to disable)")
	litmusWorkers := f.Int("workers", 56, "concurrent analysis workers for the local postdoc worker (0 = auto: min(2, cores/2))")
	// Remote postdoc workers self-register via the pull API.
	postdocLLM := f.String("postdoc-llm", os.Getenv("SCAN_LLM"),
		"OpenAI-compatible endpoint for the local postdoc worker's interpreter, as the remote fleet runs it "+
			"(defaults to $SCAN_LLM; empty disables the pass and stores no llm_result)")
	maxRSSGB := f.Int("max-memory-gb", 48,
		"local postdoc worker RSS limit in GB, forwarded as --max-rss-gb (0 = auto: let postdoc self-throttle, -1 = disable in-process throttling)")
	rescan := f.Bool("rescan", false, "re-analyze samples that already have litmus results")
	// 90 days (2026-09-15, widened from 75). This is the whole rescan rubric —
	// the tier sorts oldest-first and asks nothing else — so the number is a
	// throughput budget, not a freshness opinion: one cycle costs
	// servable_rows / 90 rescans a day. Measured against production: 8.75M
	// servable rows, so ~97k/day, against a top-level rescan rate already
	// running at ~544k/day. Roughly a sixth of the re-analysis the fleet does
	// anyway, and it REPLACES the old 30-day cutoff rather than adding to it.
	// The standing backlog past 90 days was 3.21M rows.
	//
	// A sample cited in a feed does not wait for this: the sighted tier claims
	// it at the top of the ladder, on a deadline set by the registry.
	rescanAge := f.Duration("rescan-age", 90*24*time.Hour, "minimum age since last analysis before a sample is eligible for rescan")
	noCache := f.Bool("no-cache", false, "disable hash cache (re-read every file)")
	noCleaveValidate := f.Bool("no-cleave-validate", false,
		"start the local postdoc worker without first running `cleave validate` over the whole rule set, which takes "+
			"minutes; for tests and development, never production")
	rulesFeed := f.String("rules-feed", defaultRulesFeed,
		"rule feed for cleave and the local postdoc worker: "+strings.Join(rulesFeeds, ", ")+
			"; the paid feeds need the service user's saved login")
	noRulesUpdate := f.Bool("no-rules-update", false,
		"never fetch rules or models: the local postdoc worker runs with --no-update on the installed bundles, "+
			"and a failed cleave validate is not repaired by update-rules; for offline tests")
	maxAnalyzed := f.Int("max-analyzed", 0, "stop after N successful analyses (0 = unlimited)")
	experimentTag := f.String("experiment-tag", "", "label for experiment comparison")
	// Off by default: --verbose makes the worker log a DEBUG line per analyzed
	// file, which runs 0.5-1.3 GB per spawn. That buries the crash tail hopper
	// attaches to its own logs (large enough that remote OTLP log sinks have
	// rejected the push: "structured metadata too large") and filled the state
	// dir with 14 GB on 2026-08-10. Turn it on deliberately when debugging a worker.
	litmusVerbose := f.Bool("postdoc-verbose", false, "enable debug logging in the local postdoc worker")
	// Two listeners, so each one carries a single access policy end to end and
	// a route added later cannot inherit the wrong one. The API is the tunnel
	// origin and requires a bearer token; the HTML dashboard has no token to
	// present from a browser, so it is never the tunnel origin — but it is
	// read-only and useless bound to loopback on a headless master, so it
	// binds every interface and relies on the network around it. Pass
	// --dashboard-addr 127.0.0.1:8082 (or --local) to put it back on loopback.
	// Loopback by default: this listener serves /v1/intake/upload, /v1/files and
	// /data, and is unauthenticated unless --token-file is passed, so an
	// ad-hoc `hopper load` must not put it on every interface by accident. A
	// master serving remote workers sets the address explicitly — the deploy
	// scripts pass --api-addr 0.0.0.0:8081 — and a tunnel origin terminates on
	// loopback anyway.
	apiAddr := f.String("api-addr", "127.0.0.1:8081", "work API listen address; pass 0.0.0.0:8081 to serve remote workers (empty to disable)")
	dashAddr := f.String("dashboard-addr", "0.0.0.0:8082", "web dashboard listen address; it has no authentication, so pass "+
		"127.0.0.1:8082 to keep it on loopback (empty to disable)")
	tokenFile := f.String("token-file", "", "file holding the bearer token the API requires; empty serves the API unauthenticated")
	pprofAddr := f.String("pprof-addr", "127.0.0.1:6060", "net/http/pprof listen address; loopback-only by default (empty to disable)")
	localOnly := f.Bool("local", false, "listen only on loopback for dashboard and worker API")
	maxFileMB := f.Int64("max-file-size", defaultMaxFileSize/(1024*1024), "skip files larger than this many MiB")
	reportsDir := f.String("reports-dir", "", "cyclotron reports directory to ingest (<sha>.md, optional)")
	storeSchema := f.String("store", "verdict",
		"schema holding the verdict tables (created when empty); the walk, results, claims and triage use them. "+
			"Empty, or a SQLite --db, uses the legacy tables instead")
	resultSlots := f.Int("result-slots", min(32, max(2, runtime.NumCPU())),
		"maximum concurrent result uploads including decoding and storage")
	storeMaxConns := f.Int("store-max-conns", int(defaultStoreMaxConns),
		"maximum PostgreSQL connections for the verdict Store")
	var forceRescanDirs stringListFlag
	f.Var(&forceRescanDirs, "force-rescan", "directory prefix to force re-analysis for; may be repeated or comma-separated")
	// Maintenance lever, born 2026-08-21: the startup walk's staging upserts and
	// a background CREATE INDEX CONCURRENTLY contend for the same saturated
	// samples/sample_locations I/O, and the only way to keep hopper serving
	// (its migration goroutine IS the index build) while shedding the walk load
	// was to not have a switch. Now there is one.
	pauseWalk := f.Bool("pause-walk", false,
		"serve workers, results, and migrations but run no corpus walks (initial, ingest, or reconcile); "+
			"for maintenance windows — new files on disk are not ingested while set")
	// The only way past the once-a-day guard, and deliberately the only way: a
	// full pass is expensive enough that starting one has to be something
	// somebody asked for rather than something a restart can cause.
	forceWalk := f.Bool("force-walk", false,
		"run a full reconcile walk on this start even if one already ran today; "+
			"the once-a-day guard exists because a full pass can outlast the gap between restarts")
	parseFlags(f, os.Args[2:])
	if !slices.Contains(rulesFeeds, *rulesFeed) {
		return fmt.Errorf("--rules-feed %q: want one of %s", *rulesFeed, strings.Join(rulesFeeds, ", "))
	}
	if *resultSlots < 2 {
		return errors.New("--result-slots must be at least 2")
	}
	if *storeMaxConns < 1 || *storeMaxConns > 1<<31-1 {
		return errors.New("--store-max-conns must be a positive 32-bit integer")
	}
	explicitPostdocBin := flagWasSet(f, "postdoc")
	explicitCleaveBin := flagWasSet(f, "cleave")
	if flagWasSet(f, "prune-missing-paths") {
		slog.Warn("--prune-missing-paths is deprecated and ignored; serving no longer prunes — run `hopper prune` instead")
	}

	if *maxFileMB > 0 {
		maxFileSize = *maxFileMB * 1024 * 1024
	}
	if *localOnly {
		*apiAddr = localListenAddr(*apiAddr)
		*dashAddr = localListenAddr(*dashAddr)
	}
	if *apiAddr != "" && *apiAddr == *dashAddr {
		return fmt.Errorf("--api-addr and --dashboard-addr are both %s; they are separate listeners with "+
			"separate access policies (the API requires a token, the dashboard does not)", *apiAddr)
	}

	// Fail closed: an operator who asked for authentication must never get an
	// open API because the token file went missing.
	var apiToken *tokenDigest
	if *tokenFile != "" {
		var err error
		if apiToken, err = loadTokenDigest(*tokenFile); err != nil {
			return err
		}
	}

	if *dataDir == "" {
		return errors.New("pass --data <directory> (expects sample pool subdirectories such as incoming/, pending/, or review/)")
	}

	// Resolve symlinks and make absolute early so that all paths derived
	// from dataDir (loadDirs, DB rows, API prefix stripping) are consistent.
	if resolved, err := filepath.EvalSymlinks(*dataDir); err == nil {
		*dataDir = resolved
	}
	if abs, err := filepath.Abs(*dataDir); err == nil {
		*dataDir = abs
	}
	requiredReconcileMounts = append(requiredReconcileMounts[:0], requiredMounts...)
	if err := validateRequiredMounts(*dataDir, requiredReconcileMounts); err != nil {
		return fmt.Errorf("sample storage is not authoritative: %w", err)
	}

	cleaveBinary = *cleaveBinFlag

	// Start the web dashboard first so it's reachable while everything
	// else is still initializing. configure() is called inside loadAll
	// once the session state is ready.
	// Create shared HTTP mux for dashboard + work API.
	// API handlers are registered immediately so workers connecting during
	// startup get a clean 503 instead of the dashboard's HTML.
	// pprof on a dedicated loopback listener — never the public dashboard mux.
	// net/http/pprof registers on http.DefaultServeMux, which nothing else
	// serves, so the profiles are reachable only from the host (or an SSH
	// tunnel). Critical for diagnosing heap/goroutine growth without a redeploy.
	if *pprofAddr != "" {
		pprofSrv := &http.Server{Addr: *pprofAddr, Handler: http.DefaultServeMux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := pprofSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Warn("pprof listener stopped", "addr", *pprofAddr, "error", err)
			}
		}()
		go func() { <-ctx.Done(); _ = pprofSrv.Close() }() //nolint:errcheck // best-effort shutdown
		slog.Info("pprof listening", "addr", *pprofAddr)
	}

	apiMux := http.NewServeMux()
	tracker := newWorkerTracker()
	// The shared result-ingestion budget. Workers get all but the reserved
	// slots; renewals may use any of them.
	//
	// 32 (2026-08-23, from 16 via 24): the two constraints that set 16 both cleared.
	// The 16->24 step cut sheds ~40% with zero insert-latency inflation (mean kept
	// falling, 2300->2172ms) and rpool stayed sub-ms, so the remaining headroom
	// supports a second step while the Optane index tablespace is pending.
	// Memory: the cap guarded a box at 5 GB free / 48 GB laundry; smaug now
	// runs 256 GB with ~124 GB reclaimable and ~1 GB laundry, so at the ~2 GB
	// worst case per slot, +8 slots risks ~16 GB against that headroom.
	// Store duration: "more slots don't help" was measured against a
	// saturated single-device pool at 99-100%b and 3-4 s stores; the pool is
	// now a mirrored pair at ~0.1 ms / no queue wait, and the post-index-diet
	// store mean is ~1.7-2.3 s, while renew-lane sheds (lost forever, unlike
	// worker sheds which retry) still fire thousands per hour.
	// 64 was tried 2026-08-23 and reverted: shed rate and insert mean were
	// unchanged vs 32 while Active memory grew 6->61 GB holding idle
	// envelopes — past ~32 the constraint is store duration, not slots.
	//
	// This is still a count where the risk is bytes; a large-result lane, or
	// admission on declared body size, would bound the thing that actually
	// runs out. Until then, keep this in step with the memory the host can
	// actually spare.
	// 32 (2026-08-23) after sweeping 16/24/32/40/64. Accepted-per-minute peaked
	// at 32 (16:140, 24:206, 32:258, 40 and 64 both lower), and
	// hopper.result_phase.seconds explains why raising it cannot help: 97% of
	// held slot-time is the store phase, and worker-lane stores average ~175 s
	// because concurrent member upserts block each other, hit the publisher's
	// 10 s lock_timeout, and retry — for up to resultStoreTimeout. More slots
	// means more concurrent upserts, more blocking, longer stores, so the knob
	// is self-defeating past the point where the store path saturates. The next
	// real gains are in store duration (lock contention in the member upsert;
	// index-descent I/O), not here.
	// Cap concurrent archive-member extractions to the CPU count (decompression
	// is CPU-bound), clamped so a many-core host can't pile up unbounded disk
	// spooling from a request burst.
	api := &apiServer{
		tracker:     tracker,
		hopperStart: time.Now().UTC(),
		extractSem:  make(chan struct{}, min(16, max(2, runtime.NumCPU()))),
		// Result ingestion is memory-bound (each store expands an envelope to
		// several times its size), not CPU-bound, so cap it tighter than
		// extraction: enough for steady throughput, low enough that a burst of
		// large archive results can't blow up the heap.
		resultSem: make(chan struct{}, *resultSlots),
		// Worker results take a slot from this smaller pool as well, which
		// keeps resultReservedSlots of resultSem available to `serve --hopper`
		// renewals. A worker result that is shed goes back on the queue and is
		// dispatched again; a shed renewal is gone for good, so the two must
		// not compete on equal terms. See laneRenew in api.go.
		workerResultSem: make(chan struct{}, *resultSlots-min(resultReservedSlots, *resultSlots-1)),
	} // db, progress, and allowedDirs are set after initialization
	slog.Info("result admission configured", "slots", cap(api.resultSem), "worker_slots", cap(api.workerResultSem))
	api.registerLoadAPI(apiMux)
	apiMux.HandleFunc("GET /_/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok")) //nolint:errcheck // best-effort HTTP response
	})
	apiMux.HandleFunc("GET /_/ready", func(w http.ResponseWriter, _ *http.Request) {
		if !api.ready.Load() {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		if err := validateRequiredMounts(api.dataRoot, api.requiredMounts); err != nil {
			slog.Error("readiness failed: sample storage is not authoritative", "error", err)
			http.Error(w, "sample storage unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready")) //nolint:errcheck // best-effort HTTP response
	})
	apiMux.Handle("GET /_/metrik", obs.MetricsHandler())

	// The API listener: the tunnel origin, and the only one that authenticates.
	// Auth sits inside obs.Middleware so rejected requests are still traced and
	// counted, and inside recoverMiddleware so a panic anywhere is logged. The
	// user-agent check sits inside auth: only a caller holding the token learns
	// it must also name itself.
	if *apiAddr != "" {
		handler := recoverMiddleware(obs.Middleware(authMiddleware(apiToken, agentMiddleware(apiMux))))
		if err := startHTTPServer(ctx, *apiAddr, handler); err != nil {
			return fmt.Errorf("work API: %w", err)
		}
		slog.Info("work API listening", "addr", *apiAddr, "authenticated", apiToken != nil)
	}

	// The dashboard listener: no token — a browser cannot present one — so it
	// is never the tunnel origin, and a non-loopback bind is warned about
	// below.
	var wd *webDashboard
	if *dashAddr != "" {
		wd = &webDashboard{}
		dashMux := http.NewServeMux()
		dashMux.HandleFunc("GET /workers.json", wd.workersJSON)
		dashMux.HandleFunc("/", wd.handler)
		if err := startHTTPServer(ctx, *dashAddr, recoverMiddleware(obs.Middleware(dashMux))); err != nil {
			slog.Warn("web dashboard disabled", "error", err)
			wd = nil
		} else {
			slog.Info("web dashboard listening", "addr", *dashAddr)
			// Publish the dashboard's numerics at /_/metrik. Registered now;
			// the callback no-ops until the load session is configured.
			if err := wd.enableMetrics(); err != nil {
				slog.Warn("dashboard metrics disabled", "error", err)
			}
		}
	}
	// Feed the systemd watchdog (no-op outside a watchdog-armed unit). Started
	// after the listener so the self-probe tests a socket that should exist.
	// It probes /healthz, which lives on the API listener.
	go runSDWatchdog(ctx, *apiAddr)
	// Carve the delegated workers/ cgroup before anything spawns children, so
	// litmus and cleave land under the kernel-enforced budget from the start.
	setupWorkerCgroup(*maxRSSGB)
	wd.beginStage("discover", "Discovering label directories")

	// Discover label directories under --data. bad/, good/, sighted/ and
	// inconclusive/ and dual-use/ map to classification labels. Legacy purgatory/
	// is read as inconclusive. pending/, review/, legacy unknown/,
	// and incoming/ are workflow/storage roots for unclassified samples.
	var loadDirs []struct{ dir, label string }
	for _, entry := range []struct{ name, label string }{
		{"bad", "bad"},
		{"good", "good"},
		{"sighted", "sighted"},
		{inconclusivePool, "inconclusive"},
		{dualUsePool, "dual-use"},
		{purgatoryPool, "inconclusive"},
		{pendingPool, "unknown"},
		{reviewPool, "unknown"},
		{legacyUnknownPool, "unknown"},
		{uploadBucket, "unknown"},
	} {
		dir := filepath.Join(*dataDir, entry.name)
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			loadDirs = append(loadDirs, struct{ dir, label string }{dir, entry.label})
		}
	}
	if len(loadDirs) == 0 {
		const pools = "bad/, good/, sighted/, inconclusive/, dual-use/, purgatory/, pending/, review/, unknown/, incoming/"
		err := fmt.Errorf("no sample pool subdirectories found in %s (expected %s)", *dataDir, pools)
		wd.failStage("discover", err.Error())
		return err
	}
	wd.endStage("discover")

	prepStart := time.Now()

	// Rebuild sibling tools only when Hopper is using the default tool names.
	// If the caller supplied --postdoc or --cleave, that path is authoritative
	// and should not be shadowed by `make install` into another location.
	litmusBuildCh := make(chan struct{}, 1)
	cleaveBuildCh := make(chan struct{}, 1)
	go func() {
		if explicitPostdocBin {
			slog.Info("skipping postdoc rebuild for explicit binary", "bin", *postdocBin)
		} else {
			wd.beginStage("build.postdoc", "Building postdoc worker")
			updateSiblingTool(ctx, "postdoc", "../postdoc")
			wd.endStage("build.postdoc")
		}
		litmusBuildCh <- struct{}{}
	}()
	go func() {
		if explicitCleaveBin {
			slog.Info("skipping cleave rebuild for explicit binary", "bin", *cleaveBinFlag)
		} else {
			wd.beginStage("build.cleave", "Building cleave")
			updateSiblingTool(ctx, "cleave", "../cleave")
			wd.endStage("build.cleave")
		}
		cleaveBuildCh <- struct{}{}
	}()
	<-litmusBuildCh
	<-cleaveBuildCh

	// Postdoc refreshes scan's rules and models through its worker startup path.
	// Cleave-traits validation remains a retrying gate in superviseLocalWorker.

	// Start the local postdoc worker under a supervisor that never gives
	// up: it waits for cleave traits to validate, starts the worker, and lets
	// Monitor restart it on every crash — all in the background, so a flaky local
	// worker never blocks ingestion (remote workers keep running). Failures
	// surface on the dashboard banner via the server's published health.
	var litmus *litmusServer
	if *postdocBin != "" {
		// Local worker always connects to the API over loopback. Replace
		// 0.0.0.0 with 127.0.0.1 since 0.0.0.0 is a bind address, not a
		// destination. It authenticates like any other client — loopback is not
		// exempt — reading the token from ~/.tok/hopper in the service
		// account's home, which it inherits through the environment.
		hopperURL := "http://127.0.0.1:8081"
		if *apiAddr != "" {
			addr := *apiAddr
			if after, ok := strings.CutPrefix(addr, "0.0.0.0:"); ok {
				addr = "127.0.0.1:" + after
			}
			hopperURL = "http://" + addr
		}
		// Informational, not a fault: interpretation is optional. Worth one line because
		// the missing_llm tier stamps each sample it offers, so a local worker
		// with no endpoint quietly retires rows it could never describe.
		if *postdocLLM == "" {
			slog.Info("no LLM endpoint configured (--postdoc-llm / $SCAN_LLM); the local worker "+
				"will store no llm_result",
				"reset", "UPDATE samples SET llm_attempted_at = NULL WHERE llm_result IS NULL")
		}
		litmus = newLitmusServer(litmusConfig{
			Bin:        *postdocBin,
			HopperURL:  hopperURL,
			DataDir:    *dataDir,
			LLMURL:     *postdocLLM,
			MaxRSSGB:   *maxRSSGB,
			MaxWorkers: *litmusWorkers,
			Verbose:    *litmusVerbose,
			Feed:       *rulesFeed,
			NoUpdate:   *noRulesUpdate,
		})
		litmus.tracker = tracker
		litmus.workerName = "local"
		litmus.setHealth(false, "starting", "")
		defer litmus.Stop()
		go superviseLocalWorker(ctx, litmus, *cleaveBinFlag, !*noCleaveValidate)
	}

	// Run independent startup work in parallel: hash cache load, DB
	// connect+migrate, and file enumeration alongside litmus startup.
	var dirNames []string
	for _, d := range loadDirs {
		dirNames = append(dirNames, d.label)
	}
	attrs := []any{
		"data", *dataDir,
		"labels", dirNames,
		"workers", *hashWorkers,
		"rescan", *rescan,
		"cache", !*noCache,
		"max_analyzed", *maxAnalyzed,
		"experiment", *experimentTag,
	}
	attrs = append(attrs, runtimeIdentityAttrs()...)
	slog.Info("load starting", attrs...)

	// Start file enumeration early — cleave iter-files doesn't need the
	// hash cache or database, so overlap it with those slower init steps.
	// Not under --pause-walk: loadAll will never consume these, and while a
	// parked producer is harmless, enumerating a corpus nobody reads isn't.
	fileChs := make([]enumerationStream, len(loadDirs))
	if !*pauseWalk {
		for i, d := range loadDirs {
			fileChs[i] = startEnumeration(ctx, d.dir, time.Time{}) // full enumeration on startup
		}
	}

	type cacheResult struct {
		cache *hashCache
		err   error
	}
	cacheCh := make(chan cacheResult, 1)
	go func() {
		if *noCache {
			cacheCh <- cacheResult{}
			return
		}
		wd.beginStage("cache.load", "Loading hash cache")
		c, err := openHashCache(ctx, hashCachePath())
		if err != nil {
			slog.Warn("hash cache load failed; continuing without it", "error", err, "path", hashCachePath())
			wd.failStage("cache.load", err.Error())
		} else {
			wd.endStage("cache.load")
		}
		cacheCh <- cacheResult{cache: c, err: err}
	}()

	type dbResult struct {
		db           *hopper.DB
		buildIndexes func(context.Context) error
		err          error
	}
	dbCh := make(chan dbResult, 1)
	dbStart := time.Now()
	var dbPhase atomic.Value
	dbPhase.Store("queued")
	dbPhaseString := func() string {
		if phase, ok := dbPhase.Load().(string); ok {
			return phase
		}
		return "unknown"
	}
	go func() {
		dbPhase.Store("connecting")
		slog.Info("database startup task started", "phase", dbPhaseString())
		wd.beginStage("db.connect", "Connecting to database")
		d, err := openDB(ctx, *dsn)
		if err != nil {
			wd.failStage("db.connect", err.Error())
			dbPhase.Store("connect failed")
			slog.Error("database connection failed", "elapsed", time.Since(dbStart), "error", err)
			dbCh <- dbResult{err: err}
			return
		}
		wd.endStage("db.connect")
		slog.Info("database connection established", "elapsed", time.Since(dbStart))
		dbPhase.Store("migrating schema")
		wd.beginStage("db.migrate", "Migrating database")
		slog.Info("running schema migrations")
		// Apply only the migrations needed before serving (schema, columns,
		// extensions). Index builds are returned and run in the background once
		// the API is up — building a new index on the multi-million-row samples
		// table can take many minutes, and blocking startup on it strands every
		// worker with 503s for the duration.
		buildIndexes, err := d.MigrateServing(ctx)
		if err != nil {
			wd.failStage("db.migrate", err.Error())
			d.Close()
			dbPhase.Store("migration failed")
			slog.Error("schema migrations failed", "elapsed", time.Since(dbStart), "error", err)
			dbCh <- dbResult{err: err}
			return
		}
		wd.endStage("db.migrate")
		dbPhase.Store("complete")
		slog.Info("database startup task complete", "elapsed", time.Since(dbStart))
		dbCh <- dbResult{db: d, buildIndexes: buildIndexes}
	}()

	// Remote litmus workers now self-register via the pull API.
	// No dialing needed — they poll /v1/work/next when ready.

	// Collect results. Order doesn't matter — each blocks until ready.
	slog.Info("waiting for hash cache")
	cr := <-cacheCh
	var cache *hashCache
	if cr.err != nil {
		slog.Warn("hash cache unavailable, continuing without cache", "error", cr.err)
	} else {
		cache = cr.cache
		if cache != nil {
			defer cache.close(ctx)
		}
	}

	var dr dbResult
	select {
	case dr = <-dbCh:
	default:
		waitStart := time.Now()
		slog.Info("waiting for database connect/migrate task", "phase", dbPhaseString(), "already_elapsed", time.Since(dbStart))
		dr = <-dbCh
		slog.Info("database startup wait complete", "phase", dbPhaseString(), "waited", time.Since(waitStart), "total_elapsed", time.Since(dbStart))
	}
	if dr.err != nil {
		return dr.err
	}
	db := dr.db
	defer db.Close()
	slog.Info("database ready", "elapsed", time.Since(dbStart))

	// Only with a real pool: PoolStats' observable callback calls pool.Stat()
	// on every scrape, and pgxpool.(*Pool).Stat dereferences a nil receiver. On
	// the SQLite backend db.Pool() is nil, so registering here made the first
	// /_/metrik scrape panic inside the collector and return 500 for the whole
	// endpoint — taking every unrelated metric down with it.
	if pool := db.Pool(); pool != nil {
		if err := obs.PoolStats("hopper", pool); err != nil {
			slog.Warn("pool stats registration", "error", err)
		}
	}

	// Periodic pgxpool stats so saturation is visible. Without this, a
	// connection-starved pool looks like "the dashboard is slow" with no
	// further signal.
	go logPoolStatsLoop(ctx, db)

	forcePrefixes, err := normalizeForceRescanDirs(*dataDir, forceRescanDirs)
	if err != nil {
		return err
	}
	api.forceRescanPrefixes = forcePrefixes
	if len(forcePrefixes) > 0 {
		slog.Info("force rescan enabled", "paths", forcePrefixes, "since", api.hopperStart)
	}

	// Claims live in workerTracker (in-memory only), so a fresh process
	// starts with an empty claim set — nothing to clear here.

	// The local worker's check-ins update the canonical traits version directly;
	// postdoc manages rule refresh inside its worker process.

	loadCtx, loadCancel := context.WithCancel(ctx)
	defer loadCancel()

	// Wire the API server now that the DB is ready.
	var allowedDirs []string
	for _, d := range loadDirs {
		if resolved, err := filepath.EvalSymlinks(d.dir); err == nil {
			allowedDirs = append(allowedDirs, resolved)
		} else if abs, err := filepath.Abs(d.dir); err == nil {
			allowedDirs = append(allowedDirs, abs)
		}
	}
	// dataDir was already resolved (symlinks + absolute) at startup.
	api.db = db
	// The verdict tables are PostgreSQL's alone; a SQLite database (a
	// development corpus, the tests) keeps the legacy tables.
	if *storeSchema != "" && db.Pool() != nil {
		st, pool, err := openStore(ctx, *dsn, *storeSchema, int32(*storeMaxConns))
		if err != nil {
			return err
		}
		defer pool.Close()
		api.results = st
		if err := obs.PoolStats("hopper-store", pool); err != nil {
			slog.Warn("Store pool stats registration", "error", err)
		}
		slog.Info("verdict store open", "schema", *storeSchema, "max_conns", pool.Config().MaxConns)
	}
	api.dataRoot = *dataDir
	api.requiredMounts = append([]string(nil), requiredReconcileMounts...)
	api.datasetIncomplete = *datasetIncomplete
	api.allowedDirs = allowedDirs
	// Whether this process outlives the walk. Set before loadAll, which keys
	// its background tasks off it.
	api.serving = *apiAddr != ""

	// Nested-archive extraction spools intermediate containers to disk before
	// descending. The default temp location is often a tmpfs (RAM) under
	// PrivateTmp, which would put a multi-GB inner archive back in memory; keep
	// it on the data volume instead. Use the upload temp dir: it sits under the
	// service's one writable path (systemd ReadWritePaths=<uploadDir>), unlike
	// the samples root which another service owns and hopper cannot write. On
	// failure, leave the default in place — the WARN is the canary that the
	// spool fell back to tmpfs.
	if *dataDir != "" {
		spool := filepath.Join(*dataDir, uploadDir, ".tmp")
		if err := mkdirSharedAll(spool); err != nil {
			slog.Warn("nested-archive spool dir unavailable; using default temp (may be tmpfs)", "dir", spool, "error", err)
		} else {
			hopper.NestedSpoolDir = spool
		}
	}

	// Decompressed-parent cache: compressed-tar archives (tar.xz/zst/gz/bz2) are
	// not seekable, so without it every member fetch re-runs the whole
	// decompressor — the O(N×M) cost that exhausts extraction slots and times
	// clients out under a many-member workload. Cache the decompressed tar on the
	// data volume, keyed by parent SHA, so members decompress once. The build
	// holds an extraction slot; cache hits do not. Budget is operator-tunable;
	// zero disables it.
	if *dataDir != "" {
		total := envBytes("HOPPER_EXTRACT_CACHE_BYTES", defaultExtractCacheBytes)
		perEntry := envBytes("HOPPER_EXTRACT_CACHE_MAX_ENTRY_BYTES", defaultExtractCacheEntryBytes)
		cacheDir := filepath.Join(*dataDir, uploadDir, ".extract-cache")
		if ec, err := newExtractCache(cacheDir, total, perEntry, api.acquireExtract, api.releaseExtract); err != nil {
			slog.Warn("extract cache disabled; archive members will decompress per request", "dir", cacheDir, "error", err)
		} else if ec != nil {
			api.extractCache = ec
			defer ec.close()
			slog.Info("extract cache enabled", "dir", cacheDir, "budget_bytes", total, "max_entry_bytes", perEntry)
		}
	}

	api.SetTraitsVersion("")
	api.rescanAge = *rescanAge

	// Build deferred indexes in the background now that the API is serving.
	// On an established database these are ledger-skipped no-ops; a genuinely
	// new index warms up without blocking workers, who keep running on the
	// existing query plans until it becomes valid. Uses the root ctx (not
	// loadCtx) so a long build isn't cut short by load completion. Failures
	// (lock timeout behind a replica COPY, IO) retry inside buildIndexes;
	// they must never take the process down.
	if dr.buildIndexes != nil {
		go func() {
			if err := dr.buildIndexes(ctx); err != nil {
				slog.Warn("background index migration failed; queries may be slower until retry", "error", err)
			}
		}()
	}

	// Archive members are now persisted atomically with the parent in
	// StoreResult (the /v1/work/result handler), so there's no background expansion
	// pool to start or drain.

	// Reap orphaned upload temp files left by a previous crash. No-op when
	// the directory doesn't exist yet.
	api.sweepUploadTmp()

	// An unauthenticated API is open to anyone who can reach the socket. A
	// loopback bind is not evidence of safety: cloudflared terminates the
	// tunnel on loopback, putting the internet on the other side of it. So
	// warn whenever there is no token, wherever it is bound.
	if *apiAddr != "" && apiToken == nil {
		slog.Warn("no --token-file: /api/*, /v1/intake/upload, /v1/files, and /data are unauthenticated",
			"addr", *apiAddr,
			"recommendation", "pass --token-file, or run with --local on a host you trust")
	}
	if *dashAddr != "" && !isLoopbackAddr(*dashAddr) {
		slog.Warn("dashboard bound to non-loopback; it has no authentication of its own",
			"addr", *dashAddr,
			"recommendation", "keep it on a trusted network, or pass --dashboard-addr 127.0.0.1:8082 and "+
				"reach it over an SSH forward, or put an authenticating proxy in front")
	}

	slog.Info("load prep complete",
		"elapsed", time.Since(prepStart),
		"dirs", len(loadDirs),
		"allowed_dirs", len(allowedDirs),
		"local_litmus", litmus != nil,
		"cache", cache != nil,
		"next", "load samples")

	total := loadAll(loadCtx, loadCancel, db, litmus, tracker, api, cache,
		loadDirs, fileChs, *source, *hashWorkers, *rescan, *maxAnalyzed, *experimentTag, wd, *rescanAge, *pauseWalk, *forceWalk)
	if *reportsDir != "" {
		wd.beginStage("reports.ingest", "Ingesting reports")
		stats, err := db.IngestReportsDir(ctx, *reportsDir, "re", "cyclotron")
		if err != nil {
			slog.Error("report ingest failed", "error", err, "dir", *reportsDir)
			wd.failStage("reports.ingest", err.Error())
			return err
		}
		wd.endStage("reports.ingest")
		slog.Info("report ingest complete",
			"dir", *reportsDir,
			"scanned", stats.Scanned,
			"inserted", stats.Inserted,
			"skipped_existing", stats.SkippedExisting,
			"skipped_missing_sample", stats.SkippedMissingSample,
			"skipped_invalid", stats.SkippedInvalid)
	}
	servingAPI := api.serving
	slog.Info("file walk complete",
		"samples", total,
		"serving_api", servingAPI,
		"local_litmus", litmus != nil)

	// Serving never prunes: statting the tree to delete "missing" location rows is
	// wrong on a host that holds only part of the corpus, and even on the full
	// mirror it's a destructive maintenance step that shouldn't ride the ingest
	// loop. Pruning now lives in the explicit `hopper prune` subcommand.

	// Block while there is something useful to keep alive: the dashboard/API
	// for remote workers, or the local litmus worker process.
	if servingAPI || litmus != nil {
		slog.Info("load service running until interrupted",
			"serving_api", servingAPI,
			"local_litmus", litmus != nil)
		<-ctx.Done()
		slog.Info("load service shutting down", "reason", ctx.Err())
	} else {
		slog.Info("load service exiting after file walk",
			"reason", "no dashboard/API listener and no local litmus worker")
	}
	return nil
}

// loadProgress tracks counters across concurrent load workers.
type loadProgress struct { //nolint:govet // fields grouped by pipeline stage, not alignment
	// Enumeration phase.
	walked   atomic.Int64
	walkDone atomic.Bool

	// Hashing phase.
	hashed     atomic.Int64
	cacheHits  atomic.Int64
	tooSmall   atomic.Int64 // files below minFileSize
	tooLarge   atomic.Int64 // files above maxFileSize
	hashErrors atomic.Int64 // hash failures (subset of errors)

	// Insert phase.
	inserted atomic.Int64
	skipped  atomic.Int64
	markers  atomic.Int64 // files skipped due to misclassification markers
	queued   atomic.Int64 // items sent for analysis
	exploded atomic.Int64 // archive members inserted

	// Analysis phase.
	analyzed           atomic.Int64
	startAnalyzed      atomic.Int64 // analyzed total carried over from prior runs; session delta = analyzed - startAnalyzed
	analyzeDurationSum atomic.Int64
	analyzeDurationMax atomic.Int64
	analyzeDurationMin atomic.Int64 // initialized to math.MaxInt64
	scoreSum           atomic.Int64

	// Errors.
	errors atomic.Int64
	// insertFails counts failed inserts by cause (indexed by insertFailCause).
	// A subset of errors, broken out so lock-contention stalls are visible
	// apart from malformed input. See recordInsertFailure.
	insertFails [numInsertFailCauses]atomic.Int64
	errMu       sync.Mutex
	errs        []progressError
}

type progressError struct {
	At      time.Time
	Stage   string
	Message string
}

const maxProgressErrors = 5

func (p *loadProgress) recordErrorf(n int64, stage, format string, args ...any) {
	if p == nil {
		return
	}
	if n > 0 {
		p.errors.Add(n)
	}
	msg := fmt.Sprintf(format, args...)
	p.errMu.Lock()
	defer p.errMu.Unlock()
	p.errs = append(p.errs, progressError{
		At:      time.Now(),
		Stage:   stage,
		Message: msg,
	})
	if len(p.errs) > maxProgressErrors {
		p.errs = p.errs[len(p.errs)-maxProgressErrors:]
	}
}

// recordInsertFailure attributes n lost samples to the cause of err and rolls
// the failure into the error log. A batch insert fails all of its rows at once,
// so n is the row count of the failed statement: the per-cause counter reflects
// samples that did not land, not just the number of failed statements.
func (p *loadProgress) recordInsertFailure(n int64, err error) {
	if p == nil {
		return
	}
	cause := classifyInsertFailure(err)
	if n > 0 {
		p.insertFails[cause].Add(n)
	}
	p.recordErrorf(n, "insert", "insert (%s): %v", cause, err)
}

func (p *loadProgress) recentErrors() []progressError {
	if p == nil {
		return nil
	}
	p.errMu.Lock()
	defer p.errMu.Unlock()
	out := make([]progressError, len(p.errs))
	copy(out, p.errs)
	return out
}

const (
	// 500, down from 2000 (2026-08-22): the batch upsert takes ON CONFLICT row
	// locks on every sha in the batch, and result stores share those rows
	// (archive members are usually also on-disk files), so batch size is
	// directly the width of the lock window concurrent stores can queue
	// behind. 2000-row batches ran multi-second and showed up as 70% of DB
	// time with 10-deep lock convoys; 500 keeps COPY amortization while
	// cutting the worst-case hold to a quarter. Pairs with the two-transaction
	// split in insertSampleBatchPG, which stops the fan-out writes from
	// extending the hold further.
	loadBatchSize = 500
	// Skip trivially small files (markers, empty, etc.). Stricter than the
	// hopper.MinSampleSize floor every ingest path shares, and deliberately so:
	// a corpus walk sees the marker files the pools are full of.
	minFileSize = 13
	// 20 GiB — admit full OS images (ISO/UDF, DMG) from the os-image feed;
	// cleave streams-to-temp and workers are memory-scheduled.
	defaultMaxFileSize = 20 * 1024 * 1024 * 1024
)

// reconcileDoneKey stores, in hopper_kv, when the last full reconcile pass
// began (RFC3339), written once that pass has finished. It is per-cluster
// state and deliberately not replicated.
const reconcileDoneKey = "walk_reconcile_started_at"

// reconcileAttemptKey stores when the last full reconcile pass was *started*,
// written before it runs and left behind whether or not it finishes.
//
// Its whole purpose is to survive a pass that never completes. reconcileDoneKey
// cannot: it is written after the walk returns, so a corpus whose full pass
// outlives the gap between restarts never stamps it at all.
const reconcileAttemptKey = "walk_reconcile_attempted_at"

// startupWalkScope decides what the startup pass must do: a full reconcile, or
// a cheap incremental catch-up because one ran recently enough.
//
// Fails safe in every direction — no recorded time, an unparseable one, a
// future one (clock moved), or a database that cannot answer all yield a full
// reconcile. A needless full pass costs disk and a wrongly skipped one costs
// undetected moved/missing files, so given one mistake the first is the one to
// prefer.
//
// What that reasoning missed is that the two mistakes are not paid once each.
// Skipping is paid once; reconciling is paid every time the process starts, and
// a full pass over this corpus takes longer than the gap between restarts on a
// bad day. Gating only on completion therefore stamps nothing, so every start
// launches another full-tree walk over the same disks the last one is still
// reading. Measured 2026-08-24: nineteen restarts in twenty hours left
// thirty-six enumerations running at once, the oldest eleven hours old, and the
// pool they shared became the bottleneck for result ingestion, corpus lookups
// and logical replication alike — the corpus stopped learning entirely, which
// is the cost skipping a reconcile was supposed to avoid.
//
// So a full pass is attempted at most once per interval whether or not it
// finishes. A crash-loop now degrades to incremental walks instead of
// compounding, and the reconcile is late rather than perpetual.
func startupWalkScope(ctx context.Context, db *hopper.DB, force bool) (cutoff time.Time, reconcile bool) {
	done, doneOK := reconcileStamp(ctx, db, reconcileDoneKey)
	tried, triedOK := reconcileStamp(ctx, db, reconcileAttemptKey)
	scope := decideWalkScope(
		reconcileMark{at: done, ok: doneOK},
		reconcileMark{at: tried, ok: triedOK},
		force,
		time.Now(),
	)
	switch {
	case scope.forced:
		slog.Warn("full reconcile forced by --force-walk; the once-a-day guard does not apply to this start")
	case scope.unfinished:
		slog.Warn("a full reconcile started within the last day and never finished; walking incrementally rather than starting another",
			"attempted", tried,
			"next_attempt_after", tried.Add(reconcileWalkInterval))
	default:
		// A pass that finished recently, or one that is genuinely due. Both are
		// the ordinary case and the caller already logs which.
	}
	return scope.cutoff, scope.reconcile
}

// reconcileMark is one stamp as it was read. `ok` is false when the marker was
// missing, unreadable or unparseable — all of which read as "no such pass".
type reconcileMark struct {
	at time.Time
	ok bool
}

// walkScope is what the startup pass should do, given what the previous ones
// left behind.
//
// Separated from the reading of the stamps so the rule itself can be exercised
// directly. The version of this that lived only inside a database call was
// tested through a hand-copied mirror of its logic, which is a test of the
// mirror.
type walkScope struct {
	cutoff    time.Time
	reconcile bool
	// forced is set when the caller demanded a full pass outright.
	forced bool
	// unfinished is set when the decision rests on a full pass that started and
	// was never recorded as finished — the case worth a line in the log,
	// because it is the one where a reconcile is genuinely overdue.
	unfinished bool
}

func decideWalkScope(done, attempt reconcileMark, force bool, now time.Time) walkScope {
	if force {
		return walkScope{reconcile: true, forced: true}
	}
	// A pass that finished inside the window leaves only what changed while it
	// ran. Its start, not its finish, is the conservative bound: anything
	// written during the pass is re-examined rather than assumed seen.
	if done.ok && isCurrent(done.at, now) {
		return walkScope{cutoff: done.at}
	}
	// A pass that started inside the window and never finished must not be
	// joined by another. This is the whole guard: see startupWalkScope's
	// history for what gating on completion alone did to the fleet.
	if attempt.ok && isCurrent(attempt.at, now) {
		return walkScope{cutoff: attempt.at, unfinished: true}
	}
	return walkScope{reconcile: true}
}

// isCurrent reports whether a pass stamped at t is recent enough that another
// is not yet due. A future timestamp is not current: a clock that moved
// backwards would otherwise suppress reconciles until it caught up.
func isCurrent(t, now time.Time) bool {
	age := now.Sub(t)
	return age >= 0 && age < reconcileWalkInterval
}

// reconcileStamp reads one RFC3339 reconcile marker. A marker that is missing,
// unreadable or unparseable reads as absent, which forces a full pass.
func reconcileStamp(ctx context.Context, db *hopper.DB, key string) (time.Time, bool) {
	v, err := db.KVGet(ctx, key)
	if err != nil || v == "" {
		return time.Time{}, false
	}
	t, perr := time.Parse(time.RFC3339, v)
	if perr != nil {
		slog.Warn("unparseable reconcile timestamp; ignoring it", "key", key, "value", v, "error", perr)
		return time.Time{}, false
	}
	return t, true
}

// recordReconcileAttempt stamps the beginning of a full pass, before it runs,
// so that a restart before it finishes does not start another.
//
// Best-effort, and wrong in the same direction as everything else here: a write
// that fails leaves the next start free to reconcile again.
func recordReconcileAttempt(ctx context.Context, db *hopper.DB, started time.Time) {
	if err := db.KVSet(ctx, reconcileAttemptKey, started.UTC().Format(time.RFC3339)); err != nil {
		slog.Warn("could not record reconcile start; a restart before this pass finishes will start another", "error", err)
	}
}

// recordReconcileDone stamps a completed reconcile pass. Best-effort: a write
// failure only means the next start reconciles again, which is the safe way to
// be wrong.
func recordReconcileDone(ctx context.Context, db *hopper.DB, started time.Time) {
	if err := db.KVSet(ctx, reconcileDoneKey, started.UTC().Format(time.RFC3339)); err != nil {
		slog.Warn("could not record reconcile completion; next start will reconcile again", "error", err)
	}
}

const (
	// ingestWalkInterval is how often the backstop walk re-scans the data dir
	// for new files forager's direct-insert missed. After the first full pass
	// each walk is incremental (only files modified since the previous walk
	// began), so it stays cheap.
	//
	// 1h rather than 30m (2026-08-23): this is a fallback for what direct-insert
	// missed, not the ingestion path, so latency here costs nothing — while the
	// enumeration competes for the publisher's disk with result-store index
	// descents, which is the actual throughput constraint (worker stores are
	// read-bound; see hopper.result_phase.seconds). Halving the walk rate halves
	// that competition for a backstop nobody waits on.
	ingestWalkInterval = time.Hour
	// reconcileWalkInterval is the slower cadence for a full walk that also
	// reconciles pools (detects moved/missing/relabeled files). It is kept
	// separate from ingest so the expensive reconcile never gates ingestion.
	//
	// Once a day, and it means once a day: the interval is both how often the
	// periodic pass fires and how long a pass already made suppresses another,
	// so a restart — a deploy, a crash, an operator — cannot buy a second full
	// walk inside the same day. `--force-walk` is the way to ask for one
	// anyway, and is the only way.
	//
	// 24h rather than 6h (2026-08-24): a full pass over this corpus does not
	// reliably finish inside six hours, and an interval shorter than the work
	// it schedules is not an interval at all.
	reconcileWalkInterval = 24 * time.Hour
)

// maxFileSize is the per-file byte cap applied during hashing and analysis.
// Cleave applies its own ceiling during enumeration. Overridable via the load
// command's --max-file-size flag.
var maxFileSize int64 = defaultMaxFileSize

// requiredReconcileMounts is populated by cmdLoad after --data is resolved.
// Tests and one-shot callers leave it empty; production deployments declare
// every independently mounted pool that must be present for absence inference.
var requiredReconcileMounts []string

var (
	errTooSmall = errors.New("too small")
	errTooLarge = errors.New("too large")
)

// loadAll orchestrates a load: analysis workers, a progress dashboard, and
// one per-directory pipeline goroutine that owns cleave→hash→batch→insert
// for its directory and queues analysis jobs directly. Everything waits on
// the directory pipelines; then the analysis queue is closed and drained;
// then the summary is logged. nworkers bounds how many directory pipelines
// may run concurrently (irrelevant for typical 3-dir loads).
// walkPass is one enumeration→hash→insert pass over the configured pools, plus
// the state every pass shares. Extracted from loadAll so the pass logic — which
// runs once at startup and then on two tickers — reads on its own.
type walkPass struct {
	db *hopper.DB
	// results, when set, is where the walk records what it finds, instead
	// of the legacy samples table.
	results       *store.Store
	cache         *hashCache
	progress      *loadProgress
	start         time.Time
	source        string
	experimentTag string
	dirs          []struct{ dir, label string }
	nworkers      int
	markMissing   bool
}

// run executes one pass. When cutoff is non-zero the enumeration is incremental
// — only files modified at or after cutoff are considered. When reconcile is
// true the pass also records a present-set in walk_staging and runs
// ReconcilePools; otherwise it is a pure ingest pass that never touches the
// staging table. chs supplies pre-started enumerations; nil starts them here.
func (p *walkPass) run(ctx context.Context, chs []enumerationStream, cutoff time.Time, reconcile bool) {
	// Only a reconcile pass touches walk_staging: it records a fresh
	// present-set that ReconcilePools anti-joins against samples to find
	// moved/missing files. Ingest passes skip staging entirely, so they
	// never contend on the table and an incremental (partial) present-set
	// can never make live files look missing. If the table can't be cleared
	// we skip reconcile rather than stage onto a stale set (the original
	// cause of unbounded walk_staging growth).
	stageOK := false
	if reconcile {
		start := p.db.StartWalkStaging
		if p.results != nil {
			start = p.results.StartWalk
		}
		if err := start(ctx); err != nil {
			slog.Error("walk staging clear failed; skipping reconcile this pass", "error", err)
		} else {
			stageOK = true
		}
	}

	// Reset walk-phase counters so they reflect the current pass, not a
	// cumulative total across re-walks.
	p.progress.walked.Store(0)
	p.progress.hashed.Store(0)
	p.progress.inserted.Store(0)
	p.progress.skipped.Store(0)
	p.progress.cacheHits.Store(0)
	p.progress.tooSmall.Store(0)
	p.progress.tooLarge.Store(0)
	p.progress.hashErrors.Store(0)

	if chs == nil {
		chs = make([]enumerationStream, len(p.dirs))
		for i, d := range p.dirs {
			chs[i] = startEnumeration(ctx, d.dir, cutoff)
		}
	}

	sem := make(chan struct{}, max(1, p.nworkers))
	var pipeWG sync.WaitGroup
	pipeErrs := make(chan error, len(p.dirs))
	for i, d := range p.dirs {
		stream := chs[i]
		pipeWG.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			pipeErrs <- p.runDir(ctx, d, stream.paths, stageOK)
		})
	}
	pipeWG.Wait()
	close(pipeErrs)
	walkComplete := true
	for err := range pipeErrs {
		if err != nil {
			walkComplete = false
			slog.Warn("directory pipeline incomplete; reconciliation disabled for this pass", "error", err)
		}
	}
	for i, stream := range chs {
		if err := <-stream.done; err != nil {
			walkComplete = false
			slog.Warn("enumeration incomplete; reconciliation disabled for this pass",
				"dir", p.dirs[i].dir, "error", err)
		}
	}
	p.progress.walkDone.Store(true)

	// Reconcile the derived label/skip cache against the pools, but only
	// after a complete staged walk — a cancelled (partial) walk would make
	// present files look missing.
	switch {
	case stageOK && walkComplete && ctx.Err() == nil && p.results != nil:
		started := time.Now()
		for _, stream := range chs {
			if stream.started.Before(started) {
				started = stream.started
			}
		}
		reconcileStore(ctx, p.results, started, p.dirs, p.markMissing)
	case stageOK && walkComplete && ctx.Err() == nil:
		reconcilePools(ctx, p.db, p.dirs, p.markMissing)
	case stageOK && ctx.Err() == nil:
		slog.Warn("skipping authoritative reconcile after incomplete walk")
	default:
	}

	logLoadSummary(p.start, p.experimentTag, p.dirs, p.progress)
}

func loadAll( //nolint:nolintlint,revive // many params reflect the many subsystems coordinated here.
	ctx context.Context,
	_ context.CancelFunc,
	db *hopper.DB,
	litmus *litmusServer,
	tracker *workerTracker,
	api *apiServer,
	cache *hashCache,
	dirs []struct{ dir, label string },
	fileChs []enumerationStream,
	source string,
	nworkers int,
	_ bool,
	maxAnalyzed int,
	experimentTag string,
	wd *webDashboard,
	rescanAge time.Duration,
	pauseWalk bool,
	forceWalk bool,
) int {
	slog.Info("loading", "dirs", len(dirs), "pause_walk", pauseWalk, "force_walk", forceWalk)
	start := time.Now()

	// markMissing is false when the data root deliberately holds only part of the
	// corpus (--dataset-incomplete). Reconcile still runs — so bad<->good pool
	// moves among the locally-present files are relabeled — but the passes that
	// treat a locally-absent file as gone (mark skip='missing'/'unsupported' and
	// the archive-member cascade) are suppressed: here "not on this host" does not
	// mean "gone from the corpus", and marking it would drop the record from
	// training and replicate to the primary.
	markMissing := api == nil || !api.datasetIncomplete

	var progress loadProgress
	progress.analyzeDurationMin.Store(math.MaxInt64)

	// Publish the wired dependencies, including the progress counters used
	// by /v1/work/result, before any API handler can run.
	if api != nil {
		api.progress = &progress
		api.ready.Store(true)
	}

	// Does this process outlive the walk? Everything below that must run "for
	// as long as we are up" keys off this. It used to key off litmus != nil --
	// the presence of a hopper-supervised local postdoc worker -- which is an
	// unrelated deployment choice: a host running its own postdoc service
	// passes --postdoc '' and still serves the API forever. On such a host the
	// background tasks were cancelled the moment the startup walk finished,
	// which silently stopped the poison reaper and the queue-metrics sampler
	// and closed the metrics cache under the still-live dashboard.
	serving := api != nil && api.serving

	// Dashboard-side tasks share a child lifetime. In serving mode they run
	// until ctx is cancelled; a one-shot load cancels and joins them before
	// returning so they cannot retain the DB or process-global terminal state.
	backgroundCtx, stopBackground := context.WithCancel(ctx)
	defer stopBackground()
	var dashWG sync.WaitGroup
	dashWG.Go(func() {
		runDashboard(backgroundCtx, &progress, litmus, tracker, db, start, maxAnalyzed, len(dirs), rescanAge)
	})

	// Local time-series cache for the dashboard queue graphs. Historical queue
	// depth can't be reconstructed from the sample table, so the sampler
	// snapshots live counts here. It's a pure cache (lives in the OS cache
	// dir); failing to open it only costs graph history.
	var metrics *metricsStore
	if wd != nil {
		if ms, err := openMetricsStore(ctx, metricsDBPath()); err != nil {
			slog.Warn("queue metrics cache disabled; the dashboard graphs will stay empty",
				"path", metricsDBPath(), "error", err)
		} else {
			metrics = ms
			// Logged because an empty graph is otherwise unattributable: the
			// cache lives in the OS cache dir, which a service manager may put
			// somewhere private or wipe between restarts.
			slog.Info("queue metrics cache open", "path", metricsDBPath())
			defer func() {
				if err := metrics.close(); err != nil {
					slog.Debug("close metrics cache failed", "error", err)
				}
			}()
		}
		wd.configure(&progress, litmus, tracker, api, db, start, maxAnalyzed, len(dirs), "", rescanAge, metrics)
	}

	// The verdict store, when the API holds one: the walk, the queue graphs
	// and the progress baseline read it.
	var results *store.Store
	if api != nil {
		results = api.results
	}
	// Seed the progress denominators carried over from prior runs off the
	// startup critical path. CountAnalyzed/CountPending are full count(*) scans
	// over the samples table whose supporting partial index
	// (idx_samples_unanalyzed_id) may still be building
	// in the background after a deploy — a fresh index build can leave them
	// taking minutes. The dashboard is already configured above, so it switches
	// to the live view immediately and these baselines fill in once the counts
	// return; until then the session delta is simply measured from zero.
	dashWG.Go(func() {
		seedProgressBaseline(backgroundCtx, db, results, &progress)
	})

	// Queue maintenance: reap poison samples and (when the cache is open)
	// sample queue depths for the graphs, on one ticker tied to ctx.
	dashWG.Go(func() {
		runQueueMaintenance(backgroundCtx, db, results, &progress, metrics, rescanAge)
	})
	if results != nil {
		dashWG.Go(func() {
			sweepRescans(backgroundCtx, results, rescanAge)
		})
	}

	// The walk records into the verdict schema when the API does.
	pass := &walkPass{
		db: db, results: results, cache: cache, progress: &progress, dirs: dirs, source: source,
		experimentTag: experimentTag, start: start, nworkers: nworkers, markMissing: markMissing,
	}

	// Initial pass: a full walk (pre-started enumeration channels) that also
	// reconciles pools.
	//
	// Whether it reconciles is decided by WHEN reconcile last completed, not by
	// the fact of restarting. It used to run unconditionally, so that a host
	// recycling faster than reconcileWalkInterval still reconciled — but the
	// same rule made every deploy re-walk the entire corpus (1.85M files on
	// smaug), and that enumeration competes for the publisher's disk with the
	// result-store index descents that gate ingest throughput. On 2026-08-23 a
	// day of deploys meant a near-continuous full walk. Persisting the
	// completion time in hopper_kv keeps the guarantee (a host that never stays
	// up long enough still reconciles once per interval) while a routine
	// restart costs only an incremental pass.
	//
	// --pause-walk suppresses this pass and the periodic ones below, and must
	// also mark the walk done: the dashboard and the drain logic read walkDone,
	// and a walk that never starts would otherwise read as one that never
	// finishes. The pre-started enumeration channels are left to drain
	// unconsumed; their goroutines exit with ctx.
	initialStart := time.Now()
	if pauseWalk {
		slog.Warn("corpus walks paused by --pause-walk; new files will not be ingested until restarted without it")
		progress.walkDone.Store(true)
	} else {
		cutoff, reconcile := startupWalkScope(ctx, db, forceWalk)
		if reconcile {
			slog.Info("startup walk: full pass with reconcile")
			// Stamped before the walk, not after: this is the marker that stops
			// the next start from launching a second full pass beside this one.
			recordReconcileAttempt(ctx, db, initialStart)
		} else {
			slog.Info("startup walk: incremental (reconcile still current)", "since", cutoff)
		}
		pass.run(ctx, fileChs, cutoff, reconcile)
		if reconcile {
			recordReconcileDone(ctx, db, initialStart)
		}
	}

	// Periodic passes pick up files forager's direct-insert missed while workers
	// analyze. Ingest walks are incremental (only files modified since the
	// previous walk began) and skip reconcile, so they stay cheap; a slower full
	// pass also reconciles pools. Both fire from one goroutine via select, so a
	// reconcile and an ingest pass never overlap or contend on walk_staging.
	if serving && !pauseWalk {
		go func() {
			lastStart := initialStart
			ingest := time.NewTicker(ingestWalkInterval)
			recon := time.NewTicker(reconcileWalkInterval)
			defer ingest.Stop()
			defer recon.Stop()
			for {
				select {
				case <-ingest.C:
					cutoff := lastStart
					lastStart = time.Now()
					progress.walkDone.Store(false)
					slog.Info("starting incremental ingest walk", "since", cutoff)
					pass.run(ctx, nil, cutoff, false)
				case <-recon.C:
					reconStart := time.Now()
					lastStart = reconStart
					progress.walkDone.Store(false)
					slog.Info("starting full reconcile walk")
					recordReconcileAttempt(ctx, db, reconStart)
					pass.run(ctx, nil, time.Time{}, true)
					recordReconcileDone(ctx, db, reconStart)
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// A serving process keeps its background tasks for its whole life: work
	// still arrives over the pull API, so the queue-metrics sampler and the
	// poison reaper must keep running and the metrics cache must stay open for
	// the dashboard that reads it. They end when ctx does (ctrl-C). A one-shot
	// load has nothing left to serve, so cancel and join them here — before the
	// deferred close of the metrics cache, which they write to.
	if !serving {
		stopBackground()
	}
	dashWG.Wait()

	return int(progress.inserted.Load() + progress.skipped.Load())
}

// reconcilePools anti-joins the just-staged present-set against samples to flag
// moved/missing/relabeled files. Only called after a complete, staged walk.
// markMissing=false (--dataset-incomplete) keeps the relabel pass but suppresses
// the missing/unsupported marking and cascade.
//
// It runs to completion; the pass is not on a clock. It used to be capped at 20
// minutes on the theory that a pathological pass would be abandoned and retried
// next cycle, but a reconcile is all-or-nothing — an abandoned one leaves the
// corpus exactly as it found it, and the once-a-day guard then declined to try
// again for another day. On this corpus that combination meant no reconcile
// landed for six days, and a pool renamed on disk was never re-learned, which
// starved the whole worker fleet. Bounding blast radius (see ReconcilePools'
// breakers) is the protection that actually holds; bounding wall-clock only
// guaranteed the work never finished.
func reconcilePools(ctx context.Context, db *hopper.DB, dirs []struct{ dir, label string }, markMissing bool) {
	dataRoot := filepath.Dir(dirs[0].dir)
	if err := validateRequiredMounts(dataRoot, requiredReconcileMounts); err != nil {
		slog.Error("reconcile skipped: sample storage is not authoritative", "error", err)
		return
	}
	toDiskPath := func(path string) string {
		return sampleDiskPath(dataRoot, filepath.FromSlash(path))
	}
	st, err := db.ReconcilePools(ctx, toDiskPath, markMissing)
	if err != nil {
		slog.Error("reconcile pools failed", "error", err)
		return
	}
	if st.Relabeled+st.MarkedMissing+st.MarkedUnsupported+st.CascadedMissing+st.Revived > 0 {
		slog.Info("reconciled pools",
			"relabeled", st.Relabeled,
			"missing", st.MarkedMissing,
			"unsupported", st.MarkedUnsupported,
			"cascaded_missing", st.CascadedMissing,
			"revived", st.Revived)
	}
}

// reconcileStore is reconcilePools on the verdict schema: the paths the walk
// saw are learned, labels follow pools, and paths the walk did not see and
// that are gone from disk are retired, within the same breakers. started is
// when the walk began listing: what the catalog recorded since is newer.
func reconcileStore(ctx context.Context, st *store.Store, started time.Time, dirs []struct{ dir, label string }, markMissing bool) {
	dataRoot := filepath.Dir(dirs[0].dir)
	if err := validateRequiredMounts(dataRoot, requiredReconcileMounts); err != nil {
		slog.Error("reconcile skipped: sample storage is not authoritative", "error", err)
		return
	}
	onDisk := func(path string) bool {
		_, err := os.Stat(sampleDiskPath(dataRoot, filepath.FromSlash(path)))
		return err == nil
	}
	got, err := st.Reconcile(ctx, started, onDisk, markMissing)
	if err != nil {
		slog.Error("reconcile pools failed", "error", err)
		return
	}
	if got != (store.Reconciled{}) {
		slog.Info("reconciled pools", "learned", got.Learned, "relabeled", got.Relabeled,
			"retired", got.Retired, "unlisted", got.Unlisted)
	}
}

// walkStager batches every standalone file seen this walk into walk_staging,
// which ReconcilePools anti-joins against samples to find moved/missing files.
// Appending to an unlogged staging table is far cheaper than the per-file
// last_seen_at UPDATE it replaces (millions of indexed writes per walk).
type walkStager struct {
	err   error
	stage func(context.Context, []hopper.SampleLocationKey) error
	batch []hopper.SampleLocationKey
}

// stagerFor stages into the verdict schema when a results store is set, else
// into the legacy tables.
func stagerFor(db *hopper.DB, results *store.Store) *walkStager {
	if results == nil {
		return &walkStager{stage: db.StageLocations}
	}
	return &walkStager{stage: func(ctx context.Context, keys []hopper.SampleLocationKey) error {
		shas, paths := make([][]byte, 0, len(keys)), make([]string, 0, len(keys))
		for _, k := range keys {
			if sum, err := hex.DecodeString(k.SHA256); err == nil {
				shas, paths = append(shas, sum), append(paths, k.Path)
			}
		}
		return results.StageWalk(ctx, shas, paths)
	}}
}

func (s *walkStager) add(ctx context.Context, sha, path string) {
	s.batch = append(s.batch, hopper.SampleLocationKey{SHA256: sha, Path: path})
	if len(s.batch) >= loadBatchSize {
		s.flush(ctx)
	}
}

func (s *walkStager) flush(ctx context.Context) {
	if len(s.batch) == 0 || s.err != nil {
		return
	}
	if err := s.stage(ctx, s.batch); err != nil {
		s.err = fmt.Errorf("stage %d locations: %w", len(s.batch), err)
		if ctx.Err() == nil {
			slog.Warn("stage locations failed", "error", err, "batch_size", len(s.batch))
		}
	}
	s.batch = s.batch[:0]
}

// runDir is the hash→batch→insert pipeline for one labeled directory,
// fed by a pre-started enumeration channel. Everything runs sequentially in
// this one goroutine so batches stay coherent without cross-goroutine plumbing;
// parallelism comes from running one instance per directory.
func (p *walkPass) runDir(ctx context.Context, target struct{ dir, label string }, fileCh <-chan labeledPath, stage bool) error {
	db, results, source, cache, progress := p.db, p.results, p.source, p.cache, p.progress
	batch := make([]*hopper.Sample, 0, loadBatchSize)
	batchKeys := make([]cacheKey, 0, loadBatchSize)
	pathBySha := make(map[string]string, loadBatchSize)
	var pipelineErr error

	// On a reconcile pass every standalone file seen is staged for
	// reconciliation, regardless of whether it also goes through the batch
	// insert below. On an ingest pass stage is false and stager stays nil — an
	// incremental walk must not record a partial present-set.
	var stager *walkStager
	if stage {
		stager = stagerFor(db, results)
	}

	flush := func() {
		if len(batch) == 0 {
			return
		}
		var (
			n, queued int64
			err       error
		)
		if results != nil {
			var got store.Ingested
			got, err = ingest(ctx, results, batch, store.QueueNew)
			n, queued = got.New, got.Queued
		} else {
			// Only newly inserted rows; needsAnalysis also includes pre-existing
			// unanalyzed samples, which would double-count on each periodic re-walk.
			n, _, err = db.InsertSampleBatch(ctx, batch)
			queued = n
		}
		if err != nil {
			pipelineErr = errors.Join(pipelineErr, fmt.Errorf("insert batch in %s: %w", target.dir, err))
			if ctx.Err() == nil {
				progress.recordInsertFailure(int64(len(batch)), err)
				slog.Error("batch insert failed", "error", err, "batch_size", len(batch), "dir", target.dir)
			}
			batch = batch[:0]
			batchKeys = batchKeys[:0]
			clear(pathBySha)
			return
		}
		progress.inserted.Add(n)
		progress.skipped.Add(int64(len(batch)) - n)
		progress.queued.Add(queued)

		// Mark entries as inserted in the hash cache so future startups
		// can skip the DB round-trip entirely.
		if cache != nil && len(batchKeys) > 0 {
			cache.markInserted(ctx, batchKeys)
		}

		batch = batch[:0]
		batchKeys = batchKeys[:0]
		clear(pathBySha)
	}
	defer flush()

	for lp := range fileCh {
		if ctx.Err() != nil {
			break
		}
		if isMarkerFile(filepath.Base(lp.path)) {
			continue
		}
		if isForagerSidecar(filepath.Base(lp.path)) {
			continue
		}
		if isForagerTemp(filepath.Base(lp.path)) {
			slog.Warn("skipping forager download temporary", "path", lp.path)
			continue
		}
		progress.walked.Add(1)
		storedPath := filepath.ToSlash(relativeSamplePath(filepath.Dir(target.dir), lp.path))
		lp.label = target.label

		hr, err := hashFile(ctx, lp.path, lp.label, lp.fileType, source, cache, progress)
		if err != nil {
			switch {
			case errors.Is(err, errTooSmall):
				progress.tooSmall.Add(1)
			case errors.Is(err, errTooLarge):
				progress.tooLarge.Add(1)
			case errors.Is(err, os.ErrNotExist):
				// A cooperating mover can remove a file after enumeration but
				// before hashFile stats/opens it. The next walk sees its destination;
				// this is expected churn, not a hash or data-integrity failure.
				slog.Debug("file disappeared before hashing", "path", lp.path)
			default:
				progress.hashErrors.Add(1)
				progress.recordErrorf(1, "hash", "hash: %s: %v", filepath.Base(lp.path), err)
				slog.Warn("hash failed", "path", lp.path, "error", err)
				pipelineErr = errors.Join(pipelineErr, fmt.Errorf("hash %s: %w", lp.path, err))
			}
			continue
		}

		progress.hashed.Add(1)

		// Stage every file seen this walk (present at its current pool path) so
		// reconciliation can anti-join walk_staging against samples. Only on a
		// reconcile pass; ingest passes leave stager nil.
		if stager != nil && hr.sample != nil {
			stager.add(ctx, hr.sample.SHA256, storedPath)
		}

		// Cache hit + already inserted into DB → skip the batch insert entirely
		// when there is no path-derived metadata to refresh.
		if hr.inserted && (hr.sample == nil || (hr.sample.Feed == "" && hr.sample.Ecosystem == "")) {
			progress.skipped.Add(1)
			continue
		}

		sample := hr.sample
		sample.Path = storedPath

		// Apply misclassification marker if it contradicts the label.
		if marker, markerMtime := markerInfo(lp.path); marker != "" {
			if (lp.label == "bad" && marker == "benign") || (lp.label == "good" && marker == "bad") {
				progress.markers.Add(1)
				if marker == "benign" {
					sample.Label = "good"
				} else {
					sample.Label = "bad"
				}
				sample.LabelSource = "marker"
				sample.Skip = "misclassified"
				sample.MarkerMtime = markerMtime
				// Debug, not Info: a full re-walk re-emits this for every marker
				// file every cycle, which floods the log on large pools.
				slog.Debug("misclassified file", "path", lp.path, "original_label", lp.label, "marker", marker)
			}
		}

		batch = append(batch, sample)
		batchKeys = append(batchKeys, hr.cacheKey)
		pathBySha[sample.SHA256] = lp.path
		if len(batch) >= loadBatchSize {
			flush()
		}
	}
	flush()
	if stager != nil {
		stager.flush(ctx)
		pipelineErr = errors.Join(pipelineErr, stager.err)
	}
	return pipelineErr
}

// runQueueMaintenance runs the periodic background jobs that keep the pending
// queue healthy and the dashboard graphs fed. On each tick it reaps poison
// samples (claimed too many times without a result) and, when the metrics
// cache is available, snapshots the live queue depths. It runs the first pass
// immediately so the graphs and reaper don't wait a full interval, then ticks
// until ctx is cancelled.
func runQueueMaintenance(
	ctx context.Context, db *hopper.DB, st *store.Store, progress *loadProgress,
	metrics *metricsStore, rescanAge time.Duration,
) {
	const interval = 5 * time.Minute
	const retention = 8 * 24 * time.Hour // a little beyond the 72h graph window
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		// The verdict store's queue retires a file handed out too often by
		// itself (queue_next leaves it out); the reapers are the legacy
		// tables'.
		if st == nil {
			if n, err := db.ReapStuck(ctx); err != nil {
				slog.Warn("reap stuck samples failed", "error", err)
			} else if n > 0 {
				slog.Info("reaped stuck samples", "count", n, "max_attempts", hopper.MaxClaimAttempts)
			}
			if n, err := db.ReapOversized(ctx); err != nil {
				slog.Warn("reap oversized samples failed", "error", err)
			} else if n > 0 {
				slog.Info("reaped oversized samples", "count", n, "max_job_bytes", int64(hopper.MaxJobBytes))
			}
		}
		if metrics != nil {
			sampleQueueMetrics(ctx, db, st, progress, metrics, rescanAge, retention)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// sampleQueueMetrics records one snapshot of the queue depths plus the
// cumulative completion count into the metrics cache, then prunes points older
// than retention. The completion count is read from the in-memory analyzed
// counter (seeded from the DB at startup, bumped on each stored result) rather
// than a fresh count(*): counting tens of millions of analyzed rows every few
// minutes blew the query timeout and stopped every sample from being recorded.
// Best-effort throughout — a slow count just skips one sample.
func sampleQueueMetrics(
	ctx context.Context, db *hopper.DB, st *store.Store, progress *loadProgress, metrics *metricsStore,
	rescanAge, retention time.Duration,
) {
	qctx, cancel := context.WithTimeout(ctx, dashQueryTimeout)
	defer cancel()

	pending, d, err := queueDepths(qctx, db, st, rescanAge)
	if err != nil {
		slog.Warn("queue metrics: queue depths failed", "error", err)
		return
	}
	// Every rescan tier. This used to be gated on traitsVersion, which recorded
	// a flat zero for the whole series whenever the stale-traits tier was off --
	// which was always -- making the rescan-depth graph agree with the (equally
	// wrong) card instead of contradicting it. The age tier has no off state.
	rescan := d.Total()
	forced, repair, ageTier, missingLLM := d.Forced, d.Repair, d.Age, d.MissingLLM
	completed := progress.analyzed.Load()
	// Arrivals. Best-effort like the rescan depths above: a missing watermark
	// costs the flow graph one point, and dropping the whole snapshot for it
	// would cost the queue-depth graphs a point too.
	var added int64
	if n, err := arrivalWatermark(qctx, db, st); err == nil {
		added = n
	} else {
		slog.Debug("queue metrics: arrival watermark failed", "error", err)
	}

	// Record/prune on a fresh context: a slow (or timed-out) PG count above
	// must not carry an exhausted deadline into the local SQLite write, or the
	// snapshot is lost even though the values are in hand.
	wctx, wcancel := context.WithTimeout(ctx, dashQueryTimeout)
	defer wcancel()
	if err := metrics.record(wctx, queuePoint{
		T: time.Now(), Pending: pending, Rescan: rescan, Completed: completed, Added: added,
		Forced: forced, Repair: repair, AgeTier: ageTier, MissingLLM: missingLLM,
	}); err != nil {
		slog.Warn("queue metrics: record failed", "error", err)
		return
	}
	if err := metrics.prune(wctx, time.Now().Add(-retention)); err != nil {
		slog.Debug("queue metrics: prune failed", "error", err)
	}
}

// seedProgressBaseline records the analyzed/queued totals carried over from
// prior runs so the dashboard's session percentage has the right denominator.
// It runs off the startup critical path because the underlying count(*) scans
// can take minutes while their partial indexes are still building in the
// background. The counters are added (not stored) so results that arrive
// before this returns aren't clobbered: the session delta stays correct
// throughout — measured from zero until the baseline lands, then from it.
// Best-effort: a failed count leaves the baseline at its zero value.
func seedProgressBaseline(ctx context.Context, db *hopper.DB, st *store.Store, progress *loadProgress) {
	n, err := countAnalyzed(ctx, db, st)
	if err != nil {
		slog.Debug("seed baseline: count analyzed failed", "error", err)
		return
	}
	progress.startAnalyzed.Store(n)
	progress.analyzed.Add(n)

	// Without the pending count the denominator reflects all prior work, so
	// pre-existing unanalyzed samples can't push analyzed past queued (>100%).
	var pending int64
	if st == nil {
		pending, err = db.CountPending(ctx)
	} else {
		var depths map[store.Priority]int64
		depths, _, err = st.Depths(ctx)
		pending = firstScansOf(depths)
	}
	if err != nil {
		slog.Debug("seed baseline: count pending failed", "error", err)
		progress.queued.Add(n)
		return
	}
	progress.queued.Add(n + pending)
}

// runDashboard renders the periodic progress view (TTY bars or slog lines)
// until ctx is cancelled. It reads progress counters directly; no
// coordination with workers is required beyond those atomic loads. The pool
// status block is fed by background nodeMonitors so this function never
// blocks on a slow remote.
func runDashboard( //nolint:nolintlint,gocognit,revive,maintidx // complex dashboard loop with many coordinated params.
	ctx context.Context,
	progress *loadProgress,
	_ *litmusServer,
	tracker *workerTracker,
	db *hopper.DB,
	start time.Time,
	maxAnalyzed, ndirs int,
	rescanAge time.Duration,
) {
	interval := 10 * time.Second
	if !isTTY() {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Ring buffer for 15-minute rolling rate (one sample per tick).
	type sample struct {
		t        time.Time
		byNode   map[string]int64 // keyed by worker name
		count    int64            // session analyzed
		inserted int64            // session inserted (new DB rows)
	}
	const maxSamples = 120 // 10s * 120 = 20 minutes of history
	var samples []sample

	// rescanPending is an index-only count over millions of rows; recompute it at
	// most once a minute (not every tick) and reuse the last value between, so the
	// progress logger neither hammers the DB nor stalls on a slow count.
	const rescanRecompute = time.Minute
	var rescanPending int64
	var lastRescanAt time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		var workers []namedWorkerStats
		if tracker != nil {
			workers = tracker.all()
		}

		// Oldest active claim per worker, read from the in-memory tracker.
		oldestClaims := tracker.oldestPerWorker(staleClaimAge)
		var newestAnalyzedAt time.Time
		if db != nil {
			newestAnalyzedAt, _ = db.NewestAnalyzedAt(ctx) //nolint:errcheck // best-effort; zero time is acceptable fallback
			if lastRescanAt.IsZero() || time.Since(lastRescanAt) >= rescanRecompute {
				qctx, cancel := context.WithTimeout(ctx, dashQueryTimeout)
				d, _ := db.RescanDepths(qctx, rescanAge) //nolint:errcheck // best-effort; zero is acceptable fallback
				rescanPending = d.Total()
				cancel()
				lastRescanAt = time.Now()
			}
		}

		analyzedAbs := progress.analyzed.Load()
		sessionAnalyzed := max(analyzedAbs-progress.startAnalyzed.Load(), 0)
		walked := progress.walked.Load()
		hashedN := progress.hashed.Load()
		inserted := progress.inserted.Load()
		skipped := progress.skipped.Load()
		hashDone := hashedN + progress.tooSmall.Load() + progress.tooLarge.Load() + progress.hashErrors.Load()

		// totalInDB = all samples in the database (analyzed + pending).
		totalInDB := progress.queued.Load()
		// totalExpected adds files still in the walk→hash→insert pipeline
		// that haven't reached the DB yet. This prevents premature 100%.
		insertDone := inserted + skipped + progress.tooSmall.Load() + progress.tooLarge.Load() + progress.hashErrors.Load()
		inPipeline := max(walked-insertDone, 0)
		totalExpected := totalInDB
		if !progress.walkDone.Load() || inPipeline > 0 {
			totalExpected += inPipeline
		}
		pending := max(totalExpected-analyzedAbs, 0)
		if maxAnalyzed > 0 && int64(maxAnalyzed) < pending {
			pending = int64(maxAnalyzed)
		}

		// Record sample (with per-worker counts) and compute 15-minute rolling rates.
		now := time.Now()
		s := sample{t: now, count: sessionAnalyzed, inserted: inserted}
		if len(workers) > 0 {
			s.byNode = make(map[string]int64, len(workers))
			for i := range workers {
				s.byNode[workers[i].Name] = workers[i].Analyzed
			}
		}
		samples = append(samples, s)
		if len(samples) > maxSamples {
			samples = samples[len(samples)-maxSamples:]
		}

		var rate15m float64
		var insertRate15m float64
		var nodeRates map[string]float64
		if len(samples) >= 2 {
			cutoff := now.Add(-15 * time.Minute)
			oldest := samples[0]
			for _, ss := range samples {
				if !ss.t.Before(cutoff) {
					oldest = ss
					break
				}
			}
			if dt := now.Sub(oldest.t).Seconds(); dt > 5 {
				rate15m = max(float64(sessionAnalyzed-oldest.count)/dt, 0)
				insertRate15m = max(float64(inserted-oldest.inserted)/dt, 0)
				latest := samples[len(samples)-1]
				if len(latest.byNode) > 0 {
					nodeRates = make(map[string]float64, len(latest.byNode))
					for name, latestCount := range latest.byNode {
						if oldCount, ok := oldest.byNode[name]; ok {
							nodeRates[name] = max(float64(latestCount-oldCount)/dt, 0)
						}
					}
				}
			}
		}

		if !isTTY() {
			attrs := []any{
				"dirs", ndirs,
				"walked", walked, "hashed", hashedN,
				"inserted", inserted, "skipped", skipped,
				"analyzed", analyzedAbs, "pending", pending, "errors", progress.errors.Load(),
			}
			if walked > 0 {
				attrs = append(attrs, "hash_pct", fmt.Sprintf("%.0f%%", float64(hashDone)/float64(walked)*100))
			}
			if totalExpected > 0 {
				attrs = append(attrs, "analyze_pct", fmt.Sprintf("%.0f%%", float64(analyzedAbs)/float64(totalExpected)*100))
			}
			if rate15m > 0 {
				attrs = append(attrs, "rate_15m", fmt.Sprintf("%.1f/s", rate15m))
			}
			if elapsed := time.Since(start).Seconds(); elapsed > 5 && sessionAnalyzed > 0 {
				attrs = append(attrs, "rate_overall", fmt.Sprintf("%.1f/s", float64(sessionAnalyzed)/elapsed))
			}
			if rescanPending > 0 {
				attrs = append(attrs, "rescan_pending", rescanPending)
			}
			if rate15m > 0.1 && pending > 0 {
				etaDur := time.Duration(float64(pending)/rate15m) * time.Second
				attrs = append(attrs, "pending_eta", formatETA(etaDur))
			}
			if rate15m > 0.1 && rescanPending > 0 {
				rescanRemaining := rescanPending
				if pending > 0 {
					rescanRemaining += pending
				}
				etaDur := time.Duration(float64(rescanRemaining)/rate15m) * time.Second
				attrs = append(attrs, "rescan_eta", formatETA(etaDur))
			}
			slog.Info("load progress", attrs...)
			logWorkerStatus(workers, nodeRates, oldestClaims)
			continue
		}

		// TTY dashboard
		var pendingETA string
		if rate15m > 0.1 && pending > 0 {
			pendingETA = formatETA(time.Duration(float64(pending)/rate15m) * time.Second)
		}
		var rescanETA string
		if rate15m > 0.1 && rescanPending > 0 {
			rescanRemaining := rescanPending
			if pending > 0 {
				rescanRemaining += pending
			}
			rescanETA = formatETA(time.Duration(float64(rescanRemaining)/rate15m) * time.Second)
		}

		pct := 0.0
		if totalExpected > 0 {
			pct = float64(analyzedAbs) / float64(totalExpected) * 100
			if pct > 100 {
				pct = 100
			}
		}

		writeStdout("\033[H\033[2J")

		elapsed := time.Since(start)

		// Line 1: analysis progress
		analysisLine := fmt.Sprintf(
			"\033[1mhopper\033[0m  %s    %s / %s analyzed  %.0f%%",
			elapsed.Round(time.Second),
			fmtN(analyzedAbs), fmtN(totalExpected), pct)
		if rate15m > 0.1 {
			analysisLine += fmt.Sprintf("  %.1f/s", rate15m)
		}
		if pendingETA != "" {
			analysisLine += "  pending ETA " + pendingETA
		}
		writeStdoutf("%s\n", analysisLine)

		// Line 2: remaining work breakdown
		if pending > 0 || rescanPending > 0 || !progress.walkDone.Load() {
			remainLine := "  "
			if pending > 0 {
				remainLine += fmt.Sprintf("initial: %s pending", fmtN(pending))
			}
			if rescanPending > 0 {
				if pending > 0 {
					remainLine += "  ·  "
				}
				remainLine += fmt.Sprintf("%s rescan", fmtN(rescanPending))
				if rescanETA != "" {
					if pending > 0 {
						remainLine += fmt.Sprintf(" (finish after initial %s)", rescanETA)
					} else {
						remainLine += fmt.Sprintf(" (ETA %s)", rescanETA)
					}
				}
			}
			if insertRate15m > 0.1 {
				remainLine += fmt.Sprintf("  %.1f/s new", insertRate15m)
			}
			if !progress.walkDone.Load() {
				remainLine += "  walking\u2026"
			}
			writeStdoutf("%s\n", remainLine)
		}

		// Workers
		if len(workers) > 0 {
			nameWidth := 6
			for i := range workers {
				if len(workers[i].Name) > nameWidth {
					nameWidth = len(workers[i].Name)
				}
			}
			writeStdoutf("\n  \033[2m  %-*s  tasks    seen    rate  analyzed  errors  oldest job\033[0m\n",
				nameWidth, "worker")

			slices.SortFunc(workers, func(a, b namedWorkerStats) int { return strings.Compare(a.Name, b.Name) })
			for i := range workers {
				idle := time.Since(workers[i].LastSeen)
				status, dot := workerStatus(workers[i].ActiveClaims, idle)

				rateStr := "    —"
				if r := nodeRates[workers[i].Name]; r > 0.05 {
					rateStr = fmt.Sprintf("%4.1f/s", r)
				}

				oldestStr := ""
				if claim, ok := oldestClaims[workers[i].Name]; ok {
					age := time.Since(claim.ClaimedAt)
					oldestStr = fmt.Sprintf("  %s (%s)", filepath.Base(claim.Path), shortDuration(age))
				}

				seenStr := fmt.Sprintf("%5s", shortDuration(idle))

				line := fmt.Sprintf("  %s %-*s  %3d/%d  %s  %s  %8s  %s",
					dot, nameWidth, workers[i].Name,
					workers[i].ActiveClaims, workers[i].Slots, seenStr, rateStr,
					fmtN(workers[i].Analyzed), fmtN(workers[i].Errors))
				if oldestStr != "" {
					line += oldestStr
				}
				if status != "" {
					line += fmt.Sprintf("  \033[33m%s\033[0m", status)
				}
				writeStdoutLine(line)
			}
		}

		// Footer: pipeline summary showing how walked files flow into analysis.
		cacheHits := progress.cacheHits.Load()
		tooSmall := progress.tooSmall.Load()
		tooLarge := progress.tooLarge.Load()
		errs := progress.errors.Load()
		lastCompleted := ""
		if !newestAnalyzedAt.IsZero() {
			lastCompleted = fmt.Sprintf(" · last completed %s ago", shortDuration(time.Since(newestAnalyzedAt)))
		}
		walkStatus := "…"
		if progress.walkDone.Load() {
			walkStatus = "done"
		}
		// skipped includes both cache-hit skips and batch-insert dupes;
		// subtract cache hits to show only the batch-insert dupes.
		dupes := max(skipped-cacheHits, 0)
		writeStdoutf("\n  %s walked (%s) · %s known · %s new · %s inserted",
			fmtN(walked), walkStatus, fmtN(cacheHits), fmtN(walked-cacheHits-tooSmall-tooLarge), fmtN(inserted))
		if dupes > 0 {
			writeStdoutf(" · %s dupes", fmtN(dupes))
		}
		if tooSmall+tooLarge > 0 {
			writeStdoutf(" · %s filtered", fmtN(tooSmall+tooLarge))
		}
		if errs > 0 {
			writeStdoutf(" · %s errors", fmtN(errs))
		}
		writeStdoutf("%s\n", lastCompleted)

		if recent := progress.recentErrors(); len(recent) > 0 {
			writeStdout("\n  \033[2mrecent errors\033[0m\n")
			for _, e := range slices.Backward(recent) {
				writeStdoutf("  \033[31m%s %-7s\033[0m %s\n",
					e.At.Format("15:04:05"), e.Stage, e.Message)
			}
		}
	}
}

// Worker presence windows — shared by the CLI status line, the web
// dashboard, and the non-TTY log. Check-in cadence is tens of seconds,
// so anything under workerActiveWindow is treated as "recently present"
// even with zero active claims. The lower bound used to be 10min; the
// non-TTY log once used 30s, which made workers flicker offline
// between polls. Keep all three presentations in lockstep.
const (
	workerActiveWindow   = 20 * time.Minute
	workerInactiveWindow = 60 * time.Minute
	// workerRetentionWindow is how long a worker remains on the dashboard
	// after its last contact.
	workerRetentionWindow = 72 * time.Hour
)

// workerStatus returns a display status and ANSI dot color for a worker.
// Active claims > 0 means the worker is busy (green). Otherwise, fall
// back to time-based: active within workerActiveWindow, inactive up to
// workerInactiveWindow, down beyond that.
func workerStatus(activeClaims int, idle time.Duration) (status string, dot string) {
	green := "\033[32m●\033[0m"
	yellow := "\033[33m●\033[0m"
	red := "\033[31m●\033[0m"

	if activeClaims > 0 {
		return "", green
	}
	switch {
	case idle < workerActiveWindow:
		return "", green // recently active, just idle
	case idle < workerInactiveWindow:
		return fmt.Sprintf("inactive %s", shortDuration(idle)), yellow
	default:
		return fmt.Sprintf("down %s", shortDuration(idle)), red
	}
}

func logWorkerStatus(workers []namedWorkerStats, nodeRates map[string]float64, oldestClaims map[string]hopper.WorkerClaim) {
	for i := range workers {
		online := time.Since(workers[i].LastSeen) < workerActiveWindow
		status := "online"
		if !online {
			status = "offline"
		}
		attrs := []any{
			"worker", workers[i].Name,
			"status", status,
			"slots", workers[i].Slots,
			"claimed", workers[i].TotalClaimed,
			"analyzed", workers[i].Analyzed,
			"errors", workers[i].Errors,
		}
		if r := nodeRates[workers[i].Name]; r > 0.05 {
			attrs = append(attrs, "rate", fmt.Sprintf("%.1f/s", r))
		}
		if workers[i].RSSMB > 0 {
			attrs = append(attrs, "rss_mb", workers[i].RSSMB)
		}
		if workers[i].Load1 > 0 {
			attrs = append(attrs, "load1", fmt.Sprintf("%.2f", workers[i].Load1))
		}
		if claim, ok := oldestClaims[workers[i].Name]; ok {
			attrs = append(attrs,
				"oldest_job", filepath.Base(claim.Path),
				"oldest_age", shortDuration(time.Since(claim.ClaimedAt)))
		}
		// Why the worker is/isn't pulling more: free buffer room (0 = saturated,
		// so it stops polling on purpose), and what its last poll asked for vs got
		// (want>got with room means hopper had nothing for it).
		attrs = append(attrs,
			"buffer_room", workers[i].BufferRoom,
			"want", workers[i].LastWant,
			"got", workers[i].LastClaim)
		if workers[i].MemCeilingMB > 0 {
			attrs = append(attrs, "mem_mb",
				fmt.Sprintf("%d/%d", workers[i].MemReservedMB, workers[i].MemCeilingMB))
		}
		// Room to spare but a stale last poll = the poll loop is wedged, not just
		// saturated (a full buffer stops polling normally).
		if workers[i].BufferRoom > 0 && !workers[i].LastPollAt.IsZero() {
			if age := time.Since(workers[i].LastPollAt); age > workerActiveWindow {
				attrs = append(attrs, "poll_age", shortDuration(age))
			}
		}
		slog.Info("litmus worker", attrs...)
	}
}

// logLoadSummary emits the final "directory complete" line with the
// per-stage counters and analysis timing stats gathered during the load.
func logLoadSummary(start time.Time, experimentTag string, dirs []struct{ dir, label string }, progress *loadProgress) {
	analyzed := progress.analyzed.Load()
	elapsed := time.Since(start)
	attrs := []any{
		"dirs", len(dirs),
		"walked", progress.walked.Load(), "hashed", progress.hashed.Load(),
		"inserted", progress.inserted.Load(),
		"skipped", progress.skipped.Load(), "markers", progress.markers.Load(),
		"too_small", progress.tooSmall.Load(), "too_large", progress.tooLarge.Load(),
		"cache_hits", progress.cacheHits.Load(),
		"analyzed", analyzed,
		"exploded", progress.exploded.Load(),
		"errors", progress.errors.Load(),
		"elapsed", elapsed.Round(time.Millisecond),
	}
	if analyzed > 0 {
		throughput := float64(analyzed) / elapsed.Seconds()
		attrs = append(attrs,
			"avg_score", int(progress.scoreSum.Load()/analyzed),
			"throughput_per_sec", fmt.Sprintf("%.2f", throughput),
			"analyze_avg_ms", progress.analyzeDurationSum.Load()/analyzed/int64(time.Millisecond),
			"analyze_min_ms", progress.analyzeDurationMin.Load()/int64(time.Millisecond),
			"analyze_max_ms", progress.analyzeDurationMax.Load()/int64(time.Millisecond),
		)
	}
	if experimentTag != "" {
		attrs = append(attrs, "experiment", experimentTag)
	}
	slog.Info("directory complete", attrs...)
}

// Marker file conventions (shared with cyclotron):
//
//	._<filename>.BENIGN — file is actually benign (overrides --bad label)
//	._<filename>.BAD    — file is actually malicious (overrides --good label)
const (
	markerPrefix = "._"
	markerBenign = ".BENIGN"
	markerBad    = ".BAD"
)

// isMarkerFile returns true if the filename is itself a marker (e.g. ._foo.whl.BENIGN).
func isMarkerFile(name string) bool {
	return strings.HasPrefix(name, markerPrefix) &&
		(strings.HasSuffix(name, markerBenign) || strings.HasSuffix(name, markerBad))
}

// isForagerSidecar reports whether name is a forager vendor-fetch metadata
// sidecar rather than sample content. The current naming is a hidden dotfile
// (".<sha256>.sidecar.json"); the legacy form is a bare "<sha256>.json". Both
// describe a sibling binary and must never be ingested as samples — forager
// direct-inserts the real row, and on a disaster-recovery walk the binary
// carries its own provenance.
func isForagerSidecar(name string) bool {
	if strings.HasSuffix(name, ".sidecar.json") {
		return true
	}
	if stem, ok := strings.CutSuffix(name, ".json"); ok {
		return isHexSHA256Name(stem)
	}
	return false
}

// isForagerTemp reports whether name is one of forager's in-flight download
// temporaries (".forager-<32 hex>.tmp"). forager writes a download into such a
// file and hard-links it to its real name only once the body is complete, so a
// file still carrying this name is a partial artifact by definition: the
// process was killed mid-download and its deferred cleanup never ran. Ingesting
// one files a truncated sample under a name derived from its random suffix,
// which is how "@hyclaw/cli-darwin-arm64 3f96d1bb…" (511KB of a 29MB tarball)
// entered the catalog.
func isForagerTemp(name string) bool {
	stem, ok := strings.CutSuffix(name, ".tmp")
	if !ok {
		return false
	}
	stem, ok = strings.CutPrefix(stem, ".forager-")
	if !ok {
		return false
	}
	return len(stem) == 32 && isLowerHex(stem)
}

// isLowerHex reports whether s is non-empty and entirely lowercase hex digits.
func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isHexSHA256Name reports whether s is exactly 64 lowercase hex digits, the
// shape of a forager sha256-named file.
func isHexSHA256Name(s string) bool {
	return len(s) == 64 && isLowerHex(s)
}

// checkMarker looks for a sibling marker file that contradicts the given label.
// Returns "benign" or "bad" if a marker exists, "" otherwise.
func checkMarker(path string) string {
	kind, _ := markerInfo(path)
	return kind
}

func markerInfo(path string) (kind string, mtime *time.Time) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	benign := filepath.Join(dir, markerPrefix+base+markerBenign)
	if info, err := os.Stat(benign); err == nil {
		t := info.ModTime()
		return "benign", &t
	}

	bad := filepath.Join(dir, markerPrefix+base+markerBad)
	if info, err := os.Stat(bad); err == nil {
		t := info.ModTime()
		return "bad", &t
	}

	return "", nil
}

// labeledPath is a file path with its classification label and the file type
// reported by cleave. The file type flows into the Sample row so DB queries
// can filter by type without waiting for analysis.
type labeledPath struct {
	path     string
	label    string
	fileType string
}

// pathLister enumerates recognized files under a directory and invokes emit
// for each one as cleave produces it. emit returns false when the caller
// wants to stop (typically because ctx.Done() fired on a blocked send), in
// which case the lister returns early with a nil error. Tests override this
// variable with a pure-Go walker that skips the real cleave binary.
var pathLister = streamCleaveIterFiles

// startEnumeration kicks off pathLister in a goroutine and streams results
// into a channel so file enumeration can overlap with other startup work
// (hash cache loading, DB migrations, etc.).
// sidecarSuffix names forager's per-artifact provenance sidecars (mirrors
// forager.SidecarSuffix; hopper sits below forager in the module graph and
// cannot import it). The sidecars live next to samples but are metadata, not
// samples, so enumeration skips them rather than ingesting one as a sample.
const sidecarSuffix = ".forage.json"

func isSidecarPath(path string) bool {
	return strings.HasSuffix(path, sidecarSuffix)
}

// stagingDirName is the subdirectory cooperating writers (forager, hopper
// uploads) use to assemble an artifact before atomically renaming the finished
// file into the sample tree. cleave's iter-files walks into it (it only skips
// .git), so enumeration must filter it here: a scratch file caught mid-write,
// or in the window before its rename/cleanup, would otherwise be ingested as a
// sample and leave a DB row pointing at a path that vanishes when the rename
// runs. Keep in sync with forager's stagingSubdir.
const stagingDirName = ".tmp"

// legacyUnpkgScratchSuffix matches the pre-staging scratch name forager wrote
// directly into the sample dir for unpkg-reconstructed tarballs. A forager that
// predates the staging-dir change still produces these, so skip them by name
// too until every forager is redeployed.
const legacyUnpkgScratchSuffix = "-unpkg-tmp.tgz"

// legacyPartialScratchPrefix matches the pre-staging vendor-fetch scratch name
// forager used directly in the host directory. Keep this guard for stale files
// left by an older forager or a crashed download; current forager stages these
// under .tmp instead.
const legacyPartialScratchPrefix = ".partial-"

// movePartialPrefixes name unpublished destination files left by interrupted
// cross-filesystem moves. Keep the old Draino prefix during the transition so
// stale recovery residue is never ingested as a distinct sample.
var movePartialPrefixes = []string{".hopper-move-", ".draino-"}

// isStagingPath reports whether path is a transient artifact that enumeration
// must not ingest: anything inside a stagingDirName component, or a known
// writer's temporary file sitting beside real samples.
func isStagingPath(path string) bool {
	if strings.HasSuffix(path, legacyUnpkgScratchSuffix) {
		return true
	}
	if strings.HasPrefix(filepath.Base(path), legacyPartialScratchPrefix) {
		return true
	}
	for _, prefix := range movePartialPrefixes {
		if strings.HasPrefix(filepath.Base(path), prefix) {
			return true
		}
	}
	// Match stagingDirName as a whole path component, not a substring, so a
	// legitimately-named file like "foo.tmp.tgz" is not skipped.
	return slices.Contains(strings.Split(path, string(filepath.Separator)), stagingDirName)
}

// enumerationStream carries both streamed paths and the authoritative completion
// status. Closing the paths channel says only that no more records are coming;
// callers must also receive a nil error from done before using the walk to infer
// absence.
type enumerationStream struct {
	started time.Time // when the listing began: what it lists is as of then or later
	paths   <-chan labeledPath
	done    <-chan error
}

// startEnumeration streams files under dir. A non-zero newerThan makes the
// enumeration incremental: only files modified at or after it are emitted.
func startEnumeration(ctx context.Context, dir string, newerThan time.Time) enumerationStream {
	started := time.Now()
	ch := make(chan labeledPath, 4096)
	done := make(chan error, 1)
	go func() {
		defer close(ch)
		slog.Info("listing files", "dir", dir, "newer_than", newerThan)
		err := pathLister(ctx, dir, newerThan, func(lp labeledPath) bool {
			if isSidecarPath(lp.path) {
				return true // provenance sidecar, not a sample; keep enumerating
			}
			if isDatasetMetadataPath(lp.path) {
				return true // a dataset's registry document: provenance, not a sample
			}
			if isStagingPath(lp.path) {
				return true // transient staging artifact; not a sample
			}
			select {
			case ch <- lp:
				return true
			case <-ctx.Done():
				return false
			}
		})
		if ctx.Err() == nil {
			setEnumerationHealth(dir, newerThan.IsZero(), err == nil)
		}
		if err != nil {
			slog.Warn("list files failed", "dir", dir, "error", err)
		}
		done <- err
		close(done)
	}()
	return enumerationStream{started: started, paths: ch, done: done}
}

// cleaveBinary is the path (or name, for $PATH lookup) of the cleave binary
// used for file enumeration. Set by the load command's --cleave flag.
var cleaveBinary = "cleave"

// streamCleaveIterFiles invokes `cleave iter-files` against dir and streams
// each decoded record to emit as cleave produces it. This lets the caller
// forward entries into the hash pipeline without buffering a whole
// directory's output first — the reason for the callback shape.
//
// Per-record decode errors stop the scan at the first bad record. A nonzero
// cleave exit caused by context cancellation is surfaced as an error so
// callers can unwind cleanly. A nonzero exit for any other reason degrades
// gracefully: whatever records were already emitted stay emitted, and a
// warn log captures the tail of cleave's stderr for diagnosis.
//
// Cleave's stderr is captured to a buffer and only shown on failure so the
// startup banner doesn't clutter every successful run.
func streamCleaveIterFiles(ctx context.Context, dir string, newerThan time.Time, emit func(labeledPath) bool) error {
	// Cleave uses its own directory-scan ceiling; hopper enforces its
	// configured limit when hashing each emitted file. --json is spelled out:
	// under any other format cleave opens stdout with its version banner,
	// which ends the decode below before the first record.
	args := []string{"iter-files", "--json", dir}
	// Incremental walk: let cleave skip files older than the cutoff by their
	// mtime, before it reads each file's magic bytes (the costly step on a cold
	// cache). --newer-than takes Unix seconds; requires a cleave that supports
	// the flag (deploy cleave before hopper starts passing it).
	if !newerThan.IsZero() {
		args = append(args, "--newer-than", strconv.FormatInt(newerThan.Unix(), 10))
	}

	start := time.Now()
	cmd := exec.CommandContext(ctx, cleaveBinary, args...)
	// Context cancellation stops a walker only while there is a parent alive to
	// do the cancelling. Ask the kernel to finish the job when there is not.
	dieWithParent(cmd)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("cleave iter-files stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("cleave iter-files start: %w", err)
	}
	// Walk helpers count against the workers' memory budget, not the
	// master's protected floor (see workercgroup.go).
	moveToWorkerCgroup(cmd.Process.Pid)
	slog.Info("cleave iter-files started", "dir", dir, "pid", cmd.Process.Pid)

	var emitted int
	var stopped bool
	var decodeErr error
	dec := json.NewDecoder(stdout)
	for dec.More() {
		var rec struct {
			Path     string `json:"path"`
			FileType string `json:"type"`
			Sz       int64  `json:"sz"`
		}
		if err := dec.Decode(&rec); err != nil {
			slog.Warn("cleave iter-files decode", "dir", dir, "error", err)
			decodeErr = fmt.Errorf("decode output: %w", err)
			break
		}
		if !emit(labeledPath{path: rec.Path, fileType: rec.FileType}) {
			stopped = true
			break
		}
		emitted++
	}
	// If the caller asked us to stop, drain stdout so cmd.Wait doesn't
	// block on a full pipe; the CommandContext will kill cleave when the
	// parent context fires, so any read error here is expected.
	if stopped {
		_, _ = io.Copy(io.Discard, stdout) //nolint:errcheck // drained for shutdown, error expected
	}

	waitErr := cmd.Wait()
	if waitErr != nil {
		// Context cancellation is an orderly shutdown, not a cleave crash.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("cleave iter-files: %w", ctxErr)
		}
		stderrTail := tailBytes(stderrBuf.Bytes(), 2048)
		slog.Warn("cleave iter-files exited with error",
			"dir", dir, "error", waitErr, "emitted", emitted, "stderr", stderrTail)
		return errors.Join(decodeErr,
			fmt.Errorf("cleave iter-files: %w (emitted=%d, stderr: %s)", waitErr, emitted, stderrTail))
	}
	if decodeErr != nil {
		return fmt.Errorf("cleave iter-files: %w", decodeErr)
	}
	slog.Info("cleave iter-files complete",
		"dir", dir, "files", emitted, "elapsed", time.Since(start).Round(time.Millisecond))
	return nil
}

// tailBytes returns the last n bytes of b as a string, or all of b if
// shorter. Used to truncate captured subprocess stderr for log lines.
func tailBytes(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[len(b)-n:])
}

// hashResult bundles a sample with cache metadata so the pipeline can skip
// DB inserts for files that are both cache hits and already inserted.
type hashResult struct {
	sample   *hopper.Sample
	cacheKey cacheKey
	inserted bool // true if the hash cache says this SHA256 is already in the DB
}

// hashFile stats path, enforces size limits, consults the hash cache, and
// returns a Sample stamped with the cleave-classified file type. The file is
// only opened for reading on a cache miss. Pass "" for fileType in contexts
// that don't yet know it (tests, ad-hoc callers). Pass nil for progress when
// no cache-hit metric is being collected.
func hashFile(ctx context.Context, path, label, fileType, source string, cache *hashCache, progress *loadProgress) (hashResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return hashResult{}, err
	}

	if info.Size() < minFileSize {
		return hashResult{}, errTooSmall
	}
	if info.Size() >= maxFileSize {
		return hashResult{}, errTooLarge
	}

	dev, inode := fileStat(info)

	ck := cacheKey{dev: dev, inode: inode, size: info.Size(), mtime: info.ModTime().UnixNano()}

	// Check hash cache before reading file contents.
	if cache != nil {
		if cached, ins, ok := cache.lookup(ctx, dev, inode, info.Size(), info.ModTime()); ok {
			if progress != nil {
				progress.cacheHits.Add(1)
			}
			modTime := info.ModTime()
			s := &hopper.Sample{
				SHA256:      cached,
				Source:      source,
				Filename:    filepath.Base(path),
				FileType:    fileType,
				Label:       label,
				LabelSource: source,
				SizeBytes:   info.Size(),
				Path:        path,
				Mtime:       &modTime,
			}
			prov := extractPathProvenance(path, label)
			fillSampleProvenance(s, prov, filepath.Base(path))
			attachSidecarProvenance(s, path)
			attachDatasetMetadata(s, path)
			return hashResult{
				cacheKey: ck,
				sample:   s,
				inserted: ins,
			}, nil
		}
	}

	// Cache miss — open and read the file to compute SHA256.
	f, err := os.Open(path)
	if err != nil {
		return hashResult{}, err
	}
	defer f.Close() //nolint:errcheck // read-only file

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return hashResult{}, err
	}

	digest := hex.EncodeToString(h.Sum(nil))

	if cache != nil {
		cache.store(ctx, dev, inode, info.Size(), info.ModTime(), digest)
	}

	mtime := info.ModTime()
	s := &hopper.Sample{
		SHA256:      digest,
		Source:      source,
		Filename:    filepath.Base(path),
		FileType:    fileType,
		Label:       label,
		LabelSource: source,
		SizeBytes:   info.Size(),
		Path:        path,
		Mtime:       &mtime,
	}
	prov := extractPathProvenance(path, label)
	fillSampleProvenance(s, prov, filepath.Base(path))
	attachSidecarProvenance(s, path)
	attachDatasetMetadata(s, path)
	return hashResult{cacheKey: ck, sample: s}, nil
}

// attachSidecarProvenance loads the forager provenance sidecar next to an
// artifact (if present) into the sample's provenance column and projects the
// producer's claims into the scalar columns, the way the upload handler does
// for the same record on the wire. This is how the bad-feed corpora forager
// drops on disk without direct-inserting (virussign, malshare, and the rest)
// get a feed, url, and domain: the path names the feed, but only the sidecar
// knows where the bytes were fetched from. A claim the sidecar makes wins over
// what the path parse guessed; a claim it does not make leaves the path's
// answer in place. A missing or malformed sidecar is the common case and
// silently changes nothing; the insert conflict clause preserves any
// provenance a prior direct-insert already wrote.
func attachSidecarProvenance(s *hopper.Sample, artifactPath string) {
	data, err := os.ReadFile(artifactPath + sidecarSuffix)
	if err != nil || !json.Valid(data) {
		return
	}
	var sc hopper.Sidecar
	if err := json.Unmarshal(data, &sc); err != nil {
		return
	}
	s.Provenance = data
	if !sc.Fetch.At.IsZero() {
		at := sc.Fetch.At
		s.FetchedAt = &at
	}
	// Prefer the producer's recorded filename over the on-disk basename: it is
	// the original upstream name (e.g. "k.php"), immune to a transient sha-named
	// copy a relocation may leave beside the sample. The sha256 binds the sidecar
	// to these exact bytes, so adopt the name only when it matches what we hashed.
	if sc.Artifact.Filename != "" && strings.EqualFold(sc.Artifact.SHA256, s.SHA256) {
		s.Filename = sc.Artifact.Filename
	}
	if sc.Fetch.URL != "" {
		s.URL = sc.Fetch.URL
		if domain := uploadDomain(sc.Fetch.URL); domain != unknownDomain {
			s.Domain = domain
		}
	}
	// The discovery channel: the package's feed when the producer named one,
	// else the feed record's source — a corpus sidecar carries no package.
	feed := sc.Package.Feed
	if feed == "" && sc.Feed != nil {
		feed = sc.Feed.SourceID
	}
	if feed != "" {
		s.Feed = feed
	}
	if eco := pkgparse.NormalizeEcosystem(sc.Package.Ecosystem); eco != "" {
		s.Ecosystem = eco
	}
	if sc.Package.Name != "" {
		s.Package = sc.Package.Name
	}
	if sc.Package.Version != "" {
		s.Version = sc.Package.Version
	}
	if sc.Package.PURL != "" {
		s.PURLBase = pkgparse.VersionlessPURL(pkgparse.CanonicalizePURL(sc.Package.PURL))
	}
}

// fillSampleProvenance populates the provenance fields on s using the
// path-extracted values, falling back to filename parsing for any
// fields the path didn't carry. The forager layout has name in the
// path but not version, so we always parse the filename for version
// and use parsed name as a fallback when the path component was empty
// (legacy paths that predate the relayout migration).
func fillSampleProvenance(s *hopper.Sample, prov pathProvenance, filename string) {
	s.Feed = prov.feed
	// Normalize the path-extracted ecosystem through the runtime map.
	// Legacy paths put registry names ("npm"), file-type classifiers
	// ("elf"), or junk dataset names ("vxunderground-inthewild") in the
	// ecosystem slot — we want the canonical runtime name in the DB so
	// queries and dropdowns stay clean.
	s.Ecosystem = pkgparse.NormalizeEcosystem(prov.ecosystem)
	s.Domain = prov.domain
	s.Package = prov.pkg
	s.Version = prov.version
	// A coordinate-tier upload path carries a complete PURL, so the walk can
	// populate the queryable identity column without reading a sidecar.
	if prov.purl != "" {
		s.PURLBase = pkgparse.VersionlessPURL(prov.purl)
	}
	parsedName, parsedVersion, _ := pkgparse.ParseFilename(filename)
	if s.Package == "" {
		s.Package = parsedName
	}
	if s.Version == "" {
		// Prefer the name-anchored split: ParseFilename has to guess the
		// name/version boundary jointly, and digit-bearing names like
		// "@kl-starfish/test-01" make it absorb name segments into the version
		// ("01-1.0.0"). With the package name known, the split is unambiguous.
		if v := pkgparse.VersionForName(filename, s.Package); v != "" {
			s.Version = v
		} else {
			s.Version = parsedVersion
		}
	}
	inferWheelIdentity(s, filename)
	enrichFromVendorSidecar(s)
}

// inferWheelIdentity gives a PyPI wheel the package identity its filename
// already states, when nothing upstream supplied one. It is the last step of
// both entry paths — the walk (fillSampleProvenance) and the upload handler
// (uploadSample) — so it only ever fills gaps: a purl_base from a producer's
// sidecar or a coordinate path wins, and a version a producer claimed is kept.
//
// The gap is real and was costly. An upload with no sidecar lands under
// "_unknown" with no ecosystem, so purl_base stayed empty — and every triage
// queue and sighting join keys on purl_base+version, so the 2026-09-23 sckit
// wheel (memoryos-2.0.34-py3-none-any.whl) could not be matched against the
// advisory naming it, even though the claims table had the right name the
// whole time (claims are write-only by design; see claims.go).
//
// Only a wheel is inferred: the format is Python's alone, so the registry
// follows from the extension. An sdist is not — .tar.gz is every ecosystem's
// tarball — and a row whose ecosystem names something other than Python keeps
// whatever that path or producer said rather than being overruled by a suffix.
func inferWheelIdentity(s *hopper.Sample, filename string) {
	purl, version, ok := pkgparse.WheelIdentity(filename)
	if !ok {
		return
	}
	switch pkgparse.NormalizeEcosystem(s.Ecosystem) {
	case "", "python":
	default:
		return
	}
	if s.Ecosystem == "" {
		s.Ecosystem = pkgparse.NormalizeEcosystem("pypi")
	}
	if s.PURLBase == "" {
		s.PURLBase = purl
	}
	// A version carrying the wheel's compatibility tags is the tag-swallowing
	// misparse, not a claim, so it is corrected; any other stored version was
	// somebody's statement and stays.
	if s.Version == "" || strings.HasPrefix(s.Version, version+"-") {
		s.Version = version
	}
}

// enrichFromVendorSidecar fills url/feed/domain on a vendor-fetched sample from
// the provenance sidecar forager writes next to each binary
// (".<sha>.sidecar.json", or the legacy "<sha>.json"). The walk skips the
// sidecar as its own sample (isForagerSidecar); reading it here is how its
// metadata — most importantly the fetch URL — still reaches the binary's row
// when forager isn't direct-inserting (and after a from-scratch DR walk).
//
// Called while s.Path is still the absolute on-disk path (hashFile sets it
// before runDir rewrites it to the stored relative path), so the
// sidecar sibling resolves correctly.
func enrichFromVendorSidecar(s *hopper.Sample) {
	if s.SHA256 == "" || s.Path == "" {
		return
	}
	if !strings.Contains(filepath.ToSlash(s.Path), "/foraged/vendor/") {
		return
	}
	sc, ok := readVendorSidecar(filepath.Dir(s.Path), s.SHA256)
	if !ok {
		return
	}
	if s.URL == "" {
		s.URL = sc.FetchURL
	}
	if s.Feed == "" {
		s.Feed = sc.Source
	}
	if s.Domain == "" {
		s.Domain = vendorSidecarDomain(sc.Hostname)
	}
}

// vendorSidecar is the subset of forager's sidecar JSON that hopper consumes.
type vendorSidecar struct {
	FetchURL string `json:"fetch_url"`
	Source   string `json:"source"`
	Hostname string `json:"hostname"`
}

// readVendorSidecar reads and parses the forager sidecar for sha in dir,
// trying the current hidden name then the legacy bare name. Returns ok=false
// when neither exists or the JSON can't be parsed.
func readVendorSidecar(dir, sha string) (vendorSidecar, bool) {
	for _, name := range []string{"." + sha + ".sidecar.json", sha + ".json"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var v vendorSidecar
		if json.Unmarshal(b, &v) == nil {
			return v, true
		}
	}
	return vendorSidecar{}, false
}

// vendorSidecarDomain keeps only the leading host of a vendor hostname
// ("github.com/abiosoft/colima" → "github.com"), matching the value the
// dashboard groups by.
func vendorSidecarDomain(hostname string) string {
	if host, _, found := strings.Cut(hostname, "/"); found {
		return host
	}
	return hostname
}

// pathProvenance captures the metadata recoverable from a forager-output
// path. Whatever the path doesn't carry stays empty.
type pathProvenance struct {
	feed      string
	ecosystem string
	domain    string
	pkg       string
	version   string
	// purl is set only by the upload trees' coordinate tier, whose layout is a
	// reversible projection of the PURL. The foraged layout cannot recover one:
	// it names a registry and a package but never a version, so there is no
	// complete coordinate to rebuild.
	purl string
}

// extractPathProvenance parses provenance fields from a forager output path.
//
// New layout (forager 2026-05+, marker = "foraged"):
//
//	.../<label>/foraged/<runtime>/<domain>/<feed>/<name>/<file>
//
// Legacy harvest layout (still walked during the relayout transition):
//
//	.../bad/harvest/<feed>/<ecosystem>/<file>     → feed + ecosystem
//	.../bad/harvest/<feed>/<file>                 → feed only
//	.../<label>/harvest/<ecosystem>/<file>        → ecosystem only (good/unknown)
//
// "_unknown" placeholders that the relayout migration may have introduced
// for missing name are normalized to empty strings so they don't pollute
// downstream queries. Version is read from the filename (forager doesn't
// give version its own path component) and left empty when not parseable.
func extractPathProvenance(path, label string) pathProvenance {
	parts := strings.Split(filepath.ToSlash(path), "/")
	marker, idx := findLayoutMarker(parts, label)
	if idx < 0 {
		return datasetPathProvenance(parts)
	}
	if idx+1 >= len(parts) {
		return pathProvenance{}
	}
	after := parts[idx+1:]
	if len(after) < 2 {
		return pathProvenance{}
	}
	dirs := after[:len(after)-1]

	switch {
	case marker == "foraged":
		return parseForagedDirs(dirs)
	case isUploadProducer(marker):
		return parseUploadDirs(dirs)
	case isPromotionTree(marker):
		// Promotion keeps whatever layout the sample had where it was
		// discovered, so the grammar is whichever wrote it: an upload tree's
		// leading tier segment, or forager's runtime/domain/feed/name. "pkg"
		// and "sha" are reserved — neither is ever a runtime name — so the two
		// are told apart without guessing.
		if len(dirs) > 0 && (dirs[0] == coordinateTier || dirs[0] == digestTier) {
			return parseUploadDirs(dirs)
		}
		return parseForagedDirs(dirs)
	}
	return parseHarvestDirs(dirs, label)
}

// datasetPathProvenance names the curated corpus a dataset row came from. The
// trees are <label>/datasets/<group>/<name>/..., and the collection is the feed
// whatever registries or file types it holds: a static corpus is one provider,
// which is what the fairness cap and the triage queue both need to know.
// attachDatasetMetadata refines this for the collections that ship registry
// documents; this is the answer for the ones that do not (hash dumps, GitHub
// grab-bags, the Datadog dataset) and until a document is read. The id is the
// same slug attachDatasetMetadata writes, so both agree.
func datasetPathProvenance(parts []string) pathProvenance {
	for i, p := range parts {
		// group, name, and at least the file itself must follow.
		if p == "datasets" && i+3 < len(parts) {
			return pathProvenance{feed: datasetFeedID(parts[i+2])}
		}
	}
	return pathProvenance{}
}

// promotionTrees are the destinations a ruled or reviewed sample is moved into,
// by promoter's own passes or by /v1/triage/rulings. Each preserves the subpath the
// sample had in its discovery tree (see rulingPlan), so its provenance is still
// written in the path — just one level deeper than where it started.
var promotionTrees = []string{
	"foraged-promote",           // good/: ruled good
	"foraged-quarantine",        // bad/: ruled bad
	"foraged-suspicious-review", // review/: promoter's LLM tier wants a human
	"foraged-undetermined",      // review/: the LLM could not grade it
	"foraged-bad-review",        // review/: likely bad, awaiting confirmation
}

func isPromotionTree(marker string) bool { return slices.Contains(promotionTrees, marker) }

// findLayoutMarker scans path components for the layout-marker segment.
// Prefers a marker immediately following the label segment so paths that
// happen to contain the marker name as a package name don't confuse us.
// Returns the marker name and its index in parts, or ("", -1) if absent.
func findLayoutMarker(parts []string, label string) (marker string, idx int) {
	labelIdx := -1
	for i, p := range parts {
		if p == label || (label == "unknown" && isUnknownStorageRoot(p)) {
			labelIdx = i
		}
	}
	if labelIdx >= 0 && labelIdx+1 < len(parts) {
		switch next := parts[labelIdx+1]; {
		case next == "foraged", next == "harvest":
			return next, labelIdx + 1
		case next == "forager":
			// The incoming tree forager drops the bad-feed corpora into is the
			// foraged grammar under the collector's own name.
			return "foraged", labelIdx + 1
		case isUploadProducer(next), isPromotionTree(next):
			// Only recognized directly under the label. A producer name is an
			// ordinary word ("scan") that could equally be a package name
			// deeper in a path, so unlike the forager markers these never match
			// on the positional fallback below.
			return next, labelIdx + 1
		}
	}
	for i, p := range parts {
		if p == "foraged" || p == "harvest" {
			return p, i
		}
	}
	return "", -1
}

// parseForagedDirs maps the directory components between the "foraged"
// marker and the filename onto the new-layout provenance fields.
//
// Expected dirs slice (length 4+): [runtime, domain, feed, name...], where a
// scoped package name occupies more than one component.
// Shorter slices fall through gracefully — fields stay empty.
// Version is not a path component; it lives in the filename.
//
// The "_" placeholder for feed indicates "same as domain" — used for
// goodfeed paths where the discovery channel is the registry itself.
// Expand it back here so the DB row carries the actual feed value.
func parseForagedDirs(dirs []string) pathProvenance {
	p := pathProvenance{}
	if len(dirs) >= 1 {
		p.ecosystem = unknownToEmpty(dirs[0])
	}
	if len(dirs) >= 2 {
		p.domain = unknownToEmpty(dirs[1])
		// A sighting-driven fetch has no registry, so forager files it by digest
		// and the domain slot holds the tier name. Recording "sha256" as a
		// download domain would give the fairness cap a source that does not
		// exist; the sidecar's fetch URL supplies the real one.
		if p.domain == digestTier || p.domain == "sha256" {
			p.domain = ""
		}
	}
	if len(dirs) >= 3 {
		feed := unknownToEmpty(dirs[2])
		if feed == "_" {
			feed = p.domain
		}
		p.feed = feed
	}
	if len(dirs) >= 4 {
		// A scoped name spans several directories: forager's
		// sanitizePathSegment deliberately preserves the slash in a package
		// name, so "@vue/cli" is written as two levels. Rejoin everything past
		// the feed or the scope alone ("@vue") would be recorded as the package.
		p.pkg = unknownToEmpty(strings.Join(dirs[3:], "/"))
	}
	return p
}

// parseHarvestDirs preserves the legacy harvest-layout extraction: bad
// paths carry feed+ecosystem under harvest/, good/unknown carry only the
// ecosystem.
func parseHarvestDirs(dirs []string, label string) pathProvenance {
	switch label {
	case "bad":
		if len(dirs) == 1 {
			return pathProvenance{feed: dirs[0]}
		}
		return pathProvenance{feed: dirs[0], ecosystem: dirs[1]}
	default:
		return pathProvenance{ecosystem: dirs[0]}
	}
}

// unknownToEmpty maps the "_unknown" placeholder back to "" so callers
// don't have to special-case it. The placeholder is a marker forager's
// relayout migration uses for missing values; treating it as empty
// downstream keeps queries clean.
func unknownToEmpty(s string) string {
	if s == "_unknown" {
		return ""
	}
	return s
}

func cmdStats(ctx context.Context) error {
	f := flag.NewFlagSet("stats", flag.ExitOnError)
	dsn := f.String("db", "", "postgres connection string")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	counts, err := db.CountByLabel(ctx)
	if err != nil {
		return err
	}
	var total int
	for label, n := range counts {
		writeStdoutf("%-10s %d\n", label, n)
		total += n
	}
	writeStdoutf("%-10s %d\n", "total", total)
	return nil
}

func cmdBackfill(ctx context.Context) error {
	f := flag.NewFlagSet("backfill", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	// Migrate runs only schema migrations. Backfill is intentionally explicit
	// so normal startup/load paths do not spend minutes rewriting old rows.
	if err := db.Migrate(ctx); err != nil {
		return err
	}

	pending, err := db.BackfillPending(ctx)
	if err != nil {
		return err
	}
	logBackfillPending(pending)
	if pending.TotalRows() == 0 {
		slog.Info("backfill skipped; no matching rows")
		return nil
	}

	slog.Info("backfilling explicit legacy data repairs")
	stats, err := db.Backfill(ctx)
	if err != nil {
		return err
	}
	slog.Info("backfill complete", "scanned", stats.Scanned, "updated", stats.Updated, "markers_cleared", stats.MarkersCleared)
	return nil
}

// cmdBackfillLitmusLevel installs the lvl derive trigger and drains the
// existing litmus corpus at a resumable, low-rate pace. The cursor and pacing
// state live in hopper_kv, so an interrupted process can be restarted without
// rescanning from the beginning. The default 72-hour window is deliberately a
// target, not a lock or transaction lifetime: each batch commits independently.
func cmdBackfillLitmusLevel(ctx context.Context) error {
	f := flag.NewFlagSet("backfill-lvl", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	batch := f.Int("batch", 5000, "rows per committed batch")
	hours := f.Float64("hours", 72, "target duration for the initial corpus")
	reindex := f.Bool("reindex", true, "when the backfill finishes, rebuild the samples.lvl "+
		"indexes to reclaim the bloat its updates leave behind (once per database)")
	force := f.Bool("force-reindex", false, "rebuild the samples.lvl indexes even if this database has already done so")
	parseFlags(f, os.Args[2:])
	if *batch <= 0 {
		return errors.New("-batch must be positive")
	}
	if *hours < 0 {
		return errors.New("-hours must not be negative")
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return err
	}

	slog.Info("backfilling samples.lvl", "batch", *batch, "target_hours", *hours)
	stats, err := db.BackfillLitmusLevel(ctx, *batch, time.Duration(*hours*float64(time.Hour)))
	if err != nil {
		return err
	}
	slog.Info("litmus level backfill complete", "total", stats.Total,
		"scanned", stats.Scanned, "updated", stats.Updated, "cursor", stats.Cursor,
		"done", stats.Done)

	// Only once the corpus is drained. Rebuilding a half-filled index just means
	// the remaining half bloats it again, and this command is meant to be re-run
	// after an interrupted pass -- so an unfinished run must leave the repair for
	// the run that finishes.
	switch {
	case !*reindex:
	case !stats.Done && !*force:
		slog.Info("backfill incomplete; leaving the samples.lvl indexes to the run that finishes",
			"cursor", stats.Cursor)
	default:
		if err := db.ReindexLitmusLevel(ctx, *force); err != nil {
			return err
		}
	}
	return nil
}

// cmdRehealCrit repairs the max_crit/suspicious_count columns that the
// samples_derive_cleave_cols trigger zeroed for every cleave v8 row (the per-file
// trait array was renamed 'find'->'traits' in v8; the trigger only knew 'find',
// so it derived max_crit=0 for all post-v8 samples and silently dropped them from
// the bloom's bad tiers and every criticality gate). Migrate first so the fixed
// trigger is in place before healing, then drain the broken backlog. Idempotent:
// only rows whose corrected criticality is non-zero are rewritten.
func cmdRehealCrit(ctx context.Context) error {
	f := flag.NewFlagSet("reheal-crit", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := db.Migrate(ctx); err != nil {
		return err
	}

	slog.Info("rehealing max_crit/suspicious_count for cleave v8 rows")
	n, err := db.RehealCleaveCrit(ctx)
	if err != nil {
		return err
	}
	slog.Info("reheal-crit complete", "rows_repaired", n)
	return nil
}

// cmdRepairParents clears samples.parent on rows the ledger says are stored on
// disk under their own sha. Such a row makes handleFile stream-extract from an
// archive for bytes it could open directly, and answer 422 when that archive no
// longer holds the member — see repairStandaloneParentsPG. Safe to re-run.
func cmdRepairParents(ctx context.Context) error {
	f := flag.NewFlagSet("repair-parents", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	dryRun := f.Bool("dry-run", false, "report how many rows would be repaired, change nothing")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := db.Migrate(ctx); err != nil {
		return err
	}

	slog.Info("repairing samples.parent on rows stored standalone", "dry_run", *dryRun)
	n, err := db.RepairStandaloneParents(ctx, *dryRun)
	if err != nil {
		return err
	}
	slog.Info("repair-parents complete", "rows_repaired", n, "dry_run", *dryRun)
	return nil
}

// cmdBackfillPURL derives samples.purl_base for older rows that have a package
// coordinate but no stored PURL identity — the backlog from before forager
// derived it on write, plus rows whose runtime ecosystem the old registry-only
// mapping could not translate (javascript/rust/java/…), which is what kept the
// bad-PURL bloom near-empty. It rebuilds from the ecosystem + package columns via
// the shared pkgparse builder and never overwrites an existing purl_base, so it is
// safe to re-run.
func cmdBackfillPURL(ctx context.Context) error {
	f := flag.NewFlagSet("backfill-purl", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := db.Migrate(ctx); err != nil {
		return err
	}

	slog.Info("backfilling purl_base from ecosystem+package")
	n, err := db.BackfillPURL(ctx)
	if err != nil {
		return err
	}
	slog.Info("backfill-purl complete", "rows_filled", n)
	return nil
}

// cmdBackfillClaims projects identity claims out of stored envelopes that
// already carry ident blocks (generation >= 8) — rows analyzed after v8
// shipped but before the claims table existed, and the completeness sweeper
// to run once a --pre-ident rescan wave has drained. Resumable (--start-id)
// and idempotent; safe to re-run any time.
// cmdBackfillVersion recovers samples.version from the stored location
// filename. Run it before reconcile-corroborated: a package row with an
// identity but no recorded release cannot be narrowed against an advisory's
// affected list, so reconciling first reads "unrecorded version" as "version
// the advisory does not name" and clears real evidence.
func cmdBackfillVersion(ctx context.Context) error {
	f := flag.NewFlagSet("backfill-version", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	dryRun := f.Bool("dry-run", false, "report what would be filled without writing")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	// No migration, for the same reason reconcile-corroborated skips it: this
	// writes a column that has always existed, and taking the whole schema's
	// DDL locks on a live cluster to change nothing is how the last
	// maintenance command failed to run at all.
	slog.Info("recovering samples.version from location filenames", "dry_run", *dryRun)
	n, err := db.BackfillVersion(ctx, *dryRun)
	if err != nil {
		return err
	}
	verb := "filled"
	if *dryRun {
		verb = "would fill"
	}
	fmt.Printf("%s %d sample versions from their location filename\n", verb, n)
	slog.Info("backfill-version complete", "rows_filled", n, "dry_run", *dryRun)
	return nil
}

func cmdBackfillClaims(ctx context.Context) error {
	f := flag.NewFlagSet("backfill-claims", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	startID := f.Int64("start-id", 0, "resume the walk after this samples.id")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return err
	}

	slog.Info("backfilling claims from stored ident-bearing envelopes", "start_id", *startID)
	rows, claims, err := db.BackfillClaims(ctx, *startID)
	if err != nil {
		return err
	}
	slog.Info("backfill-claims complete", "rows_walked", rows, "claims_upserted", claims)
	return nil
}

// cmdCanonicalizePURLs rewrites every stored purl_base onto the current
// canonical spelling — the follow-up whenever a normalization fold changes
// (the AUR namespace move, PEP 503 PyPI names, extension-id case folds).
// Batched by id cursor so it never locks more than ~20k rows at a time,
// idempotent (canonicalization is a fixed point), and safe to re-run or
// interrupt. Run with -dry-run first to see how many rows a fold touches;
// rebuild the published bloom filters afterwards so the exported keys match.
// cmdDropSightings clears the named sources out of the ledger so that a
// re-walk rebuilds them.
//
// The old rows record only that somebody flagged something. A re-walk through
// parallax records which releases, how strong a claim, which body of evidence,
// and when the source itself published it — but it cannot correct the old rows
// in place, because a version-less row and a versioned one are different keys
// and both would survive. Dropping first is what makes the rebuild a
// correction rather than an addition.
//
// Sequence: drop, then let forager's sightings sync run (it walks every list),
// then the corroborated flag is set again as the rows land.
//
// Name only sources parallax re-walks completely. Anything whose rows arrive
// one at a time — virustotal and triage lookups, cyclotron's blog sweeps —
// would simply be lost.
func cmdDropSightings(ctx context.Context) error {
	f := flag.NewFlagSet("drop-sightings", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	list := f.String("sources", "", "comma-separated sources to drop (required)")
	dryRun := f.Bool("dry-run", true, "report what would be dropped without deleting")
	parseFlags(f, os.Args[2:])

	var sources []string
	for name := range strings.SplitSeq(*list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			sources = append(sources, name)
		}
	}
	if len(sources) == 0 {
		return errors.New("drop-sightings: -sources is required")
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	// Deliberately does NOT migrate.
	//
	// This command counts and deletes rows by source; it reads no column the
	// original sightings table lacked. Migrating first would take the whole
	// schema's DDL locks on a live database to change nothing — and against a
	// running hopper it does not merely waste time, it loses the lock race and
	// the command never gets to do its job.
	counts, err := db.DropSightings(ctx, sources, *dryRun)
	if err != nil {
		return err
	}
	// Printed, not just logged: the whole point of the dry run is for a person
	// to read the counts before deleting anything, and hopper's logs go to a
	// file. A destructive command that appears to do nothing is its own hazard.
	var total int64
	slices.Sort(sources)
	for _, source := range sources {
		n := counts[source]
		total += n
		if n == 0 {
			fmt.Printf("%-16s %10s  nothing recorded under this name\n", source, "-")
			continue
		}
		fmt.Printf("%-16s %10d\n", source, n)
	}
	fmt.Printf("%-16s %10d\n", "TOTAL", total)

	if *dryRun {
		fmt.Println("\ndry run: nothing deleted. Re-run with -dry-run=false to delete,")
		fmt.Println("then rebuild with: forager sightings -db <dsn>")
		slog.Info("drop-sightings dry run", "rows", total)
		return nil
	}
	fmt.Println("\ndropped. Rebuild with: forager sightings -db <dsn>")
	slog.Info("sightings dropped", "rows", total)
	return nil
}

// cmdReconcileCorroborated makes samples.corroborated match the sightings ledger
// exactly, in both directions: it marks samples something cites and clears
// samples nothing cites any more.
//
// This is a REPAIR TOOL, not part of normal operation. Nothing schedules it and
// nothing depends on it: the sightings_corroborate triggers settle the flag
// inside the transaction that writes the ledger, in both directions, and the
// ingest side covers the one case a trigger cannot see (a citation already on
// file when the sample arrives). A correct database gets zero and zero from this.
//
// What it is for is history and restores — samples that arrived before either of
// those mechanisms existed, and any database loaded from a dump taken without
// them. Run it once after deploying them, and after a restore. If a scheduled run
// ever reports a nonzero count, that is a bug in the triggers or the ingest fill,
// not routine maintenance: find the writer that got past them.
//
// Run it AFTER a drop-and-rebuild, not between the two: the re-walk re-cites
// most of what a drop orphaned, so reconciling first only does the work twice.
// Safe to interrupt — each batch commits on its own and re-running finishes.
// cmdDedupeLocations shares duplicate top-level bytes within filesystems.
// --consolidate also retires copies on other filesystems, using classification
// before age to select the survivor. Workflow paths and unresolved rulings stay.
// ZFS snapshots may retain freed blocks until they expire.
func cmdDedupeLocations(ctx context.Context) error {
	f := flag.NewFlagSet("dedupe-locations", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	dataDir := f.String("data", "", "sample data root")
	dryRun := f.Bool("dry-run", false, "report what would be collapsed without changing anything (does not verify contents)")
	consolidate := f.Bool("consolidate", false, "also retire copies on other filesystems, retaining the oldest copy in the resolved label directory")
	verify := f.Bool("verify", false, "rehash sample bytes instead of trusting catalogued SHA256 identities")
	workers := f.Int("workers", 4, "maximum sample groups to process concurrently")
	batch := f.Int("batch", 500, "samples to examine per database round trip")
	limit := f.Int("limit", 0, "stop after examining this many samples (0 = no limit)")
	after := f.String("after", "", "resume from this sha256 (exclusive)")
	parseFlags(f, os.Args[2:])

	if *dataDir == "" {
		return errors.New("pass --data <directory> (the sample tree holding the copies)")
	}
	if resolved, err := filepath.EvalSymlinks(*dataDir); err == nil {
		*dataDir = resolved
	}
	if *batch <= 0 {
		return errors.New("--batch must be positive")
	}
	if *workers <= 0 {
		return errors.New("--workers must be positive")
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	var examined, linked, removed, obsolete, unresolved, skipped int
	var saved int64
	cursor := *after
	started := time.Now()
	for {
		if err := ctx.Err(); err != nil {
			break
		}
		size := *batch
		if *limit > 0 && *limit-examined < size {
			size = *limit - examined
		}
		if size <= 0 {
			break
		}
		shas, err := db.DuplicateLocationSHAs(ctx, cursor, size)
		if err != nil {
			return err
		}
		if len(shas) == 0 {
			break
		}
		result, err := dedupeLocationBatch(ctx, shas, *workers, func(ctx context.Context, sha string) (hopper.DedupeResult, error) {
			return db.DedupeLocationsWithOptions(ctx, *dataDir, sha, hopper.LocationDedupeOptions{
				Consolidate: *consolidate, DryRun: *dryRun, Verify: *verify,
			})
		})
		if err != nil {
			return fmt.Errorf("dedupe batch after %q failed; resume from that cursor: %w", cursor, err)
		}
		examined += len(shas)
		linked += result.Linked
		removed += result.Removed
		obsolete += result.Obsolete
		unresolved += result.Unresolved
		skipped += result.Skipped
		saved += result.BytesSaved
		// Advance only after the entire batch succeeds. A retry from the preceding
		// cursor safely revisits any groups completed out of order before a failure.
		cursor = shas[len(shas)-1]
		rate := float64(examined) / time.Since(started).Seconds()

		slog.Info("dedupe progress", "examined", examined, "linked", linked,
			"removed", removed, "obsolete", obsolete, "unresolved", unresolved, "skipped", skipped, "saved", humanBytes(saved),
			"workers", *workers, "verify", *verify, "samples_per_second", rate, "cursor", cursor)

		fmt.Printf("dedupe: examined=%d linked=%d retired=%d obsolete=%d unresolved=%d skipped=%d saved=%s rate=%.1f/s cursor=%s\n",
			examined, linked, removed-obsolete, obsolete, unresolved, skipped, humanBytes(saved), rate, cursor)
	}

	verb, retired := "collapsed", "retired"
	if *dryRun {
		verb, retired = "would collapse", "would be retired"
	}
	fmt.Printf("examined %d samples with multiple locations; %s %d copies (%s); skipped %d\n",
		examined, verb, linked, humanBytes(saved), skipped)
	fmt.Printf("%d cross-filesystem copies %s; %d obsolete location rows %s; %d unresolved samples left unconsolidated\n",
		removed-obsolete, retired, obsolete, retired, unresolved)
	if examined > 0 {
		fmt.Printf("resume with --after %s\n", cursor)
	}
	return nil
}

// dedupeLocationBatch bounds concurrent disk I/O and joins every worker before
// returning. Callers must advance their resume cursor only on complete success.
func dedupeLocationBatch(
	ctx context.Context, shas []string, workers int,
	dedupe func(context.Context, string) (hopper.DedupeResult, error),
) (hopper.DedupeResult, error) {
	if workers <= 0 {
		return hopper.DedupeResult{}, errors.New("dedupe workers must be positive")
	}
	results := make([]hopper.DedupeResult, len(shas))
	group, workerCtx := errgroup.WithContext(ctx)
	group.SetLimit(workers)
	for i, sha := range shas {
		group.Go(func() error {
			if err := workerCtx.Err(); err != nil {
				return err
			}
			result, err := dedupe(workerCtx, sha)
			results[i] = result
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return hopper.DedupeResult{}, err
	}
	var total hopper.DedupeResult
	for _, r := range results {
		total.Linked += r.Linked
		total.Removed += r.Removed
		total.Obsolete += r.Obsolete
		total.Unresolved += r.Unresolved
		total.Skipped += r.Skipped
		total.BytesSaved += r.BytesSaved
	}
	return total, nil
}

// humanBytes formats a byte count in the powers-of-1024 units df -h prints, so
// a reported saving can be compared against the pool directly.
func humanBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(1024), 0
	for v := n / 1024; v >= 1024; v /= 1024 {
		div *= 1024
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// cmdReopenAcquisitions is the deliberate counterpart to the terminal claim.
//
// A target that has been claimed for recovery is never retried by the system:
// that is what makes "attempt the expensive chain once, ever" true, and it is
// why one Wayback query stopped being re-issued 52 times a day. The cost is
// that a pass killed mid-attempt abandons its target silently. This spends the
// fetches again, on purpose, for targets an operator has decided are worth it.
//
// --unfinished-only reopens just the abandoned set -- claimed, never reported
// an outcome -- which is the metric hopper.acquisitions.retired_without_outcome
// counts. Without it, every unsuccessful target is reopened; that is the right
// choice only after something changes the outcome, such as fixing a recovery
// source. Acquired targets are never reopened: we already hold those bytes.
//
// It works on the verdict tables, where forager's claims and the queue it
// drains live, and offers each target's sightings again (see
// store.ReopenAcquisitions): a claim forager has stamped attempted is never
// read again, so deleting the claim alone would reopen nothing.
func cmdReopenAcquisitions(ctx context.Context) error {
	f := flag.NewFlagSet("reopen-acquisitions", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	schema := f.String("store", "verdict", "schema holding the verdict tables")
	unfinishedOnly := f.Bool("unfinished-only", false,
		"reopen only targets claimed without ever reporting an outcome")
	dryRun := f.Bool("dry-run", false, "report how many would reopen without writing")
	parseFlags(f, os.Args[2:])

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *schema)
	if err != nil {
		return err
	}
	defer pool.Close()

	r, err := st.ReopenAcquisitions(ctx, f.Args(), *unfinishedOnly, *dryRun)
	if err != nil {
		return err
	}
	if *dryRun {
		writeStdoutf("would reopen %d acquisition targets and offer %d sightings again\n", r.Targets, r.Sightings)
	} else {
		writeStdoutf("reopened %d acquisition targets and offered %d sightings again; "+
			"the next pass will attempt each target once\n", r.Targets, r.Sightings)
	}
	if r.Unmapped > 0 {
		writeStdoutf("%d targets name no sighting subject; no pass will offer them\n", r.Unmapped)
	}
	slog.Info("acquisitions reopened", "targets", r.Targets, "sightings", r.Sightings,
		"unmapped", r.Unmapped, "unfinished_only", *unfinishedOnly, "dry_run", *dryRun, "schema", *schema)
	return nil
}

func cmdReconcileCorroborated(ctx context.Context) error {
	f := flag.NewFlagSet("reconcile-corroborated", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	// No migration: this reads and writes columns that have always existed,
	// and taking the whole schema's DDL locks on a live cluster to change
	// nothing is how the last maintenance command failed to run at all.
	//
	// Mark first, then clear. The two are independent — one walks the ledger,
	// the other walks the flagged samples — but in this order a subject that is
	// both newly cited and newly orphaned settles on the ledger's answer.
	slog.Info("marking samples the ledger cites (pass 1 of 2)")
	marked, err := db.RemarkCorroborated(ctx)
	if err != nil {
		return err
	}
	slog.Info("clearing samples nothing cites (pass 2 of 2)", "marked", marked)
	cleared, err := db.ReconcileCorroborated(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("marked %d samples a sighting cites, cleared %d cited by nothing or only at another version\n",
		marked, cleared)
	slog.Info("corroboration reconciled", "marked", marked, "cleared", cleared)
	return nil
}

func cmdCanonicalizePURLs(ctx context.Context) error {
	f := flag.NewFlagSet("canonicalize-purls", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	dryRun := f.Bool("dry-run", false, "report what would be rewritten without writing")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	// No migration, for the same reason reconcile-corroborated skips it: this
	// rewrites purl_base and sightings.subject, columns that have always
	// existed, so the whole schema's DDL is taken to change nothing.
	//
	// It is not merely wasteful. Index migrations run with lock_timeout = 0 and
	// so wait forever, and invalidPGIndex reads indisvalid = false as "left
	// broken by a crash" when it is equally the state of an index another
	// hopper is building right now. On 2026-08-24 that combination parked this
	// command for 22 minutes trying to DROP idx_samples_sighted_purl out from
	// under the production hopper that was 24 minutes into building it.
	slog.Info("canonicalizing stored purl_base spellings", "dry_run", *dryRun)
	n, err := db.CanonicalizePURLBases(ctx, *dryRun)
	if err != nil {
		return err
	}
	// The sightings ledger keys corroboration by the same version-less
	// canonical purl_base; drifted subject spellings would silently miss the
	// exact-match joins, so re-key it in the same pass.
	s, err := db.CanonicalizeSightingSubjects(ctx, *dryRun)
	if err != nil {
		return err
	}
	// Rewriting a subject does not touch samples.corroborated — AddSightings
	// sets that as it writes, and nothing has written since. A citation that
	// only now names a real sample would stay uncorroborated without this, which
	// is precisely how digest-wearing-a-purl rows left 767 confirmed-malicious
	// samples looking uncited to the acquit queue.
	var marked int64
	if !*dryRun && s > 0 {
		if marked, err = db.RemarkCorroborated(ctx); err != nil {
			return err
		}
	}
	slog.Info("canonicalize-purls complete",
		"rows_rewritten", n, "sightings_rewritten", s, "samples_marked_corroborated", marked, "dry_run", *dryRun)
	return nil
}

// cmdPrune drops sample_locations rows whose files are gone from disk (ENOENT)
// and marks any top-level sample left with no surviving location skip='missing'.
// It stats the tree directly, so it MUST run on a host that holds the full sample
// corpus — on a partial mirror it would mark present-in-corpus files missing. The
// serving loop (`hopper load`) deliberately never prunes; this is the explicit,
// operator-run maintenance step instead. A 40%-of-rows safety cap aborts the
// unmount/wrong-root case; --force lifts it after you've confirmed the mount. A
// re-observed file auto-reverts skip to ” on the next walk, so a mistaken prune
// self-heals.
func cmdPrune(ctx context.Context) error {
	f := flag.NewFlagSet("prune", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	dataDir := f.String("data", "", "fully mounted sample data root")
	force := f.Bool("force", false, "bypass the 40%-of-rows safety cap (use only after confirming the data root is fully mounted)")
	parseFlags(f, os.Args[2:])

	if *dataDir == "" {
		return errors.New("pass --data <directory> (the fully-mounted sample tree)")
	}
	// Resolve symlinks + absolute so paths match the roots stored in the DB.
	if resolved, err := filepath.EvalSymlinks(*dataDir); err == nil {
		*dataDir = resolved
	}
	if abs, err := filepath.Abs(*dataDir); err == nil {
		*dataDir = abs
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return err
	}

	maxFraction := 0.40
	if *force {
		maxFraction = 1.0
	}
	removed, err := db.PruneMissingLocations(ctx, *dataDir, maxFraction)
	switch {
	case err == nil:
		slog.Info("pruned missing locations", "removed", removed, "data_dir", *dataDir)
		return nil
	case errors.As(err, new(*hopper.PruneSafetyExceeded)):
		return fmt.Errorf("prune safety cap tripped — refusing to delete; pass --force after confirming the data root is fully mounted: %w", err)
	default:
		return fmt.Errorf("prune missing locations: %w", err)
	}
}

// cmdRepairMissing looks for on-disk bytes backing skip='missing' samples
// without re-walking the data root: it stats samples.path plus every path
// hopper already has on file in sample_locations for that sha256. When
// found, the sample's authoritative path is repointed there (preferring
// whichever candidate sits under the pool directory matching the sample's
// label, e.g. bad/) and skip is cleared. --dry-run by default (pass --apply
// to write) since this flips label-bearing skip flags, not just location
// bookkeeping like prune.
func cmdRepairMissing(ctx context.Context) error {
	f := flag.NewFlagSet("repair-missing", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	dataDir := f.String("data", "", "fully mounted sample data root")
	apply := f.Bool("apply", false, "write the fixes (default: report only)")
	parseFlags(f, os.Args[2:])

	if *dataDir == "" {
		return errors.New("pass --data <directory> (the fully-mounted sample tree)")
	}
	if resolved, err := filepath.EvalSymlinks(*dataDir); err == nil {
		*dataDir = resolved
	}
	if abs, err := filepath.Abs(*dataDir); err == nil {
		*dataDir = abs
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return err
	}

	stats, err := db.RepairMissingLocations(ctx, *dataDir, *apply)
	if err != nil {
		return fmt.Errorf("repair missing locations: %w", err)
	}
	if *apply {
		slog.Info("repair-missing complete", "checked", stats.Checked,
			"fixed", stats.Fixed, "still_missing", stats.StillMissing)
	} else {
		slog.Info("repair-missing dry-run (pass --apply to write)", "checked", stats.Checked,
			"would_fix", stats.Fixed, "still_missing", stats.StillMissing)
	}
	return nil
}

// cmdRescan queues files for re-analysis. With --go-modules it queues, in the
// verdict store's queue, up to --limit Go-named files still typed "zip" whose
// last scan predates scan's go_module type, as an operator's rescan
// (store.QueueRequested): see rescanGoModules.
//
// Every other mode writes the legacy tables' repair tier (rescan_priority=1),
// drained behind new ingestion so it never starves fresh work. Workers claim
// from the verdict store's queue when serve runs with --store (the default),
// so those modes are inert there, and they go with the legacy tables on
// 2027-01-01 (PLAN_TODO.md, "Legacy tables"). With
// --missing-members it flags every truncated archive that has no member rows —
// the historical data-loss backlog from the old async explosion. With
// --missing-litmus it flags every top-level sample that has a cleave verdict but
// no litmus (ml) envelope; those rows match no claim tier's predicate, so this
// is the only thing that makes them reachable again. With
// --pre-ident it flags every active top-level sample whose stored envelope
// predates the per-file identity block (claims backfill; --types narrows the
// sweep for a tiered rollout, --dry-run counts without flagging). Otherwise it
// flags the SHA-256s given as arguments. For an interactive, ahead-of-new rescan
// of a single file, use prism's per-file rescan button (RequestRescan).
func cmdRescan(ctx context.Context) error {
	f := flag.NewFlagSet("rescan", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	missingMembers := f.Bool("missing-members", false, "flag every truncated archive that has no member rows")
	missingLitmus := f.Bool("missing-litmus", false, "flag every top-level sample with a cleave verdict but no litmus (ml) envelope")
	preIdent := f.Bool("pre-ident", false, "flag active top-level samples analyzed before the identity-block envelope (claims backfill)")
	types := f.String("types", "", "with --pre-ident: comma-separated file_type filter, e.g. pe,macho,elf (empty = every type)")
	goModules := f.Bool("go-modules", false,
		"queue Go-named files still typed zip, scanned before go_module was recognized, as operator rescans in the verdict store")
	limit := f.Int("limit", 1000, "with --go-modules: queue at most this many files, newest first")
	before := f.String("before", store.GoModuleRollout.Format(time.DateOnly),
		"with --go-modules: queue only files last scanned before this, RFC3339 or YYYY-MM-DD "+
			"(default: when the fleet came to recognize go_module); keep it fixed across runs")
	storeSchema := f.String("store", "verdict", "with --go-modules: schema holding the verdict tables")
	dryRun := f.Bool("dry-run", false, "with --pre-ident or --go-modules: count matching rows without queueing them")
	parseFlags(f, os.Args[2:])

	if *goModules {
		st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
		if err != nil {
			return err
		}
		defer pool.Close()
		return rescanGoModules(ctx, st, *before, *limit, *dryRun)
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return err
	}

	if *missingMembers {
		n, err := db.QueueMissingMembersForRepair(ctx)
		if err != nil {
			return err
		}
		slog.Info("queued memberless archives for repair", "count", n)
		return nil
	}

	if *missingLitmus {
		n, err := db.QueueMissingLitmusForRepair(ctx)
		if err != nil {
			return err
		}
		slog.Info("queued litmus-less samples for repair", "count", n)
		return nil
	}

	if *preIdent {
		var fileTypes []string
		for t := range strings.SplitSeq(*types, ",") {
			if t = strings.TrimSpace(t); t != "" {
				fileTypes = append(fileTypes, t)
			}
		}
		n, err := db.QueuePreIdentForRepair(ctx, fileTypes, *dryRun)
		if err != nil {
			return err
		}
		slog.Info("pre-ident rescan", "matched", n, "types", *types, "dry_run", *dryRun)
		return nil
	}

	shas := f.Args()
	if len(shas) == 0 {
		return errors.New("rescan: pass --missing-members, --missing-litmus, --pre-ident, --go-modules, or one or more SHA-256 arguments")
	}
	norm := make([]string, len(shas))
	for i, s := range shas {
		s = strings.ToLower(s)
		if !validSHA256(s) {
			return fmt.Errorf("rescan: %q is not a SHA-256", shas[i])
		}
		norm[i] = s
	}
	n, err := db.QueueRescan(ctx, norm)
	if err != nil {
		return err
	}
	slog.Info("queued samples for repair-tier rescan", "requested", len(norm), "queued", n)
	return nil
}

// rescanGoModules runs rescan --go-modules. The cutoff must not move between
// runs: a zip that is not a module is rescanned once, and its new scan keeps it
// out of later runs only while it is later than the cutoff (store.GoModuleRollout).
func rescanGoModules(ctx context.Context, st *store.Store, before string, limit int, dryRun bool) error {
	cutoff, err := time.Parse(time.RFC3339, before)
	if err != nil {
		if cutoff, err = time.Parse(time.DateOnly, before); err != nil {
			return fmt.Errorf("rescan: --before %q: want RFC3339 or YYYY-MM-DD", before)
		}
	}
	if cutoff.After(time.Now()) {
		return fmt.Errorf("rescan: --before %s is in the future", before)
	}
	if !dryRun && limit <= 0 {
		return fmt.Errorf("rescan: --limit must be positive, got %d", limit)
	}
	n, err := st.QueueGoModules(ctx, cutoff, limit, dryRun)
	if err != nil {
		return err
	}
	if dryRun {
		slog.Info("go-module rescan dry-run", "matched", n, "before", cutoff.Format(time.RFC3339))
		return nil
	}
	slog.Info("queued go-module candidates as operator rescans", "queued", n, "limit", limit, "before", cutoff.Format(time.RFC3339))
	return nil
}

func logBackfillPending(p hopper.BackfillPending) {
	slog.Info("backfill pending rows",
		"total", p.TotalRows(),
		"cleave_columns", p.CleaveColumns,
		"file_type_empties", p.FileTypeEmpties,
		"archive_member_litmus_candidates", p.ArchiveMemberLitmus,
		"archive_member_analyzed_at", p.ArchiveMemberAnalyzed,
		"stale_good_markers", p.StaleGoodMarkers,
		"stale_bad_markers", p.StaleBadMarkers)
}

// cmdPurgeUnsupported deletes samples that were analyzed but cleave could
// not classify — i.e. the file_type column came back empty. Dry-run by
// default: pass --apply to actually delete. Uses the idx_samples_file_type
// index so it's cheap even on multi-million-row tables.
func cmdPurgeUnsupported(ctx context.Context) error {
	f := flag.NewFlagSet("purge-unsupported", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	apply := f.Bool("apply", false, "actually delete rows (default is dry-run)")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	if !*apply {
		n, err := db.PurgeUnsupported(ctx, true)
		if err != nil {
			return err
		}
		writeStdoutf("would delete %d unsupported row(s) (cleave_result set, file_type empty)\n", n)
		writeStdoutLine("re-run with --apply to actually delete")
		return nil
	}

	slog.Info("purging unsupported rows")
	n, err := db.PurgeUnsupported(ctx, false)
	if err != nil {
		return err
	}
	slog.Info("purge complete", "deleted", n)
	return nil
}

// cmdNormalizeEcosystems re-applies pkgparse.NormalizeEcosystem to every
// distinct ecosystem value already stored, rewriting legacy/junk labels to
// their canonical runtime or clearing them when no runtime is known. It
// repairs rows written before the normalizer existed (feed names like
// "objectivesee", file-type tags like "c_linux") that the sticky upsert
// would otherwise preserve forever. Dry-run by default; pass --apply to write.
func cmdNormalizeEcosystems(ctx context.Context) error {
	f := flag.NewFlagSet("normalize-ecosystems", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	apply := f.Bool("apply", false, "actually rewrite rows (default is dry-run)")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	values, err := db.DistinctEcosystems(ctx)
	if err != nil {
		return err
	}

	// Build the old→new remap, skipping values that already normalize to
	// themselves. The whole set is applied in one pass per table below.
	mapping := make(map[string]string, len(values))
	var cleared int
	for _, v := range values {
		n := pkgparse.NormalizeEcosystem(v)
		if n == v {
			continue
		}
		mapping[v] = n
		if n == "" {
			cleared++
			writeStdoutf("would clear %q (no known runtime)\n", v)
		} else {
			writeStdoutf("would rewrite %q -> %q\n", v, n)
		}
	}

	if !*apply {
		writeStdoutf("%d distinct value(s) would change (%d cleared); re-run with --apply to write\n", len(mapping), cleared)
		return nil
	}
	rows, err := db.UpdateEcosystems(ctx, mapping)
	if err != nil {
		return err
	}
	slog.Info("ecosystem normalization complete", "distinct_changed", len(mapping), "cleared", cleared, "rows_updated", rows)
	return nil
}

// cmdBackfillEcosystems fills in samples.ecosystem for rows that have none,
// reading the answer from the sample's own analyzed file type
// (pkgparse.NormalizeEcosystem over samples.file_type).
//
// It repairs the population normalize-ecosystems structurally cannot: a
// hash-corpus sample (MalwareBazaar, tria.ge, MalShare, vx-underground) has no
// registry to name, so before pkgparse's table learned the file-type
// vocabulary its ecosystem was written empty — and a value→value remap has no
// value to work from. Analysis has since typed the bytes, which is the missing
// answer: a PE is "windows", a Mach-O "macos", a maldoc "document".
//
// A row that already carries an ecosystem is never touched — this fills the
// empty column, it does not overrule a registry — and a file type that names
// no single platform (zip, html, text) is left empty rather than guessed.
// Dry-run by default; pass --apply to write. Idempotent and safe to re-run.
func cmdBackfillEcosystems(ctx context.Context) error {
	f := flag.NewFlagSet("backfill-ecosystems", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	apply := f.Bool("apply", false, "actually write rows (default is dry-run)")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	counts, err := db.FileTypesMissingEcosystem(ctx)
	if err != nil {
		return err
	}

	// Build file_type → ecosystem, dropping the types that name no platform.
	// They are reported as skipped: a big count against an unmapped type is
	// the signal that pkgparse's file-type block is missing an entry.
	mapping := make(map[string]string, len(counts))
	var fillable, skipped int
	for _, ft := range slices.Sorted(maps.Keys(counts)) {
		eco := pkgparse.NormalizeEcosystem(ft)
		if eco == "" {
			skipped += counts[ft]
			writeStdoutf("skip %-10s %8d row(s) — no ecosystem for this file type\n", ft, counts[ft])
			continue
		}
		mapping[ft] = eco
		fillable += counts[ft]
		writeStdoutf("fill %-10s %8d row(s) -> %s\n", ft, counts[ft], eco)
	}

	if !*apply {
		writeStdoutf("%d sample(s) across %d file type(s) would be filled, %d left empty; "+
			"re-run with --apply to write\n", fillable, len(mapping), skipped)
		return nil
	}
	rows, err := db.SetEcosystemFromFileType(ctx, mapping)
	if err != nil {
		return err
	}
	slog.Info("ecosystem backfill complete", "file_types", len(mapping), "rows_updated", rows, "left_empty", skipped)
	return nil
}

// cmdCascadeBackfill propagates existing good/bad archive labels onto their
// members for archives labeled before CascadeLabel existed: bad archives demote
// their suspicious (score >= 30) unknown members, good archives promote their
// unknown members. Dry-run by default — it reports the member counts that would
// change; re-run with --apply to write. Idempotent and safe to re-run.
func cmdCascadeBackfill(ctx context.Context) error {
	f := flag.NewFlagSet("cascade-backfill", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	apply := f.Bool("apply", false, "actually relabel members (default is dry-run)")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	pending, err := db.CascadeBackfillPending(ctx)
	if err != nil {
		return err
	}
	if !pending {
		slog.Info("cascade backfill: nothing to do")
		writeStdoutf("no good/bad archive has unknown members; nothing to cascade\n")
		return nil
	}

	slog.Info("cascade backfill starting", "apply", *apply)
	st, err := db.CascadeBackfill(ctx, !*apply)
	if err != nil {
		return err
	}
	if !*apply {
		writeStdoutf("would demote %d member(s) across %d bad archive(s) and promote %d across %d good archive(s); re-run with --apply to write\n",
			st.MembersDemoted, st.BadArchives, st.MembersPromoted, st.GoodArchives)
		writeStdoutf("note: dry-run sums each archive independently; a member shared by a bad and a good\n")
		writeStdoutf("      archive is counted in both, but --apply resolves it bad (bad-first)\n")
		return nil
	}
	slog.Info("cascade backfill complete",
		"bad_archives", st.BadArchives, "members_demoted", st.MembersDemoted,
		"good_archives", st.GoodArchives, "members_promoted", st.MembersPromoted)
	return nil
}

// cmdCleanup walks each cleanup stage, reports how many rows match, and
// (with --apply) prompts per stage before deleting. Without --apply the
// command is read-only — always safe to run for a quick status report.
func cmdCleanup(ctx context.Context) error {
	f := flag.NewFlagSet("cleanup", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	apply := f.Bool("apply", false, "actually delete rows (default is count-only)")
	yes := f.Bool("yes", false, "skip per-stage confirmation prompts")
	only := f.String("stage", "", "only operate on the named stage")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	stages := hopper.CleanupStages
	if *only != "" {
		s, ok := hopper.CleanupStageByName(*only)
		if !ok {
			names := make([]string, len(hopper.CleanupStages))
			for i := range hopper.CleanupStages {
				names[i] = hopper.CleanupStages[i].Name
			}
			return fmt.Errorf("unknown stage %q; valid: %s", *only, strings.Join(names, ", "))
		}
		stages = []hopper.CleanupStage{s}
	}

	reader := bufio.NewReader(os.Stdin)
	var totalDeleted int64
	for _, s := range stages {
		n, err := db.CountCleanup(ctx, s)
		if err != nil {
			return err
		}
		if n == 0 {
			writeStdoutf("%-11s  0 rows\n", s.Name)
			continue
		}
		writeStdoutf("%-11s  %d rows — %s\n", s.Name, n, s.Description)

		if !*apply {
			continue
		}

		if !*yes {
			writeStdoutf("  delete %d rows? [y/N] ", n)
			ans, err := reader.ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return fmt.Errorf("read confirmation: %w", err)
			}
			switch strings.TrimSpace(strings.ToLower(ans)) {
			case "y", "yes":
			default:
				writeStdoutLine("  skipped")
				continue
			}
		}

		deleted, err := db.ApplyCleanup(ctx, s)
		if err != nil {
			return err
		}
		writeStdoutf("  deleted %d rows\n", deleted)
		totalDeleted += deleted
	}

	if *apply {
		writeStdoutf("\nTotal deleted: %d rows\n", totalDeleted)
		return nil
	}
	writeStdoutLine("")
	writeStdoutLine("Dry run. To delete:")
	writeStdoutLine("  hopper cleanup --apply                    # prompt per stage")
	writeStdoutLine("  hopper cleanup --apply --yes              # no prompts")
	writeStdoutLine("  hopper cleanup --apply --stage=missing    # one stage only")
	return nil
}

type sampleListFunc func(context.Context, *hopper.DB, int, int) ([]*hopper.Sample, error)

// reviewOpts bundles the flags shared by the review subcommands so their
// setup can return a single value instead of a 5-tuple.
type reviewOpts struct {
	fs    *flag.FlagSet
	dsn   *string
	score *int
	limit *int
	flush *bool
}

func reviewFlags(name string) reviewOpts {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	score := fs.Int("threshold", 85, "score threshold")
	fs.IntVar(score, "score", 85, "score threshold (deprecated: use --threshold)")
	return reviewOpts{
		fs:    fs,
		dsn:   fs.String("db", "", "database connection string"),
		score: score,
		limit: fs.Int("limit", 100, "maximum rows to print"),
		flush: fs.Bool("flush", false, "delete matching review markers and restore the underlying label"),
	}
}

func runReviewCommand(ctx context.Context, args []string, name string, list sampleListFunc) error {
	o := reviewFlags(name)
	parseFlags(o.fs, args)

	db, err := openDB(ctx, *o.dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	samples, err := list(ctx, db, *o.score, *o.limit)
	if err != nil {
		return err
	}
	if *o.flush {
		return flushReviewSamples(ctx, db, name, samples)
	}
	for _, s := range samples {
		age := sampleAgeDays(s.Mtime)
		if name == "benign-review" || name == "bad-review" {
			age = sampleAgeDays(s.MarkerMtime)
		}
		writeStdoutf("%4d  %-64s  %-5d  %-4s  %-6s  %-8s  %s\n",
			s.ID, s.SHA256, s.Score, age, s.Label, s.LabelSource, s.Path)
	}
	return nil
}

func flushReviewSamples(ctx context.Context, db *hopper.DB, name string, samples []*hopper.Sample) error {
	if name != "benign-review" && name != "bad-review" {
		return fmt.Errorf("%s does not support --flush", name)
	}

	targetLabel := "bad"
	targetSource := "flush"
	if name == "bad-review" {
		targetLabel = "good"
	}

	for _, s := range samples {
		markerPath := reviewMarkerPath(name, s.Path)
		if err := os.Remove(markerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove marker for %s: %w", s.Path, err)
		}
		if err := db.Reclassify(ctx, s.SHA256, targetLabel, targetSource); err != nil {
			return err
		}
		if err := db.SetSkip(ctx, s.SHA256, ""); err != nil {
			return err
		}
		writeStdoutf("flushed  %-64s  %s\n", s.SHA256, s.Path)
	}
	return nil
}

func reviewMarkerPath(name, samplePath string) string {
	suffix := markerBenign
	if name == "bad-review" {
		suffix = markerBad
	}
	dir := filepath.Dir(samplePath)
	base := filepath.Base(samplePath)
	return filepath.Join(dir, markerPrefix+base+suffix)
}

func sampleAgeDays(ts *time.Time) string {
	if ts == nil {
		return ""
	}
	days := max(int(time.Since(*ts).Hours()/24), 0)
	return strconv.Itoa(days)
}

func cmdTriage(ctx context.Context) error {
	f := flag.NewFlagSet("triage", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string")
	count := f.Int("count", 40, "maximum rows per dataset")
	baseURL := f.String("url", "http://127.0.0.1:8081", "hopper API base URL")
	out := f.String("out", "/var/tmp/hopper-triage", "output root directory")
	ecosystem := f.String("ecosystem", "", "filter by ecosystem (e.g. wolfi, archlinux)")
	fileType := f.String("file-type", "", "filter by file type (e.g. apk, pkg.tar.zst)")
	parseFlags(f, os.Args[2:])

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	filter := hopper.TriageFilter{Ecosystem: *ecosystem, FileType: *fileType}

	type dataset struct {
		fetch func(context.Context, int) ([]*hopper.Sample, error)
		name  string
	}
	datasets := []dataset{
		{name: "bad", fetch: func(ctx context.Context, n int) ([]*hopper.Sample, error) {
			return db.TriageBad(ctx, n, time.Now().Add(-hopper.BadFreshness), filter)
		}},
		{name: "good", fetch: func(ctx context.Context, n int) ([]*hopper.Sample, error) { return db.TriageGood(ctx, n, filter) }},
		{name: "new", fetch: func(ctx context.Context, n int) ([]*hopper.Sample, error) { return db.TriageNew(ctx, n, filter) }},
		{name: "review", fetch: func(ctx context.Context, n int) ([]*hopper.Sample, error) { return db.TriageReview(ctx, n, filter) }},
	}

	if err := os.RemoveAll(*out); err != nil {
		return fmt.Errorf("clear output dir: %w", err)
	}

	// Reuse connections across the serial run for throughput, and bound each
	// attempt with its own context deadline rather than a single client Timeout:
	// a blanket timeout would also abort a legitimately large download, while a
	// per-attempt deadline lets a slow sample finish yet still caps a true hang.
	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
		},
	}
	var totalOK, totalFail int

	for _, ds := range datasets {
		samples, err := ds.fetch(ctx, *count)
		if err != nil {
			return fmt.Errorf("%s: %w", ds.name, err)
		}
		writeStdoutf("%s: fetching %d samples...\n", ds.name, len(samples))

		for _, s := range samples {
			bucket := s.Ecosystem
			if bucket == "" {
				bucket = s.Feed
			}
			if bucket == "" {
				bucket = s.Source
			}
			if bucket == "" {
				bucket = "unknown"
			}
			name := s.Filename
			if name == "" {
				name = s.SHA256
			}

			destDir := filepath.Join(*out, ds.name, bucket)
			if err := os.MkdirAll(destDir, 0o750); err != nil {
				return fmt.Errorf("mkdir %s: %w", destDir, err)
			}
			dest := filepath.Join(destDir, name)

			apiURL := strings.TrimRight(*baseURL, "/") + "/v1/files/" + s.SHA256
			detail, ok := fetchSample(ctx, client, apiURL, dest)
			if !ok {
				writeStdoutf("  err %-64s  %s\n", s.SHA256, detail)
				totalFail++
				continue
			}
			writeStdoutf("  ok  %-64s  %s/%s/%s\n", s.SHA256, ds.name, bucket, name)
			totalOK++
		}
	}

	writeStdoutf("\nSummary: %d ok, %d failed\n", totalOK, totalFail)
	return nil
}

const (
	// triageMaxAttempts bounds retries per sample: enough to ride out a brief
	// server saturation window (each shed is a fast 503 + Retry-After) without
	// turning a permanently-broken sample into a long stall.
	triageMaxAttempts = 4
	// triageAttemptTimeout caps a single GET — generous, since a large sample on
	// a slow link is legitimate; it is the per-attempt context deadline that
	// replaces a blanket client timeout.
	triageAttemptTimeout = 5 * time.Minute
	triageBackoffBase    = 500 * time.Millisecond
	triageBackoffMax     = 10 * time.Second
	triageErrBodyMax     = 512 // bytes of a non-200 body to surface in the log line
)

// fetchSample downloads one sample to dest, serial but resilient: it retries
// transient network errors and a 503/429 (honoring the server's Retry-After)
// with bounded backoff, surfaces the server's structured error body on a
// permanent failure, and reuses the client's connection pool for throughput.
// Returns "ok" / true on success, else a human-readable reason / false.
func fetchSample(ctx context.Context, client *http.Client, fileURL, dest string) (string, bool) {
	backoff := triageBackoffBase
	var last string
	for attempt := range triageMaxAttempts {
		if attempt > 0 {
			if !sleepCtx(ctx, backoff) {
				return "canceled", false
			}
			backoff = min(backoff*2, triageBackoffMax)
		}

		reqCtx, cancel := context.WithTimeout(ctx, triageAttemptTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fileURL, http.NoBody)
		if err != nil {
			cancel()
			return "bad request: " + err.Error(), false
		}
		// /v1/files requires a bearer token on a master deployed with
		// --token-file, loopback callers included.
		authorizeRequest(req)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return "canceled", false
			}
			last = "request failed: " + classifyNetErr(err)
			continue // transient: retry with backoff
		}

		if resp.StatusCode == http.StatusOK {
			werr := streamToFile(resp.Body, dest)
			resp.Body.Close() //nolint:errcheck,gosec // body fully read or errored; close is best-effort
			cancel()
			if werr != nil {
				return "write failed: " + werr.Error(), false // local issue; a retry won't help
			}
			return "ok", true
		}

		// Non-200: read a short body so hopper's structured error is visible.
		body := errBodySnippet(resp.Body)
		retryAfter, hasRA := retryAfterSeconds(resp.Header.Get("Retry-After"))
		code := resp.StatusCode
		resp.Body.Close() //nolint:errcheck,gosec // best-effort close
		cancel()

		detail := fmt.Sprintf("%d %s", code, body)
		if code == http.StatusServiceUnavailable || code == http.StatusTooManyRequests {
			last = detail
			if hasRA {
				backoff = retryAfter
			}
			continue // server shed load: back off and retry
		}
		return detail, false // other 4xx/5xx: permanent, do not retry
	}
	return last + " (gave up after retries)", false
}

// streamToFile writes r to dest, reporting the first of the copy or close error.
func streamToFile(r io.Reader, dest string) error {
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

// classifyNetErr renders a transport error as a short, human diagnosis so the
// triage line distinguishes a timeout from a connection reset from anything else.
func classifyNetErr(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout awaiting response"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return err.Error()
}

// errBodySnippet reads up to triageErrBodyMax bytes of a non-200 body and folds
// it to a single trimmed line for the log.
func errBodySnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, triageErrBodyMax)) //nolint:errcheck // best-effort diagnostic
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\n", " "))
}

// retryAfterSeconds parses the integer-seconds form of a Retry-After header.
// The HTTP-date form is unsupported and reported absent, so the caller falls
// back to its own backoff.
func retryAfterSeconds(h string) (time.Duration, bool) {
	if n, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && n >= 0 {
		return time.Duration(n) * time.Second, true
	}
	return 0, false
}

func cmdFalsePositives(ctx context.Context) error {
	return runReviewCommand(ctx, os.Args[2:], "false-positives",
		func(ctx context.Context, db *hopper.DB, _, limit int) ([]*hopper.Sample, error) {
			return db.FalsePositives(ctx, limit)
		})
}

func cmdFalseNegatives(ctx context.Context) error {
	return runReviewCommand(ctx, os.Args[2:], "false-negatives",
		func(ctx context.Context, db *hopper.DB, _, limit int) ([]*hopper.Sample, error) {
			return db.FalseNegatives(ctx, limit)
		})
}

func cmdBenignReview(ctx context.Context) error {
	return runReviewCommand(ctx, os.Args[2:], "benign-review",
		func(ctx context.Context, db *hopper.DB, score, limit int) ([]*hopper.Sample, error) {
			return db.BenignReview(ctx, score, limit)
		})
}

func cmdBadReview(ctx context.Context) error {
	return runReviewCommand(ctx, os.Args[2:], "bad-review",
		func(ctx context.Context, db *hopper.DB, score, limit int) ([]*hopper.Sample, error) {
			return db.BadReview(ctx, score, limit)
		})
}

func cmdConflictReview(ctx context.Context) error {
	return runReviewCommand(ctx, os.Args[2:], "conflict-review",
		func(ctx context.Context, db *hopper.DB, score, limit int) ([]*hopper.Sample, error) {
			return db.ConflictReview(ctx, score, limit)
		})
}

func isTTY() bool {
	fileInfo, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fileInfo.Mode() & os.ModeCharDevice) != 0
}

// poolWaitWarnRatio is how much of the interval may be spent waiting on the
// pool semaphore before the snapshot is promoted to a warning. Expressed per
// connection, since N connections can accumulate N seconds of wait per second
// without anything being wrong. A tenth of that is generous and still catches
// real starvation by a wide margin.
const poolWaitWarnRatio = 0.1

// logPoolStatsLoop emits a snapshot of the pgxpool every 30s. Anything other
// than baseline numbers (acquired_conns near max, non-zero acquire_wait) is a
// pool-saturation signal.
//
// Saturation is logged at WARN, not INFO, and that distinction is the whole
// point: this process runs at WARN in production, so the INFO snapshot below
// has never appeared in a deployed log. A starved pool was therefore invisible
// here for as long as it existed — found instead, on 2026-09-15, by reading
// db_pool_wait_duration_seconds_total out of /_/metrik. The routine snapshot
// stays at INFO for -v; the condition an operator must act on escalates.
func logPoolStatsLoop(ctx context.Context, db *hopper.DB) {
	pool := db.Pool()
	if pool == nil {
		return
	}
	const interval = 30 * time.Second
	t := time.NewTicker(interval)
	defer t.Stop()
	var lastWait time.Duration
	var lastEmpty int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s := pool.Stat()

		// Deltas, not totals: a counter that grew fast an hour ago should not
		// keep firing, and a total large enough to alarm on is one that has
		// already been ignored for a long time.
		waitDelta := s.AcquireDuration() - lastWait
		emptyDelta := s.EmptyAcquireCount() - lastEmpty
		lastWait, lastEmpty = s.AcquireDuration(), s.EmptyAcquireCount()

		budget := time.Duration(float64(s.MaxConns()) * poolWaitWarnRatio * float64(interval))
		attrs := []any{
			"acquired", s.AcquiredConns(),
			"idle", s.IdleConns(),
			"total", s.TotalConns(),
			"max", s.MaxConns(),
			"acquire_count", s.AcquireCount(),
			"acquire_wait", s.AcquireDuration().Round(time.Millisecond),
			"wait_last_interval", waitDelta.Round(time.Millisecond),
			"empty_acquire", s.EmptyAcquireCount(),
			"empty_last_interval", emptyDelta,
			"canceled_acquire", s.CanceledAcquireCount(),
		}
		if waitDelta > budget {
			slog.WarnContext(ctx, "pg pool saturated: callers are blocking on connections",
				append(attrs, "wait_budget", budget.Round(time.Millisecond),
					"remedy", "raise pool_max_conns in the DSN, or poolSize for this app")...)
			continue
		}
		slog.InfoContext(ctx, "pg pool stats", attrs...)
	}
}
