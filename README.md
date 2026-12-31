# hopper

hopper is the sample registry, job queue, and result store for the Atomdrift
malware-analysis pipeline. It catalogs files and provenance, serves bytes to
authorized workers, accepts Atomdrift Scan results, and exposes the labeled
data used to train Azoth.

This is infrastructure for running a scan fleet or research corpus. To scan a
file on one machine, install
[Atomdrift Scan](https://github.com/atomdrift-project/scan) instead.

```text
collectors ──► hopper ──► postdoc workers
                 │              │
                 └◄── results ──┘
                 │
                 └──► collimator / cyclotron / prism
```

## What it provides

- PostgreSQL storage for samples, labels, provenance, verdicts, and reports
- Pull-based jobs for horizontally scaled `postdoc worker` processes
- A file and result API with worker liveness and retry handling
- Local filesystem ingestion from `bad/`, `good/`, `sighted/`, `inconclusive/`, `dual-use/`, `pending/`, `review/`, and hot `incoming/` pools (legacy `purgatory/` remains readable)
- A dashboard for queue depth, workers, and analysis rates
- Review, rescan, reconciliation, import, and backfill commands

## Requirements

- Go 1.25.4 or newer and CGO to build hopper
- `postdoc` to classify files new to ingestion and for the default local
  analysis worker
- PostgreSQL 17 or newer; several corpus operations use `JSON_TABLE`

Production deployments should use normal database authentication, backup, and
network controls.

## Build and test

```bash
make build
make test
./hopper
```

## Local quick start

Create a small labeled pool:

```text
samples/
├── bad/
├── good/
├── dual-use/
├── inconclusive/
├── incoming/
├── pending/
├── review/
└── sighted/
```

`bad/`, `good/`, `sighted/`, `inconclusive/`, and `dual-use/` carry classification labels;
`pending/`, `review/` and `incoming/` are workflow roots holding label
`unknown`. `inconclusive/` holds samples carefully reviewed without enough
evidence for a confident benign or malicious verdict. `dual-use/` holds reviewed
tooling with legitimate and malicious applications that make a binary training
label inappropriate. Capability alone does not make every general-purpose tool
dual-use, and does not override evidence that a particular artifact is malicious.
Both reviewed labels are excluded from binary training and routine triage,
including queues that otherwise compare detectors regardless of label.
They have equal precedence above `bad`, so re-ingestion and pool reconciliation
cannot undo a reviewed ruling or switch between them. An explicit ruling can.

`purgatory` remains an input alias for `inconclusive`; new rulings write only the
canonical label and pool. Ingestion still discovers legacy `purgatory/` as
`inconclusive` until its catalogued locations have been migrated.

`incoming/`, `pending/`, and `review/` are physical workflow roots. Samples in
all three retain the catalog label `unknown`, and moves between them preserve
the complete suffix below the root. New API uploads land in `incoming/`.

Start a disposable local PostgreSQL instance (this needs PostgreSQL's
`initdb`, `postgres`, `createdb`, and `pg_isready` tools) and create the
schema:

```bash
./hopper serve --dir ~/.hopper --port 5433
./hopper init --db postgres://localhost:5433/hopper
```

`hopper serve` uses trust authentication and is intended only for local
development. Do not expose that database to a network.

Then ingest the pool:

```bash
./hopper load \
  --db postgres://localhost:5433/hopper \
  --data ./samples \
  --local \
  --workers 1
```

`load` remains running: it watches the corpus, runs the local worker, and
serves two listeners — the work API (`--api-addr`) and the HTML dashboard
(`--dashboard-addr`, every interface by default). They are separate so each
carries one access policy: the API requires a bearer token, the dashboard has
none — it is read-only, so keep it on a trusted network and never route the
tunnel to it. `--local`, or `--dashboard-addr 127.0.0.1:8082`, binds it back to
loopback for an SSH forward.

## Production outline

```bash
./hopper init --db "$DATABASE_URL"
./hopper load \
  --db "$DATABASE_URL" \
  --data /srv/samples \
  --api-addr 0.0.0.0:8081 \
  --token-file ~/.tok/hopper \
  --dashboard-addr 0.0.0.0:8082
```

`--token-file` requires `Authorization: Bearer <token>` on every API route
except the liveness, readiness, and metrics probes and `security.txt` — loopback callers included,
because a Cloudflare tunnel terminates on loopback and a loopback exemption
would be an internet exemption. Clients (scan's workers and uploader, hopper's
own `triage` and `post-triage`) read the same token from `~/.tok/hopper`. The
deploy scripts generate one on first run and install it for the service user;
rotation is an edit plus a restart, since it is read once at startup.

Run `./hopper <command> -h` for command-specific flags. Review the deployment
scripts before using them: they encode Atomdrift's own topology, database
roles, replication, and service assumptions.

### Reference hash lookups

Hopper serves both NSRL and OpenBSD from the PostgreSQL `known_hashes` table.
Run `hopper init` on the writer to install the schema, then import verified
Hasher manifests with the corresponding command.

```sh
hopper import-known-hashes --openbsd /data/hasher/openbsd/8.0/current.json
hopper import-known-hashes --nsrl /data/hasher/nsrl/mirror/current.json
```

The importer checks the digest stream and publishes a complete catalog in one
transaction. It bulk-loads the first snapshot and refreshes only changed rows
on subsequent snapshots. Lookups use a single index on binary SHA-256 across
catalogs. The NSRL import needs the pinned `database.db` and `hashes.bin` files
to extract identity. Budget temporary space for the SQLite export sort,
PostgreSQL load, and replication. The serving processes read PostgreSQL.

`GET /v1/lookup?sha256=<digest>` returns identity and sighting evidence even
for a digest that has never entered the corpus. Hopper stores one representative
identity per digest across catalogs and tracks each catalog's earliest evidenced
date separately. NSRL dates come from the earliest matching release Hopper has
imported. OpenBSD dates come from the HTTP Last-Modified timestamp of the signed
checksum index containing the artifact. Dates use UTC calendar days. Sources
without a usable date still contribute membership evidence. For identities with
the same date, Hopper prefers more complete metadata and uses a stable tie-break.
Hopper uses active catalog memberships for a benign fallback when both local
records and sightings are absent. Reimport verified snapshots to date and
consolidate previously loaded rows.
Local records and sightings take precedence and still include catalog identity.

Pulsar can run `hopper export-reference-good --snapshot /path/to/mirror/current.json
--output /path/to/export` against its read replica. The command verifies the
catalog's sorted digest file and merges it with exact corpus digests and
sightings in one read-only snapshot. Digests with local records or sightings
are excluded from this reference-only good filter. The new `current.json`
points at an immutable, checksummed digest file, and Pulsar verifies both the
count and checksum before publishing its Bloom bundle.

Hopper publishes the distinct SHA-256 count to the replicated `hopper_kv`
table daily at 04:00 UTC. The count includes samples, exact-hash sightings
(including ClamAV), and imported catalogs. Prism reads that snapshot from its
database connection. The same snapshot is available at `GET /v1/stats/hashes`.
Set `HOPPER_HASH_COUNT_DB` (`hopper_hash_count_db` in FreeBSD rc.conf) to a
read replica DSN to move the count scan off the writer.

Forager sends verified ClamAV snapshots to the primary at
`POST /v1/sightings/clamav-snapshot`. Hopper commits the complete set together
with any withdrawals. A ClamAV signature entry and other Talos evidence share
the same operator. The Acquisitions queue skips these signature-only hashes.

Protect the worker/file API, database, and dashboard as sensitive
infrastructure. Hopper can accept and serve malware bytes and store
authoritative labels. Only the API listener is designed to be published — and
only with `--token-file` set. The dashboard has no authentication of its own,
so it must stay on loopback and be reached over an SSH forward; never give it a
tunnel hostname.

## Native FreeBSD deployment

On FreeBSD, `make deploy` installs Hopper as an `rc.d` service that supervises
postdoc as its local worker, as on Linux. A `postdoc_worker` service left by an
earlier deploy is stopped and disabled.

```bash
make deploy \
  DATA_DIR=/data/samples \
  DB='postgres://hopper@hopper-db/hopper?sslmode=disable' \
  POSTDOC_DIR=../postdoc
```

The deploy also builds and installs postdoc, runs Hopper migrations,
and configures `hopper` to listen on port 8081. The worker is supervised
independently, so a worker crash or memory failure does not stop the Hopper API.

To keep load off the sample disks, deploy with `REMOTE_ONLY=1` (`hopper load
--remote-only`). Hopper then runs no corpus walks and no local postdoc worker;
remote workers do all the analysis, and reading samples to serve them is the
main disk load left. Uploads and files forager reports are still ingested, but
files placed, moved or deleted by hand go unnoticed until a deploy without it.
The setting lasts until the next deploy; on FreeBSD, `sysrc hopper_remote_only=1`
makes it stick. It also turns off the periodic permission healer, so files with
permissions hopper cannot read stay that way until it runs again or
`scripts/master/heal-perms.sh` is run by hand as root.

## Operations

- [Production readiness packet](docs/production-readiness.md) — architecture,
  dependencies, failure modes, resource limits, and the open risk register
- [Alert runbook](docs/runbook.md) — one procedure per alert rule
- [SLI/SLO proposal](docs/slo.md) — proposed objectives (targets not yet adopted)
- [Replica runbook](scripts/replica/RUNBOOK.md) · [monitoring setup](scripts/monitoring/RUNBOOK.md)

Metrics are exported for Prometheus at `GET /_/metrik` on the **API** address
(`--api-addr`, default `0.0.0.0:8081`), not the dashboard one. Like the
liveness and readiness probes it is exempt from the bearer token so a scraper
needs no credential — keep the scrape path reachable only from your monitoring
network, and scope the tunnel's ingress to the routes you mean to publish.
Alert rules live in `scripts/prometheus-hopper-alerts.yml` and a Grafana
dashboard in `scripts/grafana-hopper-dashboard.json`.

Lookup cache metrics carry `cache="sample"` or `cache="record"`:
`hopper_cache_entries`, `hopper_cache_capacity`,
`hopper_cache_requests_total{source="cache"|"database"}`,
`hopper_cache_memory_estimated_bytes`, and
`hopper_cache_memory_sampled_at_seconds`.
The five-minute fraction served without a database load (including coalesced
misses) is:

```promql
sum by (instance, cache) (rate(hopper_cache_requests_total{source="cache"}[5m]))
/
sum by (instance, cache) (rate(hopper_cache_requests_total[5m]))
```

Memory is sampled asynchronously at most once a minute; scrapes use the last
successful sample. `time() - hopper_cache_memory_sampled_at_seconds` exposes
stale estimates. Estimated bytes include referenced payloads and Fido entry,
FIFO, and bloom storage, including expired and pending-eviction entries. They
exclude allocator rounding, xsync map/lock internals and in-flight requests;
shared storage may be counted more than once. Use heap profiles for independent
measurement. Existing `hopper_lookup_*` sample-cache metrics remain available.

### Keeping a directory out of the index

Create an empty `.hopper-noindex` file in a directory, and the corpus walk
skips it and everything below it:

```bash
touch good/scratch/.hopper-noindex
```

The file must be empty; one with content is ignored with a warning, so that an
uploaded sample of that name cannot hide others. The marker stops only the
walk: samples already indexed stay until their files leave the disk, and
uploads and `post-triage` do not consult it. After removing the marker, run a
full walk (`--force-walk`): an incremental one passes over files older than its
cutoff.

### Dataset registry metadata

Curated corpora that do not pass through forager can still carry registry
provenance. When a tree under a `datasets/` directory is laid out as
`samples/<registry>/<name>/<version>/`, the walk treats `meta.json.zst`,
`metadata.json` (an npm packument or a single-version manifest) and
`maintainers.json` in that directory as provenance for the artifact beside
them, not as samples: enumeration skips them, and the artifact's row gets a
synthesized sidecar whose registry record holds the document (a packument is
trimmed to the one release) and whose feed record names the dataset. The
document's package name, version, PURL and tarball URL replace the walk's
filename guesses. Only npm documents are understood today.

## Useful commands

```bash
./hopper rescan --db "$DATABASE_URL" <sha256>
# Rescan Go module zips scanned before go_module was recognized, as operator
# rescans in the verdict queue (newest first, 1000 per run by default;
# --dry-run counts the backlog).
./hopper rescan --db "$DATABASE_URL" --go-modules --dry-run
./hopper rescan --db "$DATABASE_URL" --go-modules --limit 1000
./hopper rescan --db "$DATABASE_URL" --good-with-hostile --before 2026-12-11 --dry-run
# Files whose package URL starts with a prefix, optionally only flagged ones
# (hostile, suspicious, or flagged for either), ahead of first scans:
./hopper rescan --db "$DATABASE_URL" --purl pkg:pypi/litellm --dry-run
./hopper rescan --db "$DATABASE_URL" --purl pkg:pypi/litellm --class hostile
# Every package file atomscan rates hostile that no sighting corroborates:
./hopper rescan --db "$DATABASE_URL" --has-purl --unsighted --class hostile --dry-run
# ... and only those no person has labeled yet (unknown or sighted):
./hopper rescan --db "$DATABASE_URL" --has-purl --unsighted --unlabeled --class hostile --dry-run
# Skip anything scanned in the last two days:
./hopper rescan --db "$DATABASE_URL" --purl pkg:pypi --unsighted --unlabeled --class hostile --min-age 48h

# Relabel one sample by SHA-256, and say what it is. The master moves the
# bytes into the corrected pool bucket and flips the label in one operation;
# nothing is uploaded. The description is shown ahead of the LLM's reading
# while the sample keeps this label (required unless sending it back with
# unknown, pending or review). Repeating an mv replaces the description.
./hopper mv -url "$HOPPER_URL" -target=bad -identity "evil 1.0.0 postinstall script" -description "dropper fetching a second stage" <sha256>
./hopper mv -url "$HOPPER_URL" -target=good -description "signed vendor updater" -dry-run <sha256>

# Record a careful but inconclusive review, outside binary training.
./hopper mv -url "$HOPPER_URL" -target=inconclusive -description "obfuscated, no payload found" <sha256>
# Separately classify reviewed dual-use tooling.
./hopper mv -url "$HOPPER_URL" -target=dual-use -description "credential dumper (pentest tool)" <sha256>
# A list: one sha and its description per line, tab-separated.
while IFS=$'\t' read -r sha desc; do
  ./hopper mv -url "$HOPPER_URL" -target=bad -description "$desc" "$sha"
done < rulings.tsv

# Audit hot samples queries for seq-scan regressions (needs production-like stats):
HOPPER_PLAN_DSN="$DATABASE_URL" go test ./... -run TestPlanAudit -count=1
```

The bare `./hopper` command prints the maintained command list, including
triage, relabeling, rescan and backfill operations.

Collimator reads the verdict schema. Its per-route training-set export uses
`samples_labeled_route` (`file_type, id` over the labeled corpus) and prism's
label-filtered feeds use `samples_label`; both are in `store/schema.sql`, so the
primary and every replica carry them, and `Store.Upgrade` builds them
concurrently on an older primary. The replica-only training indexes that
`hopper init -replica` once built on the legacy `public.samples` were retired on
2026-11-28: those tables no longer replicate and nothing reads them.

## Gauntlet history

`POST /v1/gauntlet/runs` accepts a bounded, complete run envelope and answers
`{"id", "inserted"}`. A transaction stores its metadata, sample metadata and
every scanner verdict, in the verdict schema when the results store is
configured. Identical replays are no-ops; conflicting immutable content returns
409. The authenticated write follows the existing primary/replica relay policy.

History has no foreign key to the live sample catalog and survives corpus
pruning.


`gauntlet_runs`, `gauntlet_samples`, and `gauntlet_results` preserve original
observations. `gauntlet_withdrawals` stores later withdrawal facts independently
so arrival order cannot resurrect withdrawn observations. Presentation changes
are preserved as source annotations in run metadata. All four tables belong in
the replica publication; refresh existing subscriptions after deploying the
schema and publication changes.

The `gauntlet` queue considers only the latest usable, scored `ascan` observation
per SHA. It excludes withdrawn samples, successful observations, and failures
with a completed `gauntlet` report for the same evidence key. It uses indexed
history and a bounded light projection of current sample metadata; large live
analysis blobs are not fetched for queue selection.

`GET /api/triage/gauntlet/depth` includes `by_failure` counts for `false_positive`
and `miss`, alongside the usual total and cap indicator. Queue responses carry
`Gauntlet` evidence on each sample. A completion uses `POST /api/report` with
`type: "gauntlet"` and that sample's `evidence_key`. Keys are structured columns,
not parsed from report prose, and cannot accidentally acknowledge newer work.

## False-positive appeals

A customer appeals a verdict through beamline (`POST /v1/appeal`), which a
postdoc scan worker forwards with its hopper token to
`POST /v1/triage/appeals`, body `{"sha256", "oid", "token"?, "ip"?}` (`oid`
is 1-64 characters of `[A-Za-z0-9._:-]`). `token` is the customer token's
fingerprint as beamline computes it (16 lowercase hex digits); `ip` is the
address of a visitor to our own site, who has no token; at most one is set.
The answer is `{"status"}`, decided in one statement:

| status | meaning | writes |
| --- | --- | --- |
| `unanalyzed` | hopper holds no such file | nothing |
| `cleared` | the file is labelled `good` | nothing |
| `upheld` | this organisation's appeal was reviewed (an `appeal` report is newer than it) and the label stands | nothing |
| `queued` | the appeal is open | an `appeals` row, once per organisation and file, with its first appellant and the label and atomscan class appealed |

Each organisation gets one review per file: a repeat appeal never reopens it.
Like the other triage writes, a read-only replica relays or refuses it.

The `appeal` triage queue serves files with an open appeal (one made after the
file's newest `appeal` report) that are not labelled `good`. It has no time
window. Files carrying the crit 4+ trait found on the most of them come first,
so a batch shares one over-firing rule, then the files the most organisations
wait on, then the oldest appeal. cyclotron drains it with
`POST /v1/triage/reports`, `type: "appeal"`. The open appeal is the drain, so
the other queues' report cooldown does not apply: an organisation appealing
after another's review is served at once. A `missing` report parks a file for
72 hours. `Store.Upgrade` creates the `appeals` table on an older primary, and
replicas pick it up like any new table.

`GET /v1/triage/appeals?limit=N` (a read, served by replicas too) lists the
newest appeals for cyclotron's `/appeals` page: who made each, the label and
class appealed and as they stand now, `flipped` when the file has since been
labelled `good` or atomscan now classes it lower, and `state`: `waiting` (the
queue will hand it out), `stranded` (it will not: see `hopper.appeals.stranded`),
`answered` (with the review's time, provider and opening text) or `settled`
(labelled `good` without a review). The appellant never reaches the review
prompt. Token fingerprints and visitors' addresses are kept for good, behind
the API token.
