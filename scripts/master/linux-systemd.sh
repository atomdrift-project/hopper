#!/usr/bin/env bash
# linux-systemd.sh - Install hopper as a hardened systemd service on the local host.
#
# hopper runs `hopper load` which forks postdoc + analysis children to analyse
# samples under DATA_DIR and push results into postgres. Memory/Tasks caps
# are sized for that workload (up to ~32 GiB RSS).
#
# Idempotent: re-running is safe. The service is only daemon-reloaded and
# restarted when the binary or unit file actually changed on disk.
#
# Variables (env):
#   DATA_DIR  sample directory (read-only to hopper except unknown/uploads)
#                                    (default: /data/samples)
#   DB        postgres DSN (password resolved from the installed .pgpass)
#                                    (default: postgres://hopper@hopper-db/hopper?sslmode=disable)
#   SOURCE    --source tag           (default: forager)
#   API_ADDR  --api-addr            work API listen address; this is the
#                 Cloudflare Tunnel origin and it requires a bearer token
#                                    (default: 0.0.0.0:8081)
#   DASH_ADDR --dashboard-addr      HTML dashboard listen address. A browser
#                 cannot present a bearer token, so this listener has no
#                 authentication of its own: it is read-only, but keep it on a
#                 trusted network and never route the tunnel to it. Set
#                 127.0.0.1:8082 to restrict it to an SSH forward.
#                                    (default: 0.0.0.0:8082)
#   TOKEN_SRC token file installed for the API (empty disables authentication)
#                 Generated on first deploy if absent. Clients — the local
#                 postdoc worker included — read the same path.
#                                    (default: ~/.tok/hopper)
#   RULES_TOKEN_SRC zero-day rule-feed token, installed as the service user's
#                 saved login for cleave and the local postdoc worker. Required.
#                                    (default: ~/.tok/rules)
#   WORKERS   --workers              (default: 0 = defer to hopper's built-in
#                 cap of 40; set non-zero only to override for this host)
#   MAX_MEMORY_GB  --max-memory-gb    postdoc RSS cap in GB, forwarded as
#                 --max-rss-gb (default: 0 = defer to hopper's built-in cap of
#                 48 GB; -1 = disable in-process throttling)
#   LLM       --postdoc-llm OpenAI-compatible endpoint for the local postdoc
#                 worker's interpreter, matching the remote fleet's LLM
#                 default. Empty disables the pass (no llm_result written).
#                                    (default: http://10.9.8.149:8000/v1)
#   DATASET_INCOMPLETE  --dataset-incomplete  (default: 1) non-authoritative
#                 posture: never mark locally-absent files skip='missing'.
#                 Set 0 for a node that owns the full sample tree.
#   PULL_DISABLE  set to 1 to skip the git pull of ../postdoc and ../cleave and
#                 build the current checkouts as-is (e.g. when the remote is down)
#   OTEL_EXPORTER_OTLP_ENDPOINT  OTLP/HTTP base for metrics (default:
#                 http://otel:9090/api/v1/otlp)
#   OTEL_ENV  deployment.environment resource attribute (default: prod)

set -euo pipefail

DATA_DIR="${DATA_DIR:-/data/samples}"
UPLOAD_DIR="${DATA_DIR}/incoming/uploads"
# Every tree hopper writes uploads into. One per producer (see
# cmd/hopper/uploadpath.go), plus UPLOAD_DIR, which is both the fallback root for
# unrecognized producers and the home of the .tmp spool every upload stages in.
# All live under the incoming pool, which the unit lists in
# ReadWritePaths, so adding a producer needs no isolation change.
UPLOAD_DIRS="${UPLOAD_DIR} ${DATA_DIR}/incoming/scan ${DATA_DIR}/incoming/prism ${DATA_DIR}/incoming/forager"
# Shared group for the sample tree. forager, hopper, and promoter all run in it
# so any of them can read/traverse the others' output; setgid dirs make new
# children inherit it. hopper's upload tree joins this contract.
SAMPLES_GROUP="${SAMPLES_GROUP:-samples}"
DB="${DB:-postgres://hopper@hopper-db/hopper?sslmode=disable}"
SOURCE="${SOURCE:-forager}"
API_ADDR="${API_ADDR:-0.0.0.0:8081}"
DASH_ADDR="${DASH_ADDR:-0.0.0.0:8082}"
# `TOKEN_SRC-` (no colon) keeps an explicit empty, so an operator can
# deliberately deploy an unauthenticated API on a host they trust.
TOKEN_SRC="${TOKEN_SRC-${HOME}/.tok/hopper}"
# The rule-feed token. Hopper's cleave calls and its local postdoc worker run on
# the zero-day feed, which needs it; installed as the service user's saved login.
RULES_TOKEN_SRC="${RULES_TOKEN_SRC:-${HOME}/.tok/rules}"
# Both default to 0 so the generated unit emits no --workers/--max-memory-gb and
# the local postdoc worker's caps come solely from hopper's built-in defaults
# (40 workers / 48 GB RAM, in cmd/hopper/main.go) — the single source of truth.
# Set a non-zero value here only to override those caps for a specific host.
WORKERS="${WORKERS:-0}"
MAX_MEMORY_GB="${MAX_MEMORY_GB:-0}"
# Default deploy posture: non-authoritative. This host's data root may not hold
# the full historical corpus (samples served from a remote/partial mount), so
# hopper must never mark locally-absent files skip='missing'. Set
# DATASET_INCOMPLETE=0 to deploy an authoritative node that owns the whole tree.
DATASET_INCOMPLETE="${DATASET_INCOMPLETE:-1}"
# Same default endpoint the postdoc fleet's worker installers use (their LLM var);
# keep the two in step so every worker interprets against one model.
LLM="${LLM:-http://10.9.8.149:8000/v1}"
PULL_DISABLE="${PULL_DISABLE:-0}"

readonly SERVICE_USER=hopper
readonly SERVICE_NAME=hopper
readonly BINARY=hopper
readonly BIN_PATH=/usr/local/bin/${BINARY}
readonly CONFIG_DIR=/etc/${SERVICE_NAME}
readonly STATE_HOME=/var/lib/${SERVICE_NAME}
readonly TOOLS_DIR=${STATE_HOME}/bin
readonly CACHE_HOME=/var/cache/${SERVICE_NAME}
readonly UNIT_FILE=/etc/systemd/system/${SERVICE_NAME}.service

# Shared memory budget for the whole sample pipeline (hopper + forager +
# promoter). All three live under this slice so their *combined* footprint is
# bounded; without it they share system.slice, which has no ceiling, and an
# unbounded sibling (promoter has peaked at ~95 GiB) drives the host into a
# *global* OOM that kills an arbitrary victim — repeatedly, hopper itself.
# forager/promoter ship from their own repos, so their slice membership and caps
# are layered on as drop-ins here (this is the host's master deploy script); a
# drop-in survives a redeploy of the foreign unit, a live edit would not.
readonly SLICE_NAME=atomdrift
readonly SLICE_FILE=/etc/systemd/system/${SLICE_NAME}.slice
readonly FORAGER_DROPIN=/etc/systemd/system/forager.service.d/10-${SLICE_NAME}-slice.conf
readonly PROMOTER_DROPIN=/etc/systemd/system/promoter.service.d/10-${SLICE_NAME}-slice.conf

# Permission-heal timer: a root oneshot that re-asserts the shared-tree contract
# (samples group + setgid dirs + read-only files) on DATA_DIR, catching drift
# from writers that bypass forager's/hopper's own self-heal. The interval is
# env-overridable; the heal is a no-op when the tree is already clean.
readonly HEAL_PERMS_SRC=scripts/master/heal-perms.sh
readonly HEAL_PERMS_BIN=/usr/local/bin/hopper-heal-perms.sh
readonly HEAL_PERMS_SVC=/etc/systemd/system/hopper-heal-perms.service
readonly HEAL_PERMS_TIMER=/etc/systemd/system/hopper-heal-perms.timer
# Hourly by default: a full /data/samples walk is minutes-long on a large tree
# and runs every tick regardless of drift, so a tight cadence keeps the tree
# under near-constant traversal I/O for little benefit — forager and hopper
# already self-heal the subtrees they write, leaving this as a backstop for
# manual/relayout/root drift. Override for a tighter or looser window.
HEAL_PERMS_INTERVAL_MIN="${HEAL_PERMS_INTERVAL_MIN:-60}"
case "$HEAL_PERMS_INTERVAL_MIN" in *[!0-9]*|'') die "HEAL_PERMS_INTERVAL_MIN must be an integer" ;; esac

# Sibling repos that ship alongside hopper. `make deploy` updates both,
# builds them in release mode, and installs the resulting binaries into
# TOOLS_DIR.
readonly POSTDOC_SRC=../postdoc
readonly CLEAVE_SRC=../cleave
readonly POSTDOC_BIN=${TOOLS_DIR}/postdoc
readonly CLEAVE_BIN=${TOOLS_DIR}/cleave

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

declare -a TMP_FILES=()
trap 'if (( ${#TMP_FILES[@]} > 0 )); then rm -f -- "${TMP_FILES[@]}"; fi' EXIT

# --- Preconditions -----------------------------------------------------------

[[ $(uname -s) == Linux ]]      || die "deploy requires Linux with systemd"
command -v systemctl >/dev/null || die "systemctl not found"
command -v git       >/dev/null || die "git not found"
[[ -f Makefile ]]                || die "run from the repository root"
[[ -d ${DATA_DIR} ]]             || die "DATA_DIR does not exist: ${DATA_DIR}"

# Privilege escalation: prefer doas (BSD default, and passwordless on some Linux
# hosts), fall back to sudo, no-op when already root. Mirrors the ladder the
# replica scripts use so deploy behaves the same everywhere.
if [[ $EUID -eq 0 ]]; then
    priv() { "$@"; }
elif command -v doas >/dev/null 2>&1; then
    priv() { doas "$@"; }
elif command -v sudo >/dev/null 2>&1; then
    priv() { sudo "$@"; }
else
    die "need root: install doas or sudo, or run as root"
fi
priv true || die "privilege escalation failed (doas/sudo)"

# Verify the escalation path can actually run the privileged commands this
# deploy and the perms-heal timer need — not merely `true`. A command-scoped
# doas/sudo policy (vs the common `permit nopass <user>`) can let `priv true`
# succeed yet deny chmod/chgrp, which would otherwise blow up deep in the
# deploy or leave a perms-heal timer that fails every cycle. Probe each with a
# side-effect-free --version. Only when escalation is non-interactive, so a
# password-scoped policy is not turned into a prompt storm.
priv_noninteractive() {
    [[ $EUID -eq 0 ]] && return 0
    command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1 && return 0
    command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1 && return 0
    return 1
}
if priv_noninteractive; then
    declare -a priv_missing=()
    for c in install systemctl chgrp chmod find pgrep pkill; do
        priv "$c" --version >/dev/null 2>&1 || priv_missing+=("$c")
    done
    if (( ${#priv_missing[@]} > 0 )); then
        die "doas/sudo is configured but not permitted to run: ${priv_missing[*]}
  the deploy installs units (install, systemctl), reaps the previous run's
  corpus walkers (pgrep, pkill) and the perms-heal timer runs chgrp/chmod as
  root. Grant these to $(id -un) — e.g. /etc/doas.conf:
      permit nopass $(id -un)
  (or a cmd-scoped rule covering the above) — or run 'make deploy' as root."
    fi
    log "doas/sudo capability check passed (install, systemctl, chgrp, chmod, find, pgrep, pkill)"
else
    log "escalation requires a password; skipping non-interactive doas capability probe"
fi

# postdoc and cleave are checked out alongside hopper and built in release
# mode during deploy. Install the artifacts into TOOLS_DIR so the service has
# a single, hopper-owned location to exec from.
[[ -d ${POSTDOC_SRC}/.git ]] || die "postdoc source not found at ${POSTDOC_SRC}; check out github.com/atomdrift-project/postdoc there"
[[ -d ${CLEAVE_SRC}/.git ]] || die "cleave source not found at ${CLEAVE_SRC}; check out github.com/atomdrift-project/cleave there"
command -v cargo >/dev/null || die "cargo not found on PATH; install the Rust toolchain to build postdoc and cleave"

# --- Build -------------------------------------------------------------------

log "Building ${BINARY}"
make build
[[ -x ./${BINARY} ]] || die "build did not produce ./${BINARY}"

# Bring a sibling checkout up to date. These are checkouts, not workspaces:
# what has to hold is "the tree is the upstream branch", and `git pull` cannot
# promise that. When the branch has been force-pushed it aborts with "Not
# possible to fast-forward", which fails the deploy -- and on the hopper that
# halts the whole rollout before a single worker is touched. Fetching and
# resetting reaches the same commit either way, and discards exactly the local
# commits and edits a deploy host is not supposed to have. Untracked files --
# build artifacts, caches, token files -- are left alone.
update_tool_source() {
    local name=$1 dir=$2 upstream

    if [[ ${PULL_DISABLE} != 0 ]]; then
        log "Skipping ${name} source pull (PULL_DISABLE=${PULL_DISABLE}); building current checkout"
        return
    fi
    log "Updating ${name} source"
    upstream=$(git -C "${dir}" rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null) ||
        upstream=origin/main
    git -C "${dir}" fetch --prune || die "${name}: git fetch failed in ${dir}"
    git -C "${dir}" reset --hard "${upstream}" || die "${name}: cannot reset ${dir} to ${upstream}"
}

update_tool_source postdoc "${POSTDOC_SRC}"
update_tool_source cleave "${CLEAVE_SRC}"

log "Building postdoc (release)"
make -C "${POSTDOC_SRC}" release >/dev/null
[[ -x ${POSTDOC_SRC}/target/release/postdoc ]] || die "postdoc build did not produce ${POSTDOC_SRC}/target/release/postdoc"

log "Building cleave (release)"
make -C "${CLEAVE_SRC}" release >/dev/null
[[ -x ${CLEAVE_SRC}/out/cleave ]] || die "cleave build did not produce ${CLEAVE_SRC}/out/cleave"

# --- Service user + directories ---------------------------------------------

if ! getent passwd "${SERVICE_USER}" >/dev/null; then
    log "Creating service user '${SERVICE_USER}'"
    priv useradd --system --home-dir "${STATE_HOME}" --no-create-home \
                 --shell /usr/sbin/nologin \
                 --comment "Hopper service" "${SERVICE_USER}"
fi

# hopper must belong to the shared group: it reads the shared sample tree, and
# the setgid bit only sticks on a chmod when the process is in the dir's group
# (otherwise the kernel silently strips it, breaking group inheritance). The
# unit also sets SupplementaryGroups so the running process has it regardless,
# but keep the account's membership in sync too.
getent group "${SAMPLES_GROUP}" >/dev/null \
    || die "shared group '${SAMPLES_GROUP}' does not exist; create it (groupadd --system ${SAMPLES_GROUP}) or set SAMPLES_GROUP"
if ! id -nG "${SERVICE_USER}" | tr ' ' '\n' | grep -qx "${SAMPLES_GROUP}"; then
    log "Adding ${SERVICE_USER} to '${SAMPLES_GROUP}' group"
    priv usermod -aG "${SAMPLES_GROUP}" "${SERVICE_USER}"
fi

priv install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" \
    "${STATE_HOME}" "${CACHE_HOME}" "${CONFIG_DIR}" "${TOOLS_DIR}"

# Upload trees: part of the shared samples-group contract. Group
# ${SAMPLES_GROUP}, setgid 2775 dirs so hopper's runtime mkdirs (the per-producer
# trees and .tmp staging) inherit the group, and read-only files. Created here
# rather than left to the first upload so a restrictive parent, or a hardening
# option that blocks a setgid mkdir, surfaces at deploy time instead of as a
# failed upload.
for dir in ${UPLOAD_DIRS}; do
    priv install -d -m 2775 -o "${SERVICE_USER}" -g "${SAMPLES_GROUP}" "${dir}"
done
priv install -d -m 2775 -o "${SERVICE_USER}" -g "${SAMPLES_GROUP}" "${UPLOAD_DIR}/.tmp"
# Heal a pre-existing tree from before this contract (e.g. hopper:hopper / 0750,
# or shards left group-private by the old setgid-blocked code path): regroup to
# ${SAMPLES_GROUP}, setgid+group-write every dir, mark every file read-only 0440.
# The perms-heal timer asserts the same contract on a schedule; this makes a
# fresh deploy correct immediately rather than at the next timer run.
for dir in ${UPLOAD_DIRS}; do
    log "Asserting shared-group contract on ${dir}"
    priv chgrp -R "${SAMPLES_GROUP}" "${dir}"
    priv find "${dir}" -type d -exec chmod 2775 {} +
    priv find "${dir}" -type f -exec chmod 0440 {} +
done

# --- Binary ------------------------------------------------------------------

binary_changed=0
if priv cmp -s "./${BINARY}" "${BIN_PATH}" 2>/dev/null; then
    log "Binary unchanged"
else
    log "Installing ${BIN_PATH}"
    priv install -m 0755 -o root -g root "./${BINARY}" "${BIN_PATH}"
    binary_changed=1
fi

# Install postdoc and cleave into the service user's TOOLS_DIR. A change in
# either counts as a "binary change" so the service is restarted below.
install_tool() {
    local src=$1 dst=$2 name=$3
    if priv cmp -s "${src}" "${dst}" 2>/dev/null; then
        log "${name} unchanged"
        return
    fi
    log "Installing ${dst}"
    priv install -m 0755 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${src}" "${dst}"
    binary_changed=1
}
install_tool "${POSTDOC_SRC}/target/release/postdoc" "${POSTDOC_BIN}" postdoc
install_tool "${CLEAVE_SRC}/out/cleave" "${CLEAVE_BIN}" cleave

# --- .pgpass (optional, from the invoking user) -----------------------------

pgpass_src=""
for candidate in "${PGPASSFILE:-}" "${HOME}/.pgpass"; do
    if [[ -n $candidate && -f $candidate ]]; then
        pgpass_src=$candidate
        break
    fi
done

pgpass_dst="${CONFIG_DIR}/.pgpass"
if [[ -n $pgpass_src ]]; then
    if priv cmp -s "$pgpass_src" "$pgpass_dst" 2>/dev/null; then
        log ".pgpass unchanged"
    else
        log "Installing .pgpass from ${pgpass_src}"
        priv install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_USER}" \
            "$pgpass_src" "$pgpass_dst"
    fi
elif [[ ! -e $pgpass_dst ]]; then
    log "No ~/.pgpass found; hopper will fail to authenticate until one is provided at ${pgpass_dst}"
fi

# --- API token ---------------------------------------------------------------

# The work API requires `Authorization: Bearer <token>` on every route but the
# probes, loopback callers included: cloudflared terminates the tunnel on
# loopback, so a loopback exemption would be an internet exemption.
#
# The token is a file, never an argument or an Environment= line — argv is
# world-readable through ps(1) and unit files are world-readable in
# /etc/systemd/system. It is never held in a shell variable either, so no trace
# or error message can echo it. Clients read the same ~/.tok/hopper path; the
# local postdoc worker inherits HOME from the unit and finds it there.
token_dst="${STATE_HOME}/.tok/hopper"
token_arg=""
token_changed=0
if [[ -n $TOKEN_SRC ]]; then
    token_arg=" --token-file ${token_dst}"
    if [[ ! -s $TOKEN_SRC ]] && ! priv test -s "$token_dst"; then
        (umask 077; mkdir -p "$(dirname "$TOKEN_SRC")")
        (umask 077; { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo; } > "$TOKEN_SRC")
        [[ -s $TOKEN_SRC ]] || die "failed to generate a token at ${TOKEN_SRC}"
        log "Generated an API token at ${TOKEN_SRC}"
        log "  clients: curl -H \"Authorization: Bearer \$(cat ${TOKEN_SRC})\" ..."
    fi
    if [[ -s $TOKEN_SRC ]]; then
        priv install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${STATE_HOME}/.tok"
        # A rotated token needs a restart: hopper reads it once, at startup, so
        # installing a new one without restarting leaves the old one live.
        if priv cmp -s "$TOKEN_SRC" "$token_dst" 2>/dev/null; then
            log "API token unchanged"
        else
            log "Installing API token from ${TOKEN_SRC}"
            priv install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_USER}" \
                "$TOKEN_SRC" "$token_dst"
            token_changed=1
        fi
    fi
    priv test -s "$token_dst" || die "no API token at ${token_dst}"
else
    log "TOKEN_SRC is empty — deploying an UNAUTHENTICATED work API"
fi

# --- Rules token ---------------------------------------------------------------
#
# The zero-day feed needs a token. cleave and postdoc both read the saved login
# <config>/atomdrift/isotope13-api.json, so it never reaches argv or the
# environment. Rendered by awk straight from the file, never through a shell
# variable; a token outside the plain-token alphabet is refused rather than
# escaped into JSON.
rules_dst="${STATE_HOME}/.config/atomdrift/isotope13-api.json"
if [[ -s $RULES_TOKEN_SRC ]]; then
    tmp_rules=$(mktemp -t "${SERVICE_NAME}.rules.XXXXXX"); TMP_FILES+=("$tmp_rules")
    awk 'NF { gsub(/^[ \t]+|[ \t\r]+$/, ""); if ($0 !~ /^[A-Za-z0-9._~+\/=-]+$/) exit 2; printf "{\"token\":\"%s\"}\n", $0; found = 1; exit }
         END { if (!found) exit 1 }' "$RULES_TOKEN_SRC" >"$tmp_rules" \
        || die "no usable token in ${RULES_TOKEN_SRC}"
    priv install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_USER}" \
        "${STATE_HOME}/.config" "${STATE_HOME}/.config/atomdrift"
    if priv cmp -s "$tmp_rules" "$rules_dst" 2>/dev/null; then
        log "Rules token unchanged"
    else
        log "Installing rules token from ${RULES_TOKEN_SRC}"
        priv install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "$tmp_rules" "$rules_dst"
        token_changed=1
    fi
fi
priv test -s "$rules_dst" || die "the zero-day feed needs a token in ${RULES_TOKEN_SRC}"

# --- Unit --------------------------------------------------------------------

tmp_unit=$(mktemp -t "${SERVICE_NAME}.service.XXXXXX")
TMP_FILES+=("$tmp_unit")

# --workers is only emitted when non-zero; hopper's own default (0 = auto)
# picks a sane per-host value.
workers_arg=""
(( WORKERS > 0 )) && workers_arg=" --workers ${WORKERS}"

# --max-memory-gb caps the postdoc worker's RSS (forwarded as --max-rss-gb).
# Emitted for any non-zero value so the -1 "disable throttling" sentinel still
# passes through; 0 leaves it to postdoc's own self-throttling.
max_mem_arg=""
(( MAX_MEMORY_GB != 0 )) && max_mem_arg=" --max-memory-gb ${MAX_MEMORY_GB}"

# --dataset-incomplete is the default deploy posture (DATASET_INCOMPLETE=1):
# locally-absent files are never marked skip='missing', so training records and
# replication aren't polluted when the corpus isn't fully mounted here. Reconcile
# still relabels bad<->good pool moves among the present files. Serving never
# prunes regardless — pruning is the separate `hopper prune` maintenance command,
# run on the full mirror. Set DATASET_INCOMPLETE=0 for an authoritative node.
dataset_arg=""
[[ "${DATASET_INCOMPLETE}" != "0" ]] && dataset_arg=" --dataset-incomplete"

# --postdoc-llm sets SCAN_LLM for the local worker's interpretation pass, matching
# the remote fleet. Without it this worker — which claims the largest share of the
# queue — stores no llm_result, leaving hostile samples with a verdict and no
# rationale on prism's /fallout page. Set LLM= to disable.
llm_arg=""
[[ -n "${LLM}" ]] && llm_arg=" --postdoc-llm ${LLM}"

cat >"$tmp_unit" <<EOF
[Unit]
Description=Hopper sample ingester (spawns postdoc workers)
Documentation=https://github.com/atomdrift-project/hopper
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
# Run in the shared sample group so hopper can read the tree the siblings write
# and so the setgid bit sticks on the upload dirs it creates (the kernel strips
# setgid on chmod when the process is not in the target dir's group).
SupplementaryGroups=${SAMPLES_GROUP}

# Share the pipeline-wide memory budget (see ${SLICE_NAME}.slice). hopper is the
# primary service: it keeps the most generous per-service caps and the most
# protective OOMScoreAdjust, so under slice pressure the kernel sheds promoter
# (the runaway) first and leaves the ingester running.
Slice=${SLICE_NAME}.slice

ConfigurationDirectory=${SERVICE_NAME}
ConfigurationDirectoryMode=0750
StateDirectory=${SERVICE_NAME}
StateDirectoryMode=0750
CacheDirectory=${SERVICE_NAME}
CacheDirectoryMode=0750

WorkingDirectory=%S/${SERVICE_NAME}
ExecStart=${BIN_PATH} load --data ${DATA_DIR} --db ${DB} --source ${SOURCE} --api-addr ${API_ADDR} --dashboard-addr ${DASH_ADDR}${token_arg} --postdoc ${POSTDOC_BIN} --cleave ${CLEAVE_BIN}${dataset_arg}${workers_arg}${max_mem_arg}${llm_arg}
Restart=on-failure
RestartSec=10s
TimeoutStopSec=60s

# Self-attesting watchdog. hopper sends WATCHDOG=1 only after a GET /healthz
# against its own listener succeeds over a FRESH TCP connection (see
# sdwatchdog.go) — the exact path that silently died in the 2026-07-09
# incident while every established keep-alive connection (worker polls,
# Prometheus scrapes) kept working. If accepts wedge for any reason, pings
# stop, systemd SIGABRTs (the Go runtime dumps all goroutine stacks to the
# journal) and Restart= above brings hopper back. 3 minutes ≈ 6 missed probes.
WatchdogSec=180
NotifyAccess=main

# Delegate the memory controller so hopper can carve its cgroup into
# master/ (itself, memory.min-protected) and workers/ (litmus + cleave,
# hard-capped, memory.oom.group) — see workercgroup.go. The kernel then
# accounts and bounds the whole worker tree continuously; worker memory
# pressure can no longer evict the master's pages. Requires
# ProtectControlGroups to stay off (it would mount cgroupfs read-only).
Delegate=memory

Environment=HOME=%S/${SERVICE_NAME}
Environment=XDG_CACHE_HOME=%C/${SERVICE_NAME}
Environment=PGPASSFILE=%E/${SERVICE_NAME}/.pgpass
Environment=PATH=${TOOLS_DIR}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Bridge until an atomscan/cleave carrying the compiled-in fix is deployed;
# remove this line then (the binaries set the same option themselves).
#
# jemalloc — the allocator in the litmus/cleave children, which inherit this
# environment — defaults to retain:true on Linux: a freed extent keeps its
# address space and is decommitted with mprotect(PROT_NONE) instead of being
# unmapped. Every decommit splits a VMA, and cleave's archive-member workload
# frees variable-sized buffers continuously, so the worker's mapping count
# climbed ~1400/s with flat RSS until it hit vm.max_map_count; mmap then returns
# ENOMEM, Rust's allocator gets null and the worker aborts with "memory
# allocation of N bytes failed" — which reads like OOM and is not (2026-08-10:
# RSS 19-36 GB against a 108 GB cgroup limit, oom_kill 0).
#
# retain:false alone is NOT enough, and measuring it is what showed why: it
# stops the PROT_NONE holes, but jemalloc then unmaps freed extents and
# re-mmaps small ones, so live extents scatter into their own VMAs. A 10-minute
# A/B on the live worker, each config after a full restart (2026-08-10):
#
#   retain:false,muzzy_decay_ms:-1        7,501 maps    +360/min    37 GB RSS
#   retain:false                        366,585 maps +32,109/min    17 GB RSS
#   retain:true,dirty=10s,muzzy=10s     531,228 maps +47,664/min    37 GB RSS
#   compiled-in default (no retain)   1,034,683 maps +74,935/min    29 GB RSS
#
# The last row is the control: it reached the 1048576 ceiling inside ten
# minutes, reproducing the abort exactly. muzzy_decay_ms:-1 is what makes the
# count plateau rather than merely grow slower — extents stay mapped and are
# reused in place instead of being returned and re-acquired.
#
# muzzy_decay_ms:-1 (never purge) wins on mappings alone, but its RSS climbs
# toward the peak working set — 68-74 GB over 13 h against --max-rss-gb 72. A
# second round under verified load (2026-08-11, 20 min each) picked the decay:
#
#   muzzy_decay_ms:600000   ~83,000 maps flat    ~4.5 GB RSS, stable
#   muzzy_decay_ms:-1        ~8,000 maps flat    ~10 GB RSS, climbing
#   muzzy_decay_ms:60000   ~350,000 maps noisy   ~15-21 GB RSS
#
# 600000 trades mappings we have headroom for (12x under the default ceiling)
# against RSS that holds steady instead of eating the memory budget.
#
# The variable name is load-bearing. tikv-jemallocator builds jemalloc with the
# _rjem_ prefix, so it reads _RJEM_MALLOC_CONF; plain MALLOC_CONF is parsed by
# the system allocator and silently ignored, which is how a first attempt at
# this looked applied while doing nothing. Verify with
# '_RJEM_MALLOC_CONF=bogus:1 atomscan version' — it must print "Invalid conf
# pair". Go ignores both, so this is inert for hopper itself.
Environment=_RJEM_MALLOC_CONF=retain:false,muzzy_decay_ms:600000

# Bound the Go heap so the runtime applies GC backpressure *before* the cgroup
# MemoryHigh below forces pages into swap. The hopper process RSS is almost
# entirely Go heap; without this the runtime grows to ~2x the live working set
# (GOGC=100) with the cgroup as the only ceiling, which reclaims into swap
# rather than collecting. Soft limit: a transient spike GCs harder instead of
# OOMing. Sits above the observed steady-state working set and below
# MemoryHigh/MemorySwapMax. NB: only bounds hopper itself, not the litmus child.
# 2026-06-21: raised 16->32GiB. 16 sat *below* a (bug-inflated) ~47GB live heap,
# which put GC into a death spiral (continuous GC it can't satisfy → CPU pegged
# → API unresponsive). 32 is an interim backstop pending the result-ingestion
# memory fix; revisit downward once the working set is actually bounded.
Environment=GOMEMLIMIT=32GiB

# OpenTelemetry -> self-hosted Grafana fleet (host otel).
# Override OTEL_EXPORTER_OTLP_ENDPOINT only when targeting a different collector.
Environment=OTEL_EXPORTER_OTLP_ENDPOINT=${OTEL_EXPORTER_OTLP_ENDPOINT:-http://otel:9090/api/v1/otlp}
Environment=OTEL_DEPLOYMENT_ENVIRONMENT=${OTEL_ENV:-prod}
# Logs stay local (journald + file); domain metrics push via obs. Init also
# exposes /_/metrik on the dashboard for scrape-based debugging.

# Resource caps — hopper + litmus children combined.
#
# No MemoryHigh here, on purpose. memory.high never kills: it throttles every
# allocating/faulting task in the cgroup into direct reclaim. With an
# anon-heavy workload and MemorySwapMax spent, reclaim has nothing left to
# evict except the cgroup's few file pages — hopper's own executable text —
# so the cgroup freezes *below* MemoryMax and the OOM kill that would clear
# the runaway child never fires. 2026-07-09 incident: litmus at 73 GB pinned
# the cgroup against MemoryHigh=80G for hours (55e9 pages direct-scanned at
# 0.4% yield); hopper's accept loops thrashed on text refaults and the API
# was unreachable while everything technically still "ran". A hard MemoryMax
# with a prompt, contained OOM kill (OOMPolicy=continue below, litmus's
# raised oom_score_adj set at spawn) is the correct backstop; a soft ceiling
# is a purgatory machine.
MemoryMax=96G
# Bound cgroup swap. Without this, MemoryMax is toothless: pages spill into
# swap (zram, i.e. compressed RAM) without limit, cannibalizing host memory
# until the box thrashes. Cap it so a runaway litmus worker is OOM-killed and
# retried (see OOMPolicy below) instead of swap-thrashing the whole host.
MemorySwapMax=8G
TasksMax=8192
# Child OOM (e.g. a rogue litmus worker) should be logged and retried, not
# bring down the whole ingester.
OOMPolicy=continue
# Protect the primary service. If the shared slice hits its ceiling the kernel
# kills the highest-scoring task in the slice; a strongly negative bias here
# makes hopper the last to be chosen (promoter, +600, goes first). Children
# inherit this value, which would shield a runaway litmus worker exactly as
# strongly as the master it starves — so hopper raises each spawned worker's
# oom_score_adj to +500 right after fork (see litmusServer.startLocked).
OOMScoreAdjust=-800

# Filesystem isolation. hopper is the pool's relocation authority: besides
# interactive uploads it moves samples between the good/bad/pending/review/incoming trees
# (post-triage and promoter rulings via /api/triage), so the whole sample tree
# must be writable, not just the upload dir. The pools are separate ZFS mounts
# (good, bad, pending, review, incoming) under the DATA_DIR parent; list each mountpoint so the
# ProtectSystem=strict read-only remount can't leave a submount read-only and
# fault a relocation with EROFS ("mkdir: read-only file system").
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${DATA_DIR}/good ${DATA_DIR}/bad ${DATA_DIR}/pending ${DATA_DIR}/review ${DATA_DIR}/unknown ${DATA_DIR}/incoming
PrivateTmp=true
PrivateDevices=true
PrivateMounts=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
# ProtectControlGroups intentionally omitted: it mounts /sys/fs/cgroup
# read-only, which would break the Delegate=memory worker isolation above.
# Delegation only chowns this unit's own subtree; the rest of the cgroup
# hierarchy stays root-owned and unwritable to the hopper user anyway.
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
# NB: ProcSubset=pid hides /proc/sys, so Go cannot read net.core.somaxconn and
# every listener falls back to a 128-connection accept backlog regardless of
# the sysctl. Harmless while accepts are prompt (the backlog only buffers the
# gap between SYN and accept()), but don't chase a "Send-Q 128" in ss output —
# it's this, not a kernel limit.
ProcSubset=pid
UMask=0077

# Process hardening. MemoryDenyWriteExecute is intentionally omitted because
# litmus/rizin children rely on executable mappings for binary analysis.
NoNewPrivileges=true
# RestrictSUIDSGID is intentionally NOT set. hopper creates setgid (2775) shard
# directories under the upload tree so each sha-shard inherits the shared
# '${SAMPLES_GROUP}' group; RestrictSUIDSGID's seccomp filter denies the setgid
# bit in mkdir/chmod and returns EPERM, which is what broke upload sharding
# ("upload: mkdir shard: operation not permitted"). The tree is hopper-owned and
# group-shared with no setuid binaries, and NoNewPrivileges=true neutralizes any
# setuid/setgid bit at exec time, so dropping this restriction adds no real risk.
RestrictRealtime=true
RestrictNamespaces=true
LockPersonality=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
# Re-allow chown family: upx (invoked transitively via litmus/cleave to unpack
# samples) calls chown when finalizing its output file, and @privileged
# subtracts @chown. Without this the syscall is killed with SIGSYS and upx
# core-dumps instead of returning a clean error.
SystemCallFilter=@chown
# Convert any remaining filter violations to EPERM rather than SIGSYS so a
# stray syscall in a child process degrades to an error instead of a crash.
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

# Logging.
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

unit_changed=0
if priv cmp -s "$tmp_unit" "$UNIT_FILE" 2>/dev/null; then
    log "Unit unchanged"
else
    log "Writing ${UNIT_FILE}"
    priv install -m 0644 -o root -g root "$tmp_unit" "$UNIT_FILE"
    unit_changed=1
fi

# --- Activate ----------------------------------------------------------------

(( unit_changed )) && priv systemctl daemon-reload

priv systemctl enable --now "${SERVICE_NAME}.service" >/dev/null

# Walkers left behind by the process we are about to replace.
#
# `cleave iter-files` enumerates the whole sample tree, and hopper moves it into
# the worker cgroup (see workercgroup.go) so it counts against the workers'
# memory budget rather than the master's floor. That also moves it out of the
# unit's own cgroup, so a systemd restart does not necessarily take it with the
# service — it survives, reading the sample pool for a pass nobody will collect,
# and another set is left behind on the next restart. Measured 2026-08-24:
# thirty-six of them from nineteen previous incarnations, the oldest eleven
# hours old, between them holding the disks that result ingestion, corpus
# lookups and logical replication all read from.
#
# Reaped between stop and start, deliberately. Before the stop, every walker
# still has a live parent reading it: killing one there is indistinguishable
# from a cleave crash, so hopper records the enumeration as failed and pages
# (HopperEnumerationFailed, 2026-11-28). After the start, a walker may belong to
# the replacement. Between the two, every walker is an orphan.
reap_walkers() {
    local pattern='cleave.*iter-files' pids n
    # Asked once and counted from that answer: a second pgrep can disagree with
    # the first, and under `set -euo pipefail` a walker that exits between the
    # two would abort the deploy over its own good news.
    pids=$(priv pgrep -u "${SERVICE_USER}" -f "${pattern}" || true)
    [[ -n ${pids} ]] || return 0
    n=$(printf '%s\n' "${pids}" | wc -l | tr -d ' ')
    log "Stopping ${n} corpus walker(s) left by the previous run"
    priv pkill -TERM -u "${SERVICE_USER}" -f "${pattern}" 2>/dev/null || true
    for _ in {1..10}; do
        priv pgrep -u "${SERVICE_USER}" -f "${pattern}" >/dev/null 2>&1 || return 0
        sleep 1
    done
    # A walker blocked in a disk read does not act on SIGTERM promptly, and
    # giving those disks back is the entire point of reaping it.
    log "Walkers still present after SIGTERM; sending SIGKILL"
    priv pkill -KILL -u "${SERVICE_USER}" -f "${pattern}" 2>/dev/null || true
}

if (( binary_changed || unit_changed || token_changed )); then
    log "Stopping ${SERVICE_NAME}"
    priv systemctl stop "${SERVICE_NAME}.service"
    reap_walkers
    log "Starting ${SERVICE_NAME}"
    if ! priv systemctl start "${SERVICE_NAME}.service"; then
        priv systemctl --no-pager --full status "${SERVICE_NAME}.service" || true
        die "service failed to start; see: journalctl -u ${SERVICE_NAME} -n 50"
    fi
elif priv systemctl is-active --quiet "${SERVICE_NAME}.service"; then
    log "No changes; leaving service running"
else
    # Down is its own reason to act: "nothing new to install" never leaves the
    # queue stopped -- every worker in the fleet claims its work from here.
    reap_walkers
    log "No changes, but ${SERVICE_NAME} is not running; starting it"
    if ! priv systemctl start "${SERVICE_NAME}.service"; then
        priv systemctl --no-pager --full status "${SERVICE_NAME}.service" || true
        die "service failed to start; see: journalctl -u ${SERVICE_NAME} -n 50"
    fi
fi

# --- Shared memory budget (slice + sibling drop-ins) -------------------------
# Cap the whole pipeline so it can never trigger a host-wide OOM. The host has
# ~125 GiB; the slice ceiling is 120 GiB, leaving ~8 GiB for the kernel,
# journald, dbus, ssh and page cache. When the slice fills, the *cgroup* OOM
# killer fires inside it and picks the member with the highest OOMScoreAdjust
# (promoter) — a contained, recoverable kill, never the global killer that has
# repeatedly taken hopper (and dbus) down.
#
# Per-service MemoryMax values intentionally sum above the slice ceiling
# (96+24+16); the slice is the real backstop and lets any one service burst into
# spare headroom when its siblings are idle (forager/promoter are periodic).

tmp_slice=$(mktemp -t "${SLICE_NAME}.slice.XXXXXX"); TMP_FILES+=("$tmp_slice")
cat >"$tmp_slice" <<EOF
[Unit]
Description=Atomdrift sample pipeline memory budget (hopper + forager + promoter)
Documentation=https://github.com/atomdrift-project/hopper
Before=slices.target

[Slice]
# Whole-pipeline ceiling. Bounds the sum of every service nested below it, so a
# runaway in one cannot exhaust host RAM and provoke the global OOM killer.
# Hard max only — no MemoryHigh. A soft ceiling over an anon-heavy workload
# with capped swap throttles the slice into unreclaimable direct-reclaim
# purgatory *below* the kill threshold instead of shedding the runaway (see
# the hopper.service memory comments for the 2026-07-09 incident this caused).
MemoryMax=120G
# Swap is zram here — compressed RAM. Uncapped, swap-out cannibalizes the very
# headroom MemoryMax reserves, so bound what the slice can push into it.
MemorySwapMax=8G
EOF

slice_changed=0
if priv cmp -s "$tmp_slice" "$SLICE_FILE" 2>/dev/null; then
    log "slice unit unchanged"
else
    log "Writing ${SLICE_FILE}"
    priv install -m 0644 -o root -g root "$tmp_slice" "$SLICE_FILE"
    slice_changed=1
fi

# Sibling drop-ins. Each adds slice membership + an OOM-victim bias; promoter
# (unbounded in its own unit, peaks ~95 GiB) additionally gets hard caps here.
# Only written when the sibling unit is installed, and a restart is needed for
# a Slice= change to take effect.
install_dropin() {
    local svc=$1 dropin=$2 content=$3
    systemctl list-unit-files "${svc}.service" >/dev/null 2>&1 \
        || { log "${svc}.service not installed; skipping slice drop-in"; return; }
    local tmp; tmp=$(mktemp -t "${svc}.dropin.XXXXXX"); TMP_FILES+=("$tmp")
    printf '%s\n' "$content" >"$tmp"
    if priv cmp -s "$tmp" "$dropin" 2>/dev/null; then
        log "${svc} slice drop-in unchanged"
        return
    fi
    log "Writing ${dropin}"
    priv install -d -m 0755 -o root -g root "$(dirname "$dropin")"
    priv install -m 0644 -o root -g root "$tmp" "$dropin"
    DROPIN_CHANGED_SVCS+=("$svc")
}

declare -a DROPIN_CHANGED_SVCS=()

install_dropin forager "$FORAGER_DROPIN" "[Service]
# Join the pipeline budget; mild OOM bias (above hopper, below promoter). Keeps
# its own MemoryMax from the forager repo's unit.
Slice=${SLICE_NAME}.slice
OOMScoreAdjust=200"

install_dropin promoter "$PROMOTER_DROPIN" "[Service]
# promoter ships with no memory caps and has peaked at ~95 GiB (a batch-scanner
# runaway) — the direct cause of the host-wide OOM. Bound it: steady state is
# ~16 GiB, so a runaway now trips a contained restart (Restart=always) instead
# of taking down the box. Most expendable member: sacrificed first under slice
# pressure.
Slice=${SLICE_NAME}.slice
MemoryHigh=16G
MemoryMax=24G
MemorySwapMax=2G
OOMScoreAdjust=600"

# A new/edited slice or any moved-into-slice membership needs a daemon-reload,
# and a service only enters its new slice on restart.
if (( slice_changed )) || (( ${#DROPIN_CHANGED_SVCS[@]} > 0 )); then
    priv systemctl daemon-reload
fi
for svc in "${DROPIN_CHANGED_SVCS[@]}"; do
    log "Restarting ${svc} to apply slice membership"
    priv systemctl restart "${svc}.service" \
        || log "WARNING: ${svc}.service failed to restart; check: journalctl -u ${svc} -n 50"
done
# hopper's own Slice= lives in its unit; if only the slice file changed (not the
# hopper unit), hopper is still in the old slice until restarted.
if (( slice_changed )) && ! (( unit_changed )); then
    log "Restarting ${SERVICE_NAME} to apply slice membership"
    priv systemctl restart "${SERVICE_NAME}.service" \
        || die "service failed to start; see: journalctl -u ${SERVICE_NAME} -n 50"
fi

# --- Permission-heal timer ---------------------------------------------------
# /data/samples is shared (samples group) by forager, hopper, and the promoter.
# This root oneshot + timer re-asserts the contract — samples group, setgid
# 2775 dirs, read-only files (0444 shared, 0440 in the upload tree) — for drift
# from writers that bypass the services' own self-heal (a manual mv, the
# relayout, a root import, group-private upload shards). It runs
# as root so it can chgrp/chmod paths owned by any of those services; the
# long-running hopper service stays unprivileged and is never granted
# chmod/chgrp rights. The heal is a no-op when the tree is already clean.

[[ -f ${HEAL_PERMS_SRC} ]] || die "perms-heal script not found at ${HEAL_PERMS_SRC} (run from repo root)"
if priv cmp -s "${HEAL_PERMS_SRC}" "${HEAL_PERMS_BIN}" 2>/dev/null; then
    log "perms-heal script unchanged"
else
    log "Installing ${HEAL_PERMS_BIN}"
    priv install -m 0755 -o root -g root "${HEAL_PERMS_SRC}" "${HEAL_PERMS_BIN}"
fi

tmp_heal_svc=$(mktemp -t hopper-heal-perms.service.XXXXXX); TMP_FILES+=("$tmp_heal_svc")
tmp_heal_tmr=$(mktemp -t hopper-heal-perms.timer.XXXXXX); TMP_FILES+=("$tmp_heal_tmr")

cat >"$tmp_heal_svc" <<EOF
[Unit]
Description=Heal shared sample-tree permissions (group/setgid/read-only)
Documentation=https://github.com/atomdrift-project/hopper

[Service]
Type=oneshot
ExecStart=${HEAL_PERMS_BIN}
Environment=DATA_DIR=${DATA_DIR}
# The upload tree is now part of the shared contract and IS healed (group +
# 2775 dirs; files to 0440). Only the in-flight .tmp staging dir is excluded —
# the script defaults HEAL_EXCLUDE to \${DATA_DIR}/incoming/uploads/.tmp, so no
# override is needed here.
Environment=HEAL_EXCLUDE=${UPLOAD_DIR}/.tmp
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Least privilege for a root oneshot: walk DATA_DIR and chgrp/chmod within it,
# nothing else. ProtectSystem=strict makes the rest of the filesystem
# read-only; ReadWritePaths re-opens just the sample tree. Default root caps
# are retained (CAP_CHOWN/CAP_FOWNER) so it can fix paths owned by forager etc.
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
NoNewPrivileges=true
RestrictRealtime=true
RestrictNamespaces=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX
SystemCallArchitectures=native
StandardOutput=journal
StandardError=journal
EOF

cat >"$tmp_heal_tmr" <<EOF
[Unit]
Description=Run hopper-heal-perms every ${HEAL_PERMS_INTERVAL_MIN}min

[Timer]
OnBootSec=3min
OnUnitActiveSec=${HEAL_PERMS_INTERVAL_MIN}min
Persistent=true

[Install]
WantedBy=timers.target
EOF

heal_changed=0
if priv cmp -s "$tmp_heal_svc" "$HEAL_PERMS_SVC" 2>/dev/null; then
    log "perms-heal unit unchanged"
else
    log "Writing ${HEAL_PERMS_SVC}"
    priv install -m 0644 -o root -g root "$tmp_heal_svc" "$HEAL_PERMS_SVC"
    heal_changed=1
fi
if priv cmp -s "$tmp_heal_tmr" "$HEAL_PERMS_TIMER" 2>/dev/null; then
    log "perms-heal timer unchanged"
else
    log "Writing ${HEAL_PERMS_TIMER}"
    priv install -m 0644 -o root -g root "$tmp_heal_tmr" "$HEAL_PERMS_TIMER"
    heal_changed=1
fi
(( heal_changed )) && priv systemctl daemon-reload
# Clear any prior failed run so the timer reschedules cleanly.
priv systemctl reset-failed hopper-heal-perms.service 2>/dev/null || true
priv systemctl enable --now hopper-heal-perms.timer >/dev/null
# Kick one run now, but do NOT block the deploy on it: the first heal walks the
# entire sample tree and can take many minutes (Type=oneshot would otherwise
# make `make deploy` hang until it finishes). --no-block enqueues the start and
# returns; the result lands in the journal. Steady-state runs are cheap (only
# drift), so the timer cadence stays light.
priv systemctl start --no-block hopper-heal-perms.service || true
log "perms-heal run scheduled; watch: journalctl -u hopper-heal-perms.service -f"
log "perms-heal timer active (every ${HEAL_PERMS_INTERVAL_MIN}min): systemctl list-timers hopper-heal-perms.timer"

priv systemctl --no-pager --full status "${SERVICE_NAME}.service" || true
log "Deployment complete"
