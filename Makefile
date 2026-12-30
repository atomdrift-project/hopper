.PHONY: build test triage clean deploy deploy-linux deploy-freebsd rollout-replica-bastille replica rebuild-replica diagnose-replica replica-watch promote-replica install-precommit help test-pg-stop

DATA_DIR  ?= /data/samples
DB        ?= postgres://hopper@hopper-db/hopper?sslmode=disable
SOURCE    ?= harvest
# Two listeners with two access policies. The work API is the Cloudflare Tunnel
# origin and requires a bearer token; the HTML dashboard has no authentication
# of its own — a browser cannot present a token — so it is read-only, belongs on
# a trusted network, and must never be the tunnel origin. Override with
# DASH_ADDR=127.0.0.1:8082 to restrict it to an SSH forward.
API_ADDR  ?= 0.0.0.0:8081
DASH_ADDR ?= 0.0.0.0:8082
HOPPER_API ?= http://hopper-api:8081
# Linux postdoc worker slots and RSS cap in GB, forwarded to the systemd
# deploy script as --workers and --max-memory-gb.
#
# These carry real values rather than 0 because a setting that lives only in
# the generated unit file is silently lost on the next bare `make deploy` —
# which is how the swap cap regressed once already, and how --workers 60 came
# within one deploy of dropping to 40 on 2026-08-01. Override per-host on the
# invocation.
#
# Sized for nazgul: 128 cores, 125 GB RAM, hopper.service MemoryMax=96G.
# MAX_MEMORY_GB must stay under (hopper.service MemoryMax / rssKillFactor):
# 1.25x this value is where the liveness watchdog kills, and it has to land
# below the cgroup limit or the kernel OOM killer wins the race instead —
# 72 x 1.25 = 90G, under the 96G cap. Raising it means raising that cap and
# cutting ARC c_max to stay inside physical RAM.
WORKERS       ?= 60
MAX_MEMORY_GB ?= 72
POSTDOC_DIR   ?= ../postdoc
# Third-party scanners the local postdoc runs (FreeBSD): none, or any of
# clamav,malcontent,guarddog, which the deploy then installs.
SCANNERS      ?= none
# Cloudflare Tunnel (FreeBSD only). "auto" installs and starts cloudflared when
# CF_TUNNEL_TOKEN is passed or a token from an earlier deploy is on disk; 0
# skips it. CF_TUNNEL_TOKEN is read from the environment, never from here, so
# the token stays out of the repository and out of ps(1) on the deploy host.
CLOUDFLARED   ?= auto
LLM           ?= http://10.9.8.149:8000/v1
# 1 keeps hopper's load off the sample disks: no corpus walks, no permission
# healer and no local postdoc worker, so remote workers do all the analysis.
# Files collectors upload or report are still ingested; other changes wait for a
# deploy without it.
REMOTE_ONLY   ?= 0

help:
	@echo "Available targets:"
	@echo "  make build                  Build the hopper binary"
	@echo "  make test                   Run tests"
	@echo "  make triage                 Refresh local triage samples from $(HOPPER_API)"
	@echo "                              (HOPPER_API=... or TRIAGE_ARGS='--help' for flags)"
	@echo "  make lint                   Run linters"
	@echo "  make clean                  Clean build artifacts"
	@echo "  make install-precommit      Install the git pre-commit hook (test + lint + go.mod)"
	@echo "  make deploy                 Install Hopper with its local postdoc worker"
	@echo "                              (reaps corpus walkers left by the previous run"
	@echo "                               before restarting; they outlive an abrupt stop)"
	@echo "                              (DATA_DIR=$(DATA_DIR) DB=... SOURCE=$(SOURCE)"
	@echo "                               API_ADDR=$(API_ADDR) DASH_ADDR=$(DASH_ADDR) TOKEN_SRC=~/.tok/hopper"
	@echo "                               REMOTE_ONLY=1 for no corpus walks, permission healer or local postdoc;"
	@echo "                               Linux: WORKERS=$(WORKERS) MAX_MEMORY_GB=$(MAX_MEMORY_GB)"
	@echo "                               FreeBSD: POSTDOC_DIR=$(POSTDOC_DIR)"
	@echo "                                        CLOUDFLARED=$(CLOUDFLARED); first tunnel deploy needs CF_TUNNEL_TOKEN=...)"
	@echo "  make rollout-replica-bastille Deploy a Bastille jail as a logical replica"
	@echo "                              (RUN=<jail> REMOTE_HOST=hopper-db SUBSCRIPTION=...;"
	@echo "                               REBUILD=true for a destructive re-copy of a wedged jail,"
	@echo "                               BULK_MAINT_MEM=8GB to speed index rebuilds on a big box)"
	@echo "  make replica                Configure local postgres as a logical replica of the"
	@echo "                              upstream hopper DB's verdict tables"
	@echo "                              (idempotent + resumable; reads ~/.pgpass)"
	@echo "  make rebuild-replica        Tear down a wedged replica (invalidated slot or"
	@echo "                              apply conflict) and rebuild from scratch —"
	@echo "                              TRUNCATEs + full re-copy (FORCE=true)"
	@echo "  make diagnose-replica       Dump replication status from both sides (read-only)"
	@echo "  make replica-watch          Live per-table replica health + completion ETA"
	@echo "                              (INTERVAL=60 ETA_WINDOW=900 ONCE=true SUBSCRIPTION=...)"
	@echo "  make promote-replica        Turn the local replica into a standalone primary"
	@echo "                              (writes must already be stopped; idempotent)"

build:
	CGO_ENABLED=1 go build -o hopper -ldflags="-s -w" ./cmd/hopper

triage: build
	./hopper triage --url "$(HOPPER_API)" $(TRIAGE_ARGS)

install-precommit:
	cp scripts/pre-commit $(shell git rev-parse --git-path hooks)/pre-commit
	chmod +x $(shell git rev-parse --git-path hooks)/pre-commit
	@echo "Pre-commit hook installed."

# test runs every test hopper has, the database tests and the load test
# (cmd/hopper TestLoadIngestsAndServesWorker) among them. It uses
# HOPPER_TEST_PG_DSN when set, and otherwise a throwaway Postgres cluster
# under out/test-pg (scripts/test-pg.sh). The load test runs `hopper load` with
# a postdoc worker. postdoc is HOPPER_TEST_POSTDOC_BIN, else the one on PATH,
# else built from the checkout at POSTDOC_DIR (cargo build is incremental, and
# a binary left there can predate hopper's API). Without it the run fails.
test:
	@dsn="$${HOPPER_TEST_PG_DSN:-$$(scripts/test-pg.sh)}" && \
	postdoc="$${HOPPER_TEST_POSTDOC_BIN:-$$(command -v postdoc || true)}" && \
	if [ -z "$$postdoc" ] && [ -f "$(POSTDOC_DIR)/Cargo.toml" ]; then \
		echo "building postdoc in $(POSTDOC_DIR) for the load test"; \
		(cd "$(POSTDOC_DIR)" && cargo build --quiet --bin postdoc) && \
		postdoc="$$(cd "$(POSTDOC_DIR)" && pwd)/target/debug/postdoc"; \
	fi && \
		HOPPER_TEST_PG_DSN="$$dsn" HOPPER_TEST_POSTDOC_BIN="$$postdoc" HOPPER_TEST_INTEGRATION=require go test ./...

test-pg-stop:
	scripts/test-pg.sh stop

deploy:
	@case "$$(uname -s)" in \
		FreeBSD) $(MAKE) deploy-freebsd ;; \
		*)       $(MAKE) deploy-linux ;; \
	esac

deploy-linux:
	DATA_DIR='$(DATA_DIR)' DB='$(DB)' SOURCE='$(SOURCE)' \
	API_ADDR='$(API_ADDR)' DASH_ADDR='$(DASH_ADDR)' WORKERS='$(WORKERS)' \
	MAX_MEMORY_GB='$(MAX_MEMORY_GB)' REMOTE_ONLY='$(REMOTE_ONLY)' \
	./scripts/master/linux-systemd.sh

# Read-only lookup API on a replica box (systemd): serves GET /api/sample and
# friends from the local replica DB so beamline's lookups never queue behind
# publisher ingestion. Writes are refused at the route AND session layer.
deploy-replica: build
	DB='$(REPLICA_DB)' API_ADDR='$(REPLICA_API_ADDR)' FORCE='$(FORCE)' \
		./scripts/replica/deploy-replica-api.sh

deploy-freebsd:
	DATA_DIR='$(DATA_DIR)' DB='$(DB)' SOURCE='$(SOURCE)' \
	API_ADDR='$(API_ADDR)' DASH_ADDR='$(DASH_ADDR)' POSTDOC_DIR='$(POSTDOC_DIR)' LLM='$(LLM)' \
	SCANNERS='$(SCANNERS)' CLOUDFLARED='$(CLOUDFLARED)' REMOTE_ONLY='$(REMOTE_ONLY)' \
		./scripts/master/freebsd.sh

rollout-replica-bastille:
	@./scripts/replica/freebsd-bastille.sh "$(RUN)"

# The replica needs no hopper build: setup.sh makes the verdict schema from
# store/schema.sql with psql.
replica:
	@./scripts/replica/setup.sh

rebuild-replica:
	@./scripts/replica/rebuild.sh

diagnose-replica:
	@./scripts/replica/diagnose.sh

replica-watch:
	@exec ./scripts/replica/watch.sh

promote-replica:
	@./scripts/replica/promote.sh

clean:
	rm -f hopper

# BEGIN: lint-install .
# http://github.com/codeGROOVE-dev/lint-install

.PHONY: lint
lint: _lint

LINT_ARCH := $(shell uname -m)
LINT_OS := $(shell uname)
LINT_OS_LOWER := $(shell echo $(LINT_OS) | tr '[:upper:]' '[:lower:]')
LINT_ROOT := $(shell dirname $(realpath $(firstword $(MAKEFILE_LIST))))

# shellcheck and hadolint lack arm64 native binaries: rely on x86-64 emulation
ifeq ($(LINT_OS),Darwin)
	ifeq ($(LINT_ARCH),arm64)
		LINT_ARCH=x86_64
	endif
endif

LINTERS :=
FIXERS :=

SHELLCHECK_VERSION ?= v0.11.0
SHELLCHECK_BIN := $(LINT_ROOT)/out/linters/shellcheck-$(SHELLCHECK_VERSION)-$(LINT_ARCH)
$(SHELLCHECK_BIN):
	mkdir -p $(LINT_ROOT)/out/linters
	curl -sSfL -o $@.tar.xz https://github.com/koalaman/shellcheck/releases/download/$(SHELLCHECK_VERSION)/shellcheck-$(SHELLCHECK_VERSION).$(LINT_OS_LOWER).$(LINT_ARCH).tar.xz \
		|| echo "Unable to fetch shellcheck for $(LINT_OS)/$(LINT_ARCH): falling back to locally install"
	test -f $@.tar.xz \
		&& tar -C $(LINT_ROOT)/out/linters -xJf $@.tar.xz \
		&& mv $(LINT_ROOT)/out/linters/shellcheck-$(SHELLCHECK_VERSION)/shellcheck $@ \
		|| printf "#!/usr/bin/env shellcheck\n" > $@
	chmod u+x $@

LINTERS += shellcheck-lint
shellcheck-lint: $(SHELLCHECK_BIN)
	$(SHELLCHECK_BIN) $(shell find . -name "*.sh")

FIXERS += shellcheck-fix
shellcheck-fix: $(SHELLCHECK_BIN)
	$(SHELLCHECK_BIN) $(shell find . -name "*.sh") -f diff | { read -t 1 line || exit 0; { echo "$$line" && cat; } | git apply -p2; }

GOLANGCI_LINT_CONFIG := $(LINT_ROOT)/.golangci.yml
GOLANGCI_LINT_VERSION ?= v2.15.0
GOLANGCI_LINT_BIN := $(LINT_ROOT)/out/linters/golangci-lint-$(GOLANGCI_LINT_VERSION)-$(LINT_ARCH)
$(GOLANGCI_LINT_BIN):
	mkdir -p $(LINT_ROOT)/out/linters
	rm -rf $(LINT_ROOT)/out/linters/golangci-lint-*
	curl -sSfL https://golangci-lint.run/install.sh | sh -s -- -b $(LINT_ROOT)/out/linters $(GOLANGCI_LINT_VERSION)
	mv $(LINT_ROOT)/out/linters/golangci-lint $@

LINTERS += golangci-lint-lint
golangci-lint-lint: $(GOLANGCI_LINT_BIN)
	@exit_code=0; \
	for gomod in $$(find . -name go.mod); do \
		(cd "$$(dirname "$$gomod")" && "$(GOLANGCI_LINT_BIN)" run -c "$(GOLANGCI_LINT_CONFIG)") || exit_code=1; \
	done; \
	exit $$exit_code

FIXERS += golangci-lint-fix
golangci-lint-fix: $(GOLANGCI_LINT_BIN)
	@exit_code=0; \
	for gomod in $$(find . -name go.mod); do \
		(cd "$$(dirname "$$gomod")" && "$(GOLANGCI_LINT_BIN)" run -c "$(GOLANGCI_LINT_CONFIG)" --fix) || true; \
	done; \
	exit $$exit_code

YAMLLINT_VERSION ?= 1.37.1
YAMLLINT_ROOT := $(LINT_ROOT)/out/linters/yamllint-$(YAMLLINT_VERSION)
YAMLLINT_BIN := $(YAMLLINT_ROOT)/dist/bin/yamllint
$(YAMLLINT_BIN):
	mkdir -p $(LINT_ROOT)/out/linters
	rm -rf $(LINT_ROOT)/out/linters/yamllint-*
	curl -sSfL https://github.com/adrienverge/yamllint/archive/refs/tags/v$(YAMLLINT_VERSION).tar.gz | tar -C $(LINT_ROOT)/out/linters -zxf -
	cd $(YAMLLINT_ROOT) && pip3 install --target dist . || pip install --target dist .

LINTERS += yamllint-lint
yamllint-lint: $(YAMLLINT_BIN)
	PYTHONPATH=$(YAMLLINT_ROOT)/dist $(YAMLLINT_ROOT)/dist/bin/yamllint .

.PHONY: _lint $(LINTERS)
_lint:
	@exit_code=0; \
	for target in $(LINTERS); do \
		$(MAKE) $$target || exit_code=1; \
	done; \
	exit $$exit_code

.PHONY: fix $(FIXERS)
fix:
	@exit_code=0; \
	for target in $(FIXERS); do \
		$(MAKE) $$target || exit_code=1; \
	done; \
	exit $$exit_code

# END: lint-install .
