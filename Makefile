.PHONY: buf build build-all build-cli build-signer build-wallet \
	clean cov docker-run docker-stop droppg droppgtest help \
	integrationtest lint migrate pg pgtest pprof proto \
	proto-lint psql redis-down redis-test-down redis-test-up \
	redis-up run run-signer run-simulation \
	run-vtxo-chain-simulation run-wallet sqlc test test-pkg vet

define setup_env
    $(eval include $(1))
    $(eval export)
endef

DOCKER_UP_FLAGS ?= --build

empty :=
space := $(empty) $(empty)

E2E_SHARD_1 := TestGetAssetQueryChurn TestBan TestEventListenerChurn TestUnauthenticatedCosignerSubmission TestFee TestCollaborativeExit
E2E_SHARD_2 := TestReactToFraud TestIntent TestUnilateralExit TestDeprecatedSignerKey TestUnrolledVtxoRejoinBatch TestTxListenerChurn TestCollectedFees
E2E_SHARDED := $(E2E_SHARD_1) $(E2E_SHARD_2)
e2e_pattern = ^($(subst $(space),|,$(strip $(1))))$$

ARKD_E2E_SHARD ?=
ifeq ($(ARKD_E2E_SHARD),)
E2E_SELECT :=
else ifeq ($(ARKD_E2E_SHARD),1)
E2E_SELECT := -run '$(call e2e_pattern,$(E2E_SHARD_1))'
else ifeq ($(ARKD_E2E_SHARD),2)
E2E_SELECT := -run '$(call e2e_pattern,$(E2E_SHARD_2))'
else ifeq ($(ARKD_E2E_SHARD),3)
E2E_SELECT := -skip '$(call e2e_pattern,$(E2E_SHARDED))'
else
$(error ARKD_E2E_SHARD must be empty, 1, 2 or 3)
endif

GOLANGCI_LINT ?= $(shell \
	echo "docker run --rm -v $$(pwd):/app -w /app golangci/golangci-lint:v2.15.0 golangci-lint"; \
)

# Bump tag and digest together.
NIX_IMAGE := nixos/nix:2.28.3@sha256:e623d73af9cac82d1b50784c83e0cf2a4b83bfd2cfe8d5b67809a2fc94e043ac

## buf: create local dockerized buf
buf:
	@if ! docker image inspect buf >/dev/null 2>&1; then \
		docker build -q -t buf -f buf.Dockerfile . &> /dev/null; \
	fi

## build: build arkd for your platform
build:
	@echo "Building arkd binary..."
	@bash ./scripts/build arkd

## build-all: build arkd binary for all platforms
build-all:
	@echo "Building arkd binary for all platforms..."
	@bash ./scripts/build-all

## build-cli: build ark cli for your platforms
build-cli:
	@echo "Building ark cli binary..."
	@bash ./pkg/ark-cli/scripts/build

## build-wallet: build arkd wallet for your platforms
build-wallet:
	@echo "Building arkd wallet binary..."
	@bash ./scripts/build arkd-wallet

## build-signer: build arkd signer for your platforms
build-signer:
	@echo "Building arkd signer binary..."
	@bash ./scripts/build arkd-signer

## clean: run go clean
clean:
	@echo "Cleaning..."
	@go clean

## cov: generate coverage report
cov:
	@echo "Coverage..."
	@go test -cover ./internal/...
	@find ./pkg -name go.mod -execdir go test -cover ./... \;

## docker-run: start docker test environment with postgres
docker-run:
	@echo "Running dockerized arkd and arkd wallet in test mode on regtest with postgres..."
	@docker compose -f docker-compose.regtest.yml up $(DOCKER_UP_FLAGS) -d

## docker-stop: tear down docker test environment
docker-stop:
	@echo "Stopping dockerized arkd and arkd wallet in test mode on regtest..."
	@docker compose -f docker-compose.regtest.yml down -v

## droppg: stop and remove postgres container
droppg:
	@echo "Stopping postgres db..."
	@docker stop ark-pg > /dev/null 2>&1
	@docker rm ark-pg > /dev/null 2>&1

## droppgtest: stop and remove postgres container
droppgtest:
	@echo "Stopping postgres test db..."
	@docker stop ark-pg-test > /dev/null 2>&1 || true
	@docker rm ark-pg-test > /dev/null 2>&1 || true

## help: print this help message
help:
	@echo "Usage: \n"
	@sed -n 's/^##//p' ${MAKEFILE_LIST} | column -t -s ':' |  sed -e 's/^/ /'

## integrationtest: run integration tests (ARKD_E2E_SHARD=1|2|3 runs one CI shard)
integrationtest:
	@echo "Running integration tests..."
	@go test -v -count 1 -timeout 3600s $(E2E_SELECT) github.com/arkade-os/arkd/internal/test/e2e

## check-e2e-shards: check that the e2e shard lists name existing tests once
check-e2e-shards:
	@dupes=$$(printf '%s\n' $(E2E_SHARDED) | sort | uniq -d); \
	if [ -n "$$dupes" ]; then echo "Listed in more than one shard: $$dupes"; exit 1; fi; \
	for t in $(E2E_SHARDED); do \
		grep -q "^func $$t(" internal/test/e2e/*_test.go || { echo "Unknown e2e test in shard list: $$t"; exit 1; }; \
	done; \
	echo "e2e shard lists OK"

## lint: lint codebase
lint:
	@echo "Linting code..."
	@$(GOLANGCI_LINT) run --fix --tests=false

## pg: start postgres db inside docker container
pg:
	@echo "Starting postgres db..."
	@docker compose -f docker-compose.regtest.yml up -d pg

## migrate: create pg migration file (e.g. make FILE=init migrate)
migrate:
	@docker run --rm -v ./internal/infrastructure/db/postgres/migration:/migration migrate/migrate create -ext sql -dir /migration $(FILE)

## sqlc: compile sql queries for postgres
sqlc:
	@docker run --rm -v ./internal/infrastructure/db/postgres:/src -w /src sqlc/sqlc:1.30.0 generate

## pgtest: start postgres db inside docker container
pgtest:
	@echo "Starting postgres test db..."
	@docker run --name ark-pg-test -v ./scripts:/docker-entrypoint-initdb.d:ro -p 5432:5432 -e POSTGRES_USER=root -e POSTGRES_PASSWORD=secret -e POSTGRES_DB=event -d postgres > /dev/null 2>&1 

## pprof: run pprof tool (e.g. make pprof PROFILE=heap)
pprof:
	@echo "Running pprof..."
	@go tool pprof -http=:8080 http://localhost:7071/debug/pprof/$(PROFILE)

## proto: generate proto stubs
proto: proto-lint
	@echo "Compiling stubs..."
	@docker run --rm --volume "$(shell pwd):/workspace" --workdir /workspace buf generate
	@go run ./scripts/normalize-openapi

## proto-lint: lint protos
proto-lint: buf
	@echo "Linting protos..."
	@docker run --rm --volume "$(shell pwd):/workspace" --workdir /workspace buf lint

## psql: connect to postgres terminal running inside docker container
psql:
	@docker exec -it ark-pg psql -U root -d event -c "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema');" \
	&& docker exec -it ark-pg psql -U root -d projection

## redis-down: stop and remove redis container started via compose
redis-down:
	@echo "Stopping redis from docker compose..."
	@docker compose -f docker-compose.regtest.yml stop redis > /dev/null 2>&1 || true
	@docker compose -f docker-compose.regtest.yml rm -f redis > /dev/null 2>&1 || true

## redis-test-down: stop and remove unit test redis container
redis-test-down:
	@echo "Stopping redis for unit tests..."
	@docker stop ark-redis-test > /dev/null 2>&1 || true
	@docker rm ark-redis-test > /dev/null 2>&1 || true

## redis-test-up: start redis db for unit tests (no nigiri network required)
redis-test-up:
	@echo "Starting redis for unit tests..."
	@docker run -d --name ark-redis-test -p 6379:6379 redis:7-alpine > /dev/null 2>&1 || true

## redis-up: start redis db inside docker container (compose, requires nigiri network)
redis-up:
	@echo "Starting redis via docker compose (integration/dev)..."
	@docker compose -f docker-compose.regtest.yml up -d redis

## run: run arkd in regtest
run: clean pg redis-up
	@sleep 2
	@echo "Running arkd in dev mode on regtest"
	$(call setup_env, envs/arkd.dev.env)
	@go run ./cmd/arkd

## run-signer: run arkd-signer in dev mode
run-signer:
	@echo "Running arkd-signer in dev mode"
	$(call setup_env, envs/signer.dev.env)
	@go run ./cmd/arkd-signer

## run-simulation: run the multi-VTXO batch settlement test
## Usage: make run-simulation [CLIENTS=n]
# Examples:
#   make run-simulation                  # Default: 5 clients
#   make run-simulation CLIENTS=10       # 10 clients
run-simulation:
	@echo "Stopping any existing Docker environment..."
	@docker compose -f docker-compose.regtest.yml down -v 2>/dev/null || true
	@echo "Starting Docker environment..."
	@ARKD_SESSION_DURATION=60 docker compose -f docker-compose.regtest.yml up $(DOCKER_UP_FLAGS) -d
	@echo "Waiting for services to start..."
	@sleep 30
	@bash -c '\
		CLIENTS="$${CLIENTS:-5}"; \
		MIN="$${MIN:-$$CLIENTS}"; \
		MAX="$${MAX:-128}"; \
		echo "Running batch settlement test with $$CLIENTS clients (MIN=$$MIN, MAX=$$MAX)..."; \
		go test -v -count=1 -timeout 1200s github.com/arkade-os/arkd/internal/test/e2e -run TestBatchSettleMultipleClients -args -smoke -num-clients=$$CLIENTS; \
	'
	@echo "Test completed. Docker environment will remain running."
	@echo "Run 'make docker-stop' to shut down the environment when finished."

## run-vtxo-chain-simulation: run the vtxo chain smoke test
## Usage: make run-vtxo-chain-simulation [CHAIN_LENGTH=n]
# Examples:
#   make run-vtxo-chain-simulation                  # Default: 50 chained offchain txs
#   make run-vtxo-chain-simulation CHAIN_LENGTH=100       # 100 chained offchain txs
run-vtxo-chain-simulation:
	@echo "Stopping any existing Docker environment..."
	@docker compose -f docker-compose.regtest.yml down -v 2>/dev/null || true
	@echo "Starting Docker environment..."
	@ARKD_VTXO_TREE_EXPIRY=500 docker compose -f docker-compose.regtest.yml up $(DOCKER_UP_FLAGS) -d
	@echo "Waiting for services to start..."
	@sleep 30
	@bash -c '\
		CHAIN_LENGTH=$${CHAIN_LENGTH:-50}; \
		echo "Creating a chain of $$CHAIN_LENGTH offchain offchain txs and testing GetVtxoChain performance..."; \
		go test -v -count=1 -timeout 20m github.com/arkade-os/arkd/internal/test/e2e -run TestVtxoChain -args -smoke -chain-length=$$CHAIN_LENGTH; \
	'
	@echo "Test completed."

## run-wallet: run arkd wallet based on nbxplorer in dev mode on regtest
run-wallet:
	@echo "Running arkd wallet in dev mode with NBXplorer on regtest..."
	@docker compose -f docker-compose.regtest.yml up -d pg nbxplorer
	$(call setup_env, envs/arkd-wallet.regtest.env)
	@go run ./cmd/arkd-wallet

## test: run unit tests
test: pgtest redis-test-up
	@sleep 2
	@echo "Running unit tests..."
	@failed=0; \
	go test -v -count=1 -race $(shell go list ./internal/... | grep -v '/internal/test') || failed=1; \
	$(MAKE) droppgtest; $(MAKE) redis-test-down; \
	exit $$failed

## test-pkg: run unit tests for all packages in pkg/
test-pkg:
	@failed=0; \
	for dir in $$(find ./pkg -name go.mod -exec dirname {} \;); do \
		echo "Testing $$dir..."; \
		(cd $$dir && go test -v -count=1 ./...) || failed=1; \
	done; \
	exit $$failed

## vet: run code analysis
vet:
	@echo "Running code analysis..."
	@go vet ./...

nix-build-signer:
	@docker run --rm --platform linux/amd64 -v arkd-nixos-store:/nix \
		-v "$(shell pwd):/workspace" -w /workspace \
		$(NIX_IMAGE) sh -c 'git config --global --add safe.directory /workspace && \
		nix --extra-experimental-features "nix-command flakes" \
		--option sandbox false --option filter-syscalls false \
		build .#arkd-signer --print-build-logs --no-link'