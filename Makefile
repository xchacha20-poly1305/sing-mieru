.PHONY: test test_e2e bench_e2e fmt lint lint_install proto proto_pull proto_update

export GOTOOLCHAIN := local
unexport GOROOT

MIERU_REF ?= main
BENCH_TIME ?= 1s
BENCH_COUNT ?= 3

test:
	go test -race ./...

test_e2e:
	cd e2e && go test -race ./...

bench_e2e:
	@mkdir -p artifacts
	@result=$$(mktemp artifacts/e2e-bench.XXXXXXXX); \
	echo "Results in $$result"; \
	(cd e2e && go test -run '^$$' -bench '^BenchmarkE2E$$' -benchtime=$(BENCH_TIME) -count=$(BENCH_COUNT)) > "$$result" 2>&1; \
	status=$$?; cat "$$result"; exit $$status

fmt:
	@golangci-lint fmt
	@cd e2e && golangci-lint fmt

lint:
	go mod tidy -diff
	GOOS=linux golangci-lint run ./...
	GOOS=android GOARCH=arm64 golangci-lint run ./...
	GOOS=windows golangci-lint run ./...
	GOOS=darwin golangci-lint run ./...
	GOOS=freebsd golangci-lint run ./...
	cd e2e && go mod tidy -diff
	cd e2e && GOOS=linux golangci-lint run ./...

lint_install:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0

proto_pull:
	mkdir -p internal/proto/appctl
	@tmp=internal/proto/appctl/base.proto.tmp; \
	trap 'rm -f "$$tmp"' EXIT; \
	if command -v gh >/dev/null 2>&1; then \
		gh api "repos/enfein/mieru/contents/pkg/appctl/proto/base.proto?ref=$(MIERU_REF)" -H "Accept: application/vnd.github.raw" > "$$tmp"; \
	else \
		curl -fsSL "https://raw.githubusercontent.com/enfein/mieru/$(MIERU_REF)/pkg/appctl/proto/base.proto" -o "$$tmp"; \
	fi && \
	sed 's/^package mieru\.appctl;$$/package sing_mieru.appctl;/' "$$tmp" > internal/proto/appctl/base.proto

proto:
	protoc -I internal/proto/appctl --go_out=internal/proto/appctl --go_opt=paths=source_relative --go_opt=Mbase.proto=github.com/xchacha20-poly1305/sing-mieru/internal/proto/appctl\;appctl internal/proto/appctl/base.proto

proto_update: proto_pull proto
