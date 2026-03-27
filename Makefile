# TSIG — Makefile (tests, benchmarks, publication capture)

.PHONY: help all all-validate all-fast all-safe check test test-plain test-full groth16-testdata benchmark benchmark-validate benchmark-fast benchmark-safe results publication-capture build build-fast clean deps fmt lint test-coverage

help:
	@echo "TSIG Makefile"
	@echo ""
	@echo "Available targets:"
	@echo "  all        - Run complete suite (check + test + benchmark + generate results)"
	@echo "  all-validate - Quick validation (~1 hour): enough samples to verify all features (2s, 5 runs)"
	@echo "  all-fast   - Quick sanity pass (short benchmarks: 1s, 1 run) - too minimal for stats"
	@echo "  check      - Check prerequisites only"
	@echo "  test       - Full test suite (unit + integration), all crypto paths including Groth16 / pi_nonrev"
	@echo "  test-plain - Same tests as test, plain go test (if test gets Terminated in IDE)"
	@echo "  test-full  - Same as test (alias)"
	@echo "  benchmark-validate - Run benchmarks with validation sampling (2s, 5 runs) - ~1 hour"
	@echo "  benchmark-fast - Run benchmarks with minimal sampling (1s, 1 run)"
	@echo "  benchmark  - Run benchmarks only (saves raw output)"
	@echo "  results    - Generate CSV results from raw benchmarks"
	@echo "  publication-capture - Run evaluation-plan commands; save full logs + publication_matrix.csv under results/<timestamp>/"
	@echo "  deps       - Download Go dependencies"
	@echo "  build      - Build all binaries"
	@echo "  clean      - Clean build artifacts"
	@echo "  fmt        - Format Go code"
	@echo "  lint       - Run linter"
	@echo ""
	@echo "Usage:"
	@echo "  make all                    # Run everything (5s per benchmark, 50 runs - publication quality, ~7 hours)"
	@echo "  make all-validate           # Quick validation (~1 hour): verifies all features work (2s, 5 runs)"
	@echo "  make all-fast               # Minimal test (1s, 1 run) - too fast for statistical validation"
	@echo "  make benchmark BENCHTIME=5s BENCHCOUNT=50  # Custom benchmark parameters"
	@echo "  make benchmark BENCHTIME=10s BENCHCOUNT=50  # For slow benchmarks (Protocol Flow with 50+ participants)"
	@echo "  make results                # Process raw benchmarks into CSV files"

all: check test benchmark results
	@echo ""
	@echo "=== Complete ==="
	@echo "All phases completed:"
	@echo "  Prerequisites checked"
	@echo "  Tests run"
	@echo "  Benchmarks executed"
	@echo "  CSV results generated"
	@echo ""
	@echo "Results saved to: results/"

all-validate: check test benchmark-validate results
	@echo ""
	@echo "=== Complete (validation mode) ==="
	@echo "All phases completed with validation-level benchmarking:"
	@echo "  Prerequisites checked"
	@echo "  Tests run"
	@echo "  Benchmarks executed (2s, 5 runs) - enough for statistical validation"
	@echo "  CSV results generated with all new features"
	@echo ""
	@echo "This validates:"
	@echo "  - Standard deviation, coefficient of variation, outlier stats in generated CSVs"
	@echo "  - Consistency checks in generate-results (throughput, CI, CV, cross-row sanity)"
	@echo "  - CSV columns and formatting from the raw benchmark file"
	@echo ""
	@echo "Results saved to: results/"
	@echo "NOTE: For publication-quality results, run 'make all' (50 runs, ~7 hours)"

all-fast: check test benchmark-fast results
	@echo ""
	@echo "=== Complete (fast) ==="
	@echo "All phases completed with minimal benchmarking:"
	@echo "  Prerequisites checked"
	@echo "  Tests run"
	@echo "  Benchmarks executed (1s, 1 run)"
	@echo "  CSV results generated"
	@echo ""
	@echo "WARNING: n=1 is too minimal for statistical validation"
	@echo "Use 'make all-validate' for feature verification (~1 hour)"
	@echo "Results saved to: results/"

check:
	@echo "Checking prerequisites..."
	@go run -tags check_prereqs ./scripts/check-prereqs

# Pre-bake Groth16 proving/verifying keys into test/testdata/groth16_nonrevocation/.
# Run once per clone (or after circuit changes); make test depends on this automatically.
# Keys are safe to commit — they are the CRS, not secret material.
groth16-testdata:
	@echo "Generating Groth16 testdata (R1CS compile + trusted setup; run once per clone)..."
	@go run -tags '!no_zk_snark' ./scripts/generate-groth16-testdata
	@echo "Groth16 testdata ready under test/testdata/groth16_nonrevocation/"

# Build runner binary then execute (avoids go run + IDE terminals that send SIGTERM mid-compile).
# TSIG_GROTH16_KEYS_DIR points tests at the pre-baked testdata so neither unit nor integration
# runs the expensive compile+trusted-setup at test time.
test: groth16-testdata
	@echo "Running tests (unit + integration, full cryptographic suite)..."
	@mkdir -p bin
	@go build -tags run_tests -o bin/run-tests ./scripts/run-tests
	@TSIG_GROTH16_KEYS_DIR=test/testdata/groth16_nonrevocation ./bin/run-tests

# Same packages as test/, no scripts/run-tests UI — use if make test is killed (Terminated) in Cursor/IDE.
test-plain:
	@echo "Plain go test (unit + integration, -p 1 unless TSIG_GO_TEST_P set)..."
	TSIG_GROTH16_KEYS_DIR=test/testdata/groth16_nonrevocation \
	  go test -count=1 -p $(if $(TSIG_GO_TEST_P),$(TSIG_GO_TEST_P),1) -v -timeout 0 ./test/unit/... ./test/integration/...

# Alias for compatibility; same as test.
test-full: test

benchmark:
	@echo "Running statistical benchmarks..."
	@go run -tags run_benchmarks ./scripts/run-benchmarks $(if $(BENCHTIME),$(BENCHTIME),5s) $(if $(BENCHCOUNT),$(BENCHCOUNT),50)

benchmark-validate:
	@echo "Running validation benchmarks (2s, 5 runs) - enough for statistical validation..."
	@echo "Estimated time: ~1 hour"
	@go run -tags run_benchmarks ./scripts/run-benchmarks 2s 5

benchmark-fast:
	@echo "Running fast benchmarks (1s, 1 run)..."
	@echo "WARNING: n=1 is too minimal - statistical tests won't work"
	@echo "Use 'make benchmark-validate' for feature verification"
	@go run -tags run_benchmarks ./scripts/run-benchmarks 1s 1

benchmark-safe:
	@echo "Running SAFE benchmarks (5s, 20 runs) with resource limits..."
	@echo "This limits CPU usage and uses fewer runs to prevent system crashes"
	@echo "WARNING: BenchmarkProtocolFlowWithParticipants scales to 100 signers; trim e2e_benchmark_test.go if needed."
	@echo ""
	@echo "Press Ctrl+C to cancel, or wait 5 seconds to continue..."
	@timeout /t 5 /nobreak >nul 2>&1 || sleep 5 || true
	@set GOMAXPROCS=4 && go run -tags run_benchmarks ./scripts/run-benchmarks 5s 20

all-safe: check test benchmark-safe results
	@echo ""
	@echo "=== Complete (safe mode) ==="
	@echo "All phases completed with safe benchmarking:"
	@echo "  Prerequisites checked"
	@echo "  Tests run"
	@echo "  Benchmarks executed (5s, 20 runs, GOMAXPROCS=4) - safer resource usage"
	@echo "  CSV results generated"
	@echo ""
	@echo "Results saved to: results/"
	@echo "NOTE: For full publication quality, reduce participant counts first, then run 'make all'"

results:
	@echo "Generating CSV results..."
	@go run -tags generate_results ./scripts/generate-results

# Full stdout/stderr per checklist step (P-1…C-3). Optional: -skip C-2,C-3 for faster iteration.
publication-capture:
	@echo "Capturing publication run to results/<timestamp>/ ..."
	@go run -tags capture_publication_run ./scripts/capture-publication-run

deps:
	@echo "Downloading Go dependencies..."
	go mod download
	go mod tidy

test-coverage:
	@echo "Running tests with coverage (same scope as make test)..."
	@go test -cover ./test/...

build:
	@echo "Building binaries (with ZK-SNARK support - may be slow)..."
	@echo "For faster builds without ZK-SNARK: make build-fast"
	@mkdir -p bin
	go build -o bin/signer ./cmd/signer
	go build -o bin/coordinator ./cmd/coordinator
	go build -o bin/issuer ./cmd/issuer

build-fast:
	@echo "Building binaries (without ZK-SNARK support - faster build)..."
	@echo "Note: Non-revocation proofs will not work with this build"
	@mkdir -p bin
	go build -tags no_zk_snark -o bin/signer ./cmd/signer
	go build -tags no_zk_snark -o bin/coordinator ./cmd/coordinator
	go build -tags no_zk_snark -o bin/issuer ./cmd/issuer

clean:
	@echo "Cleaning build artifacts..."
	@-rm -rf bin/ 2>/dev/null || if exist bin rmdir /s /q bin 2>nul || true
	@go clean

fmt:
	@echo "Formatting Go code..."
	go fmt ./...

lint:
	@echo "Running go vet..."
	@go vet ./...
	@echo "Running golangci-lint (optional, if installed)..."
	@-golangci-lint run

