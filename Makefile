# UMPC Makefile
# Experimental Research Project

.PHONY: help all check test experiment benchmark build clean deps fmt lint

help:
	@echo "UMPC Makefile"
	@echo ""
	@echo "Available targets:"
	@echo "  all        - Run complete suite (check + test + benchmark + generate results)"
	@echo "  all-validate - Quick validation (~1 hour): enough samples to verify all features (2s, 5 runs)"
	@echo "  all-fast   - Quick sanity pass (short benchmarks: 1s, 1 run) - too minimal for stats"
	@echo "  check      - Check prerequisites only"
	@echo "  test       - Run all tests (unit + integration) only"
	@echo "  benchmark-validate - Run benchmarks with validation sampling (2s, 5 runs) - ~1 hour"
	@echo "  benchmark-fast - Run benchmarks with minimal sampling (1s, 1 run)"
	@echo "  benchmark  - Run benchmarks only (saves raw output)"
	@echo "  results    - Generate CSV results from raw benchmarks"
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
	@echo "  - Standard deviation calculation"
	@echo "  - Coefficient of variation"
	@echo "  - Outlier detection"
	@echo "  - Statistical significance tests (t-tests, p-values)"
	@echo "  - All CSV columns and formatting"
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
	@go run -tags check_prereqs ./scripts/check-prereqs results/check

test:
	@echo "Running tests (unit + integration)..."
	@go run -tags run_tests ./scripts/run-tests results/tests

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
	@echo "WARNING: Edit test/benchmark/*.go to reduce participant counts (remove 50, 100) first!"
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

deps:
	@echo "Downloading Go dependencies..."
	go mod download
	go mod tidy

test-coverage:
	@echo "Running tests with coverage..."
	go test -cover ./test/...

build:
	@echo "Building binaries (with ZK-SNARK support - may be slow)..."
	@echo "For faster builds without ZK-SNARK: make build-fast"
	@if not exist bin (mkdir bin) 2>nul
	go build -o bin/participant ./cmd/participant
	go build -o bin/coordinator ./cmd/coordinator
	go build -o bin/issuer ./cmd/issuer

build-fast:
	@echo "Building binaries (without ZK-SNARK support - faster build)..."
	@echo "Note: Non-revocation proofs will not work with this build"
	@if not exist bin (mkdir bin) 2>nul
	go build -tags no_zk_snark -o bin/participant ./cmd/participant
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
	@echo "Running linter..."
	@if command -v golangci-lint > /dev/null; then \
		golangci-lint run; \
	else \
		echo "golangci-lint not installed, skipping..."; \
	fi

