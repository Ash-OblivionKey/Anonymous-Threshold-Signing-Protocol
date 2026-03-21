# UMPC - Unlinkable Multi-Party Computation

**Research prototype — not for production.** This codebase exists to **evaluate and present cryptographic results** (correctness, stated privacy properties, performance of primitives and protocols) suitable for **academic venues** (conferences, journals, theses). It is **not** a product, **not** audited for deployment, and **not** intended for real-world systems without a full security engineering effort.

This repository implements an Unlinkable Multi-Party Computation (UMPC) system: multi-party computation with participant anonymity and unlinkability across sessions via anonymous credentials and zero-knowledge proofs.

**Research focus:** Strong **identity** layer (credentials, pseudonyms, ZK). The **computation** layer uses a **relay-first** design (`ParticipantEngine` + `RelayRouter`) with a documented **semi-honest** threat model. Legacy centralized MPC paths and placeholder engines are **laboratory / comparison only** (see **Security Model and Limitations** and `docs/threat-model-mpc.md`). Claims in papers should match those docs and the tests in `docs/publication-evaluation-plan.md`.

## Step 1: Prerequisites

### Required Software

- **Go 1.24+** - [Download](https://golang.org/dl/)
  - Verify installation: `go version` (should show go1.24 or later)
- **Git** - For cloning the repository
- **Make** - Usually pre-installed on Linux/macOS, available via `choco install make` on Windows

### System Requirements

- **OS:** Linux, macOS, or Windows
- **RAM:** 
  - **Minimum:** 8GB (for validation mode with 2-20 participants)
  - **Recommended:** 16GB+ (for publication-quality benchmarks with 2-50 participants)
  - **For 100 participants:** 64GB+ recommended
  - **Note:** Benchmarks test 2, 5, 10, 20, 50, 100 participants. Memory scales as O(n²) where n=participants. For 20 participants: ~4-8GB peak usage. For 50 participants: ~16-32GB. For 100 participants: ~64GB.
- **Disk:** ~500MB free space for dependencies and results
- **CPU:** Multi-core recommended (benchmarks use all available cores)

## Step 2: Installation

1. **Clone the repository:**
   ```bash
   git clone <repository-url>
   cd UMPC
   ```

2. **Download dependencies:**
   ```bash
   go mod download
   ```

3. **Verify dependencies:**
   ```bash
   go mod verify
   ```

4. **Check system readiness:**
   ```bash
   make check
   ```
   This verifies:
   - Go version compatibility
   - All dependencies are available
   - Test structure is correct

**Build Time Note:** Default build includes ZK-SNARK support (5-15 min first build). For faster builds without ZK-SNARK: `make build-fast` (30-60 seconds). See `docs/benchmark-analysis.md` section 10.9 for details.

## Step 3: Running Experiments

### Recommended Workflow

**For first-time users (validates everything, ~1 hour):**
```bash
make all-validate
```
This runs with reduced parameters (2s benchtime, 5 runs) to verify all features work correctly. Recommended before running the full 16-hour suite.

**For publication-quality results (~16 hours required):**
```bash
make all
```

**IMPORTANT:** `make all` requires approximately **16 hours** to complete on typical systems. This is necessary for publication-quality statistics (50 runs × 5 seconds per benchmark). 

**Before running `make all`:**
- Ensure your system can run uninterrupted for ~16 hours
- Verify sufficient RAM (16GB+ recommended, 64GB+ for 100 participants)
- Ensure adequate cooling (benchmarks use all CPU cores)
- Consider running overnight or on a server/workstation

This automatically runs: prerequisites check → tests → benchmarks → CSV generation

**After `make all` completes:**
1. Verify CSV files were generated:
   ```bash
   ls results/*.csv
   # Should show: performance_metrics.csv, security_properties.csv, 
   # scalability_analysis.csv, message_sizes.csv
   ```

2. If CSV files are missing, generate them manually:
   ```bash
   make results
   # Or directly:
   go run -tags generate_results ./scripts/generate-results
   ```

### Individual Commands

If you need to run phases separately:

```bash
make check           # Verify system readiness
make test            # Run all tests (unit + integration)
make benchmark       # Run benchmarks only (default: 5s x 50)
make results         # Generate CSV from existing benchmarks
make build           # Build CLI binaries (issuer, coordinator, participant)
make build-fast      # Build without ZK-SNARK support (faster, but non-revocation proofs disabled)
```

**Note:** `make all` includes all these steps automatically. Use individual commands only if you need to run specific phases separately.

### CLI Tools

After building, three CLI tools are available in `bin/`:

- **`issuer`**: Credential issuer for generating and revoking credentials
- **`coordinator`**: MPC coordinator for managing sessions and executing MPC protocols
- **`participant`**: Participant client for joining sessions and submitting inputs

See `examples/` directory for usage examples. These tools are primarily for testing and demonstration; the main focus of this repository is the research implementation and benchmarks.

## Step 4: Results

### Verifying Results

After `make all` completes, verify CSV files were generated:

```bash
# Check CSV files exist
ls results/*.csv

# Expected files:
# - performance_metrics.csv
# - security_properties.csv
# - scalability_analysis.csv
# - message_sizes.csv
```

### CSV Files (Publication-Ready)

All CSV files are saved to `results/` directory:

- **`performance_metrics.csv`** - Performance measurements (timing, throughput, stddev, CI95)
- **`security_properties.csv`** - Security metrics (completeness, soundness, unlinkability)
- **`scalability_analysis.csv`** - Performance with varying participant counts
- **`message_sizes.csv`** - Cryptographic object sizes

### Raw Data

- **`results/benchmarks/all_benchmarks_raw.txt`** - Raw Go benchmark output
- **`results/benchmarks/benchmark_metadata.txt`** - Benchmark parameters (BENCHTIME, BENCHCOUNT)
- **`results/tests/YYYY-MM-DD_HH-MM-SS/`** - Test results with coverage reports

### If CSV Files Are Missing

If `make all` completed but CSV files are missing, generate them manually:

```bash
# Option 1: Use Makefile target
make results

# Option 2: Run directly
go run -tags generate_results ./scripts/generate-results
```

The CSV generator reads from `results/benchmarks/all_benchmarks_raw.txt` and creates all CSV files in `results/`.

## Reproducing Results

### Exact Parameters

**Publication quality (default):**
- Benchtime: 5 seconds per benchmark
- Runs: 50 samples per benchmark
- Command: `make all` or `make benchmark BENCHTIME=5s BENCHCOUNT=50`
- **Time: ~16 hours** (required for publication-quality statistics)
  - Typical systems: 14-16 hours
  - Fast systems: 12-14 hours
  - Slower systems: 16-18 hours
  - **Note:** This is a long-running process. Ensure your system has sufficient resources and can run uninterrupted.

**Validation mode:**
- Benchtime: 2 seconds per benchmark
- Runs: 5 samples per benchmark
- Command: `make all-validate` or `make benchmark BENCHTIME=2s BENCHCOUNT=5`
- Time: ~1 hour

### Reproducing Exact Results

To reproduce the exact benchmark results published in this repository, follow these steps:

1. **Install prerequisites** (Step 1-2 above):
   ```bash
   # Ensure Go 1.24+ is installed
   go version
   
   # Clone and enter repository
   git clone <repository-url>
   cd UMPC
   
   # Download and verify dependencies
   go mod download
   go mod verify
   
   # Verify system readiness
   make check
   ```

2. **Run publication-quality benchmarks** (~16 hours):
   ```bash
   # This will take approximately 16 hours to complete
   # Ensure your system can run uninterrupted
   make all
   ```
   
   **What this does:**
   - Runs all tests (unit + integration)
   - Executes benchmarks with 5s benchtime, 50 runs per benchmark
   - Generates CSV results automatically
   - Total time: ~16 hours (required for statistical validity)

3. **Verify results were generated:**
   ```bash
   ls results/*.csv
   # Should show 4 CSV files:
   # - performance_metrics.csv
   # - security_properties.csv
   # - scalability_analysis.csv
   # - message_sizes.csv
   ```

4. **If CSV files are missing** (should not happen, but if needed):
   ```bash
   make results
   ```

5. **Check results:**
   - All CSV files include metadata headers with exact parameters used
   - Results are in `results/*.csv`
   - Raw benchmark data is in `results/benchmarks/all_benchmarks_raw.txt`

**Reproducibility Guarantees:**
- All dependencies are pinned in `go.mod` and verified in `go.sum`
- Exact Go version captured in CSV metadata
- Benchmark parameters (5s benchtime, 50 runs) are fixed
- RNG seeds are deterministic for MPC benchmarks (see `docs/benchmark-analysis.md` section 10.6)
- Hardware/OS information captured in CSV metadata for reference

**Expected Results:**
Results should match within statistical variance (confidence intervals). Exact timing may vary slightly based on CPU speed, but relative performance ratios and statistical significance should be consistent.

## Troubleshooting

### CSV Files Not Generated After `make all`

If `make all` completes but CSV files are missing:

1. **Check if raw benchmark data exists:**
   ```bash
   ls results/benchmarks/all_benchmarks_raw.txt
   ```

2. **Generate CSV files manually:**
   ```bash
   make results
   ```

3. **Verify CSV files were created:**
   ```bash
   ls results/*.csv
   ```

### Benchmarks Taking Too Long

If benchmarks are taking longer than expected:

- **Check participant counts:** Benchmarks with 50-100 participants take significantly longer
- **Monitor memory usage:** Large participant counts (50-100) require 16-64GB RAM
- **Use validation mode for testing:** `make all-validate` (~1 hour) to verify everything works

### System Crashes During Benchmarks

If your system crashes or becomes unresponsive:

1. **Reduce participant counts:** Edit `test/benchmark/*.go` to remove 50 and 100 from participant arrays
2. **Use safe mode:** `make all-safe` (limits CPU usage)
3. **Run in batches:** Run benchmarks separately for different participant counts

## Project Structure

```
UMPC/
├── cmd/              # CLI tools
│   ├── issuer/       # Credential issuer (issue, revoke credentials)
│   ├── coordinator/  # MPC coordinator (session management, MPC execution)
│   └── participant/ # Participant client (join sessions, submit inputs)
├── internal/         # Core implementation
│   ├── core/crypto/  # Cryptographic primitives (BLS12-381)
│   ├── identity/     # Credentials, pseudonyms, ZK proofs
│   └── protocol/      # MPC protocol and coordinator
├── test/             # Tests and benchmarks
│   ├── unit/         # Unit tests
│   ├── integration/  # Integration tests
│   └── benchmark/    # Performance benchmarks
├── scripts/          # Build-tagged tools: check-prereqs, run-tests, run-benchmarks, generate-results (see scripts/README.md)
├── examples/        # Example usage scripts
├── docs/             # Documentation
└── results/          # Generated results (CSV files, created at runtime)
```

## Documentation

**Start here:** [`docs/README.md`](docs/README.md) — map of every doc (what to read for which task) and naming conventions.

- **Architecture:** [`docs/architecture.md`](docs/architecture.md) - Security model, threat model, implementation details
- **Benchmark Analysis:** [`docs/benchmark-analysis.md`](docs/benchmark-analysis.md) - Comprehensive performance analysis, methodology, and benchmark results
- **Publication / evaluation checklist:** [`docs/publication-evaluation-plan.md`](docs/publication-evaluation-plan.md) - Privacy, performance, correctness, reproducibility (commands mapped to this repo)

## Dependencies

- `github.com/cloudflare/circl` v1.3.9 - BLS12-381 operations
- `github.com/consensys/gnark` v0.14.0 - Groth16 ZK-SNARK proofs
- `github.com/consensys/gnark-crypto` v0.19.2 - Cryptographic primitives (pairings, hash-to-curve)
- `golang.org/x/crypto` v0.41.0 - Standard crypto primitives

## Security Model and Limitations

### Critical Security Limitations

1. **Two MPC paths:**  
   - **Relay + `ParticipantEngine` (recommended story):** `RelayRouter` does not run MPC math; sum/average/product use additive shares / Beaver triples on participants. Input privacy vs a **semi-honest coordinator** is documented in `docs/threat-model-mpc.md` (not the same as production-grade malicious security).  
   - **Legacy centralized `ProtocolFlow` + `SecureMPCEngine`:** Still present for research; **max/min in standard mode** reconstructs per-participant secrets on the coordinator; **PlaceholderMPCEngine** (`UMPC_ALLOW_INSECURE_MPC=1`) reconstructs everything — **never use for private inputs.**

2. **TLS/HTTPS (optional):** The HTTP transport supports **optional TLS** (`docs/phases-0-and-1.md` §1.3). It is **not** enabled by default (lab setups often use HTTP). For any real network, **enable TLS**. Note: HTTPS terminates at the coordinator; it does **not** hide relay payloads from the coordinator process (see threat model §5.6). End-to-end encryption to participants is **not** implemented.

3. **No Rate Limiting**: The coordinator HTTP server does not implement rate limiting (`docs/threat-model-mpc.md` §5.7).

4. **Malicious adversaries**: The relay protocols are **semi-honest** unless otherwise stated; full malicious security is future work (`docs/phase5-future-work.md`).

### Security Guarantees

- **Unlinkability**: Participants cannot be linked across sessions (identity layer; see `docs/architecture.md`)
- **Credential Privacy**: ZK proofs do not reveal credential secrets
- **Cryptographic Correctness**: Primitives implemented as specified for the stated models
- **MPC input privacy**: **Depends on mode** — relay model guarantees are spelled out in `docs/threat-model-mpc.md`; legacy centralized paths do **not** broadly guarantee input privacy

### Production deployment (out of scope for this project)

**This repository targets research results, not production.** The authors do **not** claim deployment readiness. If you reuse code outside a lab, you need a full security engineering process (audit, hardening, operations) — **not** covered here.

**Minimum awareness** for any experimental deployment: (1) prefer the **relay** path and read `docs/threat-model-mpc.md`; avoid Placeholder/insecure flags. (2) **TLS** for real networks (`docs/phases-0-and-1.md` §1.3). (3) Rate limiting, monitoring, and key management are **not** implemented. (4) Malicious security and E2E relay encryption remain **research** topics (`docs/phase5-future-work.md`).

## Future Work

- **Post-Quantum Security**: The current implementation uses classical BLS12-381 with Pointcheval-Sanders signatures. Future versions will explore lattice-based credential schemes (e.g., ML-DSA / FIPS 204), post-quantum NIZK constructions, and PQ-safe pseudonym derivation to provide long-term security against quantum adversaries.
- **Standardized PQ NIZK**: Integration of NIST-standardized post-quantum non-interactive zero-knowledge constructions as they mature.

## Quick Reference

### Complete Workflow (Step-by-Step)

1. **Install and verify:**
   ```bash
   go mod download
   go mod verify
   make check
   ```

2. **Run full experiment:**
   ```bash
   make all  # Takes ~16 hours, generates publication-quality results
   # IMPORTANT: This requires ~16 hours. Ensure your system can run uninterrupted.
   ```

3. **Verify results:**
   ```bash
   ls results/*.csv  # Should show 4 CSV files
   ```

4. **If CSV files missing:**
   ```bash
   make results  # Generate CSV files from raw benchmarks
   ```

### Expected Output Files

After `make all` completes, you should have:

```
results/
├── benchmarks/
│   ├── all_benchmarks_raw.txt      # Raw benchmark output
│   └── benchmark_metadata.txt       # Parameters used (5s, 50 runs)
├── performance_metrics.csv         # Main performance data
├── security_properties.csv          # Security metrics
├── scalability_analysis.csv        # Participant count scaling
└── message_sizes.csv                # Cryptographic object sizes
```

## Disclaimer

**WARNING**: This is experimental research code. It has NOT been security audited and is NOT suitable for production use. Use at your own risk.

---

**Last Updated:** 2026-03-20
