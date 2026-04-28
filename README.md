# TSIG — Unlinkable Threshold Signing

Research prototype. TSIG combines unlinkable admission (Pointcheval–Sanders credentials, BLS12-381 pseudonyms, pairing-based ZK) with FROST threshold signing (RFC 9591). Not production software.
---

Prerequisites (Ubuntu)

Requires: 64-bit Ubuntu 22.04 or 24.04 LTS, 64 GB RAM recommended (observed peak during `make all` is ~40-44 GB).

```bash
sudo apt update
sudo apt install -y git make build-essential
```

Go 1.24+:

```bash
sudo snap install go --classic
go version
```

Clone and download dependencies:

```bash
git clone <URL>
cd <repo-directory>
go mod download
```

---

Running (in order)

1. Run tests

```bash
make test
```

All tests must pass before running benchmarks. The first run compiles Groth16 proving keys — this takes several minutes, do not interrupt.

2. Run race detector (separately)

Run this as a separate command after `make test` completes. Do not chain both commands on one line.

```bash
TSIG_GROTH16_KEYS_DIR=test/testdata/groth16_nonrevocation go test ./... -race -count=1 -timeout 0 -p 1
```

Notes:
- `-timeout 0` prevents false failures on long Groth16-heavy tests.
- `-p 1` keeps memory/CPU usage stable during race runs.

3. Publication results

```bash
make all
```

Runs tests + benchmarks (5s × 50 runs) + generates CSVs. Takes ~7 hours. Run overnight.

Results land in `results/*.csv`.

---

Output CSVs

| File | Contents |
|------|----------|
| `performance_metrics.csv` | Timing and throughput per operation |
| `message_sizes.csv` | Serialized sizes in bytes |
| `scalability_analysis.csv` | Timing vs participant count |
| `security_properties.csv` | Empirical soundness/completeness metrics |
| `benchmark_results_full.csv` | Complete raw parse (everything) |

Minimum for a paper: `performance_metrics.csv` + `message_sizes.csv`.

---

Other useful commands

| Command | Purpose |
|---------|---------|
| `make test` | Full test suite |
| `TSIG_GROTH16_KEYS_DIR=test/testdata/groth16_nonrevocation go test ./... -race -count=1 -timeout 0 -p 1` | Full race detector run (long-running-safe) |
| `make all` | Tests + publication benchmarks + CSVs (~7 hours) |
| `make all-validate` | Tests + validation benchmarks + CSVs (~1 hour, fewer runs) |
| `make build` | Build `bin/signer`, `bin/coordinator`, `bin/issuer` |
| `make help` | List all targets |

---

Reproducibility

Record these when reporting results:

1. `git rev-parse HEAD` — commit hash
2. `go version` — toolchain
3. OS — Ubuntu version
4. Command used — e.g. `make all`

---

Documentation

| File | Contents |
|------|----------|
| [`docs/architecture.md`](docs/architecture.md) | Design, security model, completion criteria (§12) |

---

*Experimental research code — not audited for deployment.*
