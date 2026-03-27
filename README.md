# TSIG — Unlinkable Threshold Signing

**Research prototype, not production software.** **TSIG** is **unlinkable admission** (Pointcheval–Sanders credentials, BLS12-381 pseudonyms, pairing-based ZK) plus **FROST threshold signing** (RFC 9591). The coordinator admits signers by verified pseudonyms. Normative scope and **implementation completion criteria** (§12): **`docs/architecture.md`**. Post-quantum modes are **not** implemented.

---

## Prerequisites (Linux)

These instructions assume **64-bit Linux** (e.g. **Ubuntu 22.04 or 24.04 LTS**). Use **bash**; run everything from a normal user with **`sudo`** only where shown.

**Roughly:** 8 GB RAM is enough for tests and lighter benches; large participant counts in benchmarks need more memory and time.

### 1. Base packages (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install -y git make build-essential
```

### 2. Go 1.24 or newer

The default **`golang-go`** package in older Ubuntu releases may be **below 1.24**. Use one of the following.

**Snap (simple):**

```bash
sudo snap install go --classic
go version
```

**Official archive** (replace the filename with a current **linux-amd64** build from [go.dev/dl](https://go.dev/dl/), version **1.24+**):

```bash
cd ~
wget https://go.dev/dl/go1.26.1.linux-amd64.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf go1.26.1.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
source ~/.bashrc
go version
```

### 3. Clone and dependencies

```bash
git clone <URL>
cd <repo-directory>
go mod download
```

Optional: `make deps` — same as `go mod download` and `go mod tidy`.

---

## Workflow — ordered steps

Work from the **repository root** (the directory that contains `go.mod`).

| Command | Purpose |
|--------|---------|
| **`make test`** | Run the full test suite (do this before benchmarks). |
| **`make build`** | Build **`bin/signer`**, **`bin/coordinator`**, **`bin/issuer`**. |
| **`make all-validate`** | Full tests + validation benchmarks + CSVs (~1 hour). |

### 1. Optional: prerequisites check

```bash
make check
```

Prints only to stdout (no `results/` files). Skip if you already verified Go and layout.

### 2. Run tests (before benchmarks)

All **`make test`** output goes to stdout (no `results/`). **Tests should pass** before you trust benchmark numbers. The suite runs **all** cryptographic checks, including **Groth16** for \(\pi_{\text{nonrev}}\) — **nothing is skipped** via environment variables.

| Command | Meaning |
|--------|---------|
| **`make test`** | Unit + integration; full crypto (including Groth16 \(\pi_{\text{nonrev}}\)) |
| **`make test-full`** | Same as **`make test`** |
| **`make test-coverage`** | Coverage for **`./test/...`** (same scope as **`make test`**) |

```bash
make test
```

**Without Make:**

```bash
go run -tags run_tests ./scripts/run-tests
```

Or: `go test ./test/...` (optionally `-v`, `-timeout`, etc.).

**Groth16 (\(\pi_{\text{nonrev}}\)):** The first run may **compile + set up** proving keys under **`~/.cache/tsig/groth16_nonrevocation/`** — on slow disks (e.g. WSL with the repo on **`/mnt/c/...`**) this can take a **long** time; do not interrupt. If a run **hangs** after you killed an earlier test, run `rm -rf ~/.cache/tsig/groth16_nonrevocation` and retry. **`make test`** runs **`go test -p 1`** by default (one package at a time). On a large machine, **`TSIG_GO_TEST_P=8 make test`** runs more packages in parallel.

**`make test` shows `Terminated` right away:** Some **IDE terminals** (e.g. Cursor) send **SIGTERM** to the test process. Run the same suite in **Windows Terminal → Ubuntu (WSL)** or a normal Linux console, or use **`make test-plain`** (plain `go test`, no banner script).

**`Terminated` at `TestNonRevProofClassical`:** That test starts **Groth16** compile + trusted setup (very **high RAM**). **WSL** may default to **~50% of host RAM**; if the **OOM killer** stops `go test`, you may see **`Terminated`**. On **Windows**, create or edit **`%UserProfile%\.wslconfig`** and set e.g. **`[wsl2]`** / **`memory=8GB`**, then **`wsl --shutdown`** and reopen Ubuntu. You should also see **`tsig:`** lines on stderr while setup runs; if there is **no** log and instant **Terminated**, raise WSL memory or run tests on native Linux / clone the repo under **`~/`** (not **`/mnt/c/`**).

### 3. Build binaries

```bash
make build
```

This is the standard way to compile the three binaries. It writes **`bin/signer`**, **`bin/coordinator`**, and **`bin/issuer`**.

Faster build without ZK-SNARK (non-revocation proofs disabled):

```bash
make build-fast
```

### 4. Benchmarks and CSVs

Benchmarks write **`results/benchmarks/all_benchmarks_raw.txt`**. **`make results`** reads that file and writes the CSVs under **`results/`**. This is **not** the same as **`make publication-capture`** (see [Output](#output)).

| Command | Meaning |
|--------|---------|
| **`make all-validate`** | **Full** tests + validation benchmarks + CSVs (~1 hour) — usual “run it properly” path |
| **`make all-fast`** | **Fast** tests + fast benchmarks — quick sanity, noisy timings |
| **`make all`** | **Full** tests + long / publication-style benchmarks (many hours) |

```bash
make all-validate
```

Benchmarks only (after tests already passed):

```bash
make benchmark && make results
```

(`make benchmark` defaults to 5s × 50 runs; override with e.g. `make benchmark BENCHTIME=2s BENCHCOUNT=5`.)

**Without Make** (after `all_benchmarks_raw.txt` exists):

```bash
go run -tags generate_results ./scripts/generate-results
```

### 5. List Make targets

```bash
make help
```

---

## Output

- **`results/benchmarks/all_benchmarks_raw.txt`** — raw benchmark output from **`make benchmark`** (or **`make all-validate`** / **`make all`**). Input to CSV generation.
- **`make results`** — reads that file and writes the **five** CSVs into `results/` (see table below).

**`make publication-capture`** (optional, separate): writes a **checklist-style** `publication_matrix.csv` and step logs under **`results/<timestamp>/`**. Use it only if you want that appendix-style capture; it does **not** replace **`make benchmark`** + **`make results`** for the main performance/size tables.

### Cryptographic / benchmark CSVs (five files)

All are produced by **`go run -tags generate_results ./scripts/generate-results`** (`make results`). They split one raw bench run into views that are easier to plot or paste into a paper.

| File | What it contains |
|------|------------------|
| **`benchmark_results_full.csv`** | **Complete** parse: one row per raw `go test -bench` line (SUCCESS, FAIL, SKIP), **plus** a few **synthetic** security-summary rows (same metrics as `security_properties.csv`). Use when you need nothing omitted; other CSVs are filtered views. |
| **`performance_metrics.csv`** | **Time and throughput** for measured benchmarks with timing data (excludes synthetic security rows). MessageSize sub-benchmarks are **serialization microbenches** (often sub-ms). **`message_sizes.csv`** holds **serialized sizes (bytes)**. |
| **`scalability_analysis.csv`** | Same style of timing stats, but **only benchmarks with a participant count** (e.g. admission scaling). When plotting vs *n*, **group by `Variant`** so different scenarios are not merged. |
| **`message_sizes.csv`** | **Serialized sizes (bytes)** from `BenchmarkMessageSizes` / message-size sub-benchmarks: credentials, proofs, submissions, etc. Not wall-clock performance. |
| **`security_properties.csv`** | **Empirical security-style metrics** (soundness / completeness / unlinkability summaries). **Do not double-count** with the synthetic rows in `benchmark_results_full.csv` — pick one table. Includes notes in-file; interpret as **bounded empirical checks**, not a formal proof. |

**Minimum for many papers:** **`performance_metrics.csv`** + **`message_sizes.csv`**. Add **`scalability_analysis.csv`** if you discuss *n* participants; add **`security_properties.csv`** if you cite those empirical bounds (or rely on the matching rows in the full CSV instead).

**`Sample_Size` column:** values come from the benchmark stats pipeline (iterations and repeats as reported by `go test -bench` / the generator), not a single literal “N runs of the whole suite.” Use them as relative confidence indicators alongside CI columns when present.

---

## Reproducibility

When you report numbers or “works on my machine,” record:

1. **OS** — e.g. **Ubuntu 24.04 LTS, x86_64** (this README targets Linux).  
2. **`git rev-parse HEAD`** — commit hash.  
3. **`go version`** — toolchain (1.24+).  
4. **Command** — e.g. **`make all-validate`** for benchmarks + CSVs; use **`make publication-capture`** only if you need the separate appendix checklist.  
5. **Artifacts** — under `results/` (see `.gitignore` if you need to commit specific logs).

---

## Documentation (`docs/`)

| | |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | TSIG design, security model, **§10.3** distributed FROST + trusted dealer, completion criteria (§12) |
| [`docs/project-working.md`](docs/project-working.md) | How the code is wired (incl. TLS, `/frost/*`, `participate`) |
| [`docs/distributed-frost-plan.md`](docs/distributed-frost-plan.md) | Rollout plan and **status** (phases 1–9 implemented) |
| [`docs/research-roadmap-and-benchmarks.md`](docs/research-roadmap-and-benchmarks.md) | Research direction, paper vs benchmarks, evaluation notes |

---

## Security

Read **`docs/architecture.md`** (especially privacy scope and §12 completion criteria). This is **research** code, not production.

---

## Disclaimer

Experimental research code; not audited for deployment. Use at your own risk.
