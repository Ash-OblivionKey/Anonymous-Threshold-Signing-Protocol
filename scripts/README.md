# Scripts

Build-tagged `main` packages used by **`Makefile`** targets. They stay out of `go test ./...` unless you pass the matching `-tags` flag.

## Makefile targets

| Target | Build tag | Directory | What it does |
|--------|-----------|-----------|----------------|
| `make check` | `check_prereqs` | [`check-prereqs/`](./check-prereqs/) | Go version, modules, test layout; **prints only** (no `results/` output) |
| `make test` | `run_tests` | [`run-tests/`](./run-tests/) | Full unit + integration suite. Defaults to **`go test -p 1`**; set **`TSIG_GO_TEST_P`** to raise parallelism. Optional timeout: `go run -tags run_tests ./scripts/run-tests 120s`. |
| `make test-full` | — | — | Alias for **`make test`**. |
| `make benchmark` | `run_benchmarks` | [`run-benchmarks/`](./run-benchmarks/) | `go test -bench` over `test/benchmark`; raw output for `make results` |
| `make results` | `generate_results` | [`generate-results/`](./generate-results/) | Parses latest raw benchmark output → CSVs under `results/` |
| `make publication-capture` | `capture_publication_run` | [`capture-publication-run/`](./capture-publication-run/) | Runs a fixed checklist (admission, benches, integration smoke); logs + `publication_matrix.csv` under `results/<timestamp>/` |

Examples:

```text
go run -tags run_tests ./scripts/run-tests
go run -tags run_tests ./scripts/run-tests 120s
```

## Standalone tools

| Directory | Purpose |
|-----------|---------|
| [`generate-pseudonym-vectors/`](./generate-pseudonym-vectors/) | Prints reference hex for pseudonym derivation tests (`go run ./scripts/generate-pseudonym-vectors`) |

## Design notes

- **TSIG scope**: tests cover **identity / admission / coordinator plumbing**. Integration categories in `run-tests` are **Distribution**, **Handlers**, and **Revocation** only.
