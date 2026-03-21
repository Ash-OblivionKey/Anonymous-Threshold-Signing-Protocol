# Scripts

## Used by `Makefile`

These are **build-tagged** so they do not conflict with each other (`go test ./...` is clean). The Makefile runs each tool as a **package path** (directory with `main.go`):

| Build tag | Directory | Purpose |
|-----------|-----------|---------|
| `check_prereqs` | [`check-prereqs/`](./check-prereqs/) | `make check` — Go version, env checks |
| `run_tests` | [`run-tests/`](./run-tests/) | `make test` — unit + integration tests, JSON under `results/` (default **no** `go test` time limit: `-timeout 0`; optional 2nd arg e.g. `120s` to cap) |
| `run_benchmarks` | [`run-benchmarks/`](./run-benchmarks/) | `make benchmark` — `go test -bench`, saves raw output |
| `generate_results` | [`generate-results/`](./generate-results/) | `make results` — benchmark output → CSV in `results/` |

Example (same as Makefile): `go run -tags run_tests ./scripts/run-tests results/tests`

**Publication-style evaluation** (tests/benches to cite in a paper) is documented in **`docs/publication-evaluation-plan.md`**; you do not have to run the full `make all` pipeline.

## Standalone tools (subdirectories)

| Directory | Purpose |
|-----------|---------|
| [`generate-pseudonym-vectors/`](./generate-pseudonym-vectors/) | Regenerates reference hex for `docs/test-vectors.md` — `go run ./scripts/generate-pseudonym-vectors` |

## Removed (were optional / redundant)

- **`proof_size_check/`** — ad-hoc ZK bundle size printer; not part of CI or docs.
- **`gen_dev_tls/`** — dev TLS cert helper; use **OpenSSL** (see `docs/phases-0-and-1.md` §1.3) or your own PKI for HTTPS.
