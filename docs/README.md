# Documentation map (read this first)

**Project stance:** **Research and publication of cryptographic results only** — not a production system. Documentation supports **reproducible experiments** and **clear assumptions** for venues such as crypto / security / systems conferences. See root [`README.md`](../README.md) for the same scope statement.

**Naming:** Standalone Markdown files under `docs/` use **kebab-case** (e.g. `threat-model-mpc.md`, `publication-evaluation-plan.md`). Code references in comments use paths relative to the repo root (`docs/…`).

There are **12 Markdown files** under `docs/` (including `diagrams/`) plus root **`README.md`**. Legacy filenames `PHASE0_DECISIONS.md`, `PHASE1_SUPPLEMENT.md`, and `TLS.md` are **merged** into [`phases-0-and-1.md`](./phases-0-and-1.md). Roles overlap **by design** (architecture vs threat model vs roadmap); use this table to pick **one** entry point for your task.

| I want to… | Read |
|------------|------|
| Install, run, repo layout | [`../README.md`](../README.md) |
| **End-to-end: how the code works (implementation map)** | [`project-working.md`](./project-working.md) |
| **System design + identity crypto** | [`architecture.md`](./architecture.md) |
| **MPC privacy: what holds / what doesn’t** | [`threat-model-mpc.md`](./threat-model-mpc.md) |
| **Phases 0–5 status & checklists** | [`mpc-coordinator-privacy-roadmap.md`](./mpc-coordinator-privacy-roadmap.md) |
| **Paper / evaluation: tests, benches, repro** | [`publication-evaluation-plan.md`](./publication-evaluation-plan.md) |
| **1-page reviewer summary** | [`reviewer-one-pager-mpc.md`](./reviewer-one-pager-mpc.md) |
| Phase 0–1 decisions + TLS (HTTPS) | [`phases-0-and-1.md`](./phases-0-and-1.md) |
| Phase 5 backlog (OT, malicious, PQ) | [`phase5-future-work.md`](./phase5-future-work.md) |
| Relay sequence diagram (figure) | [`diagrams/relay-topology.md`](./diagrams/relay-topology.md) |
| Test vectors / transcript details | [`test-vectors.md`](./test-vectors.md) |
| Large benchmark **report** (numbers snapshot) | [`benchmark-analysis.md`](./benchmark-analysis.md) |

---

## What is “done” vs “ongoing” (plain)

| Area | Status |
|------|--------|
| **Identity** (credentials, pseudonyms, ZK admission) | **Done** — described in `architecture.md` |
| **Relay MPC** sum / average / product + tests + threat model | **Done** for **Phases 0–4** roadmap — see `mpc-coordinator-privacy-roadmap.md` master table |
| **Optional TLS** (participant ↔ coordinator HTTP) | **Done** — `phases-0-and-1.md` §1.3 |
| **OT / Gilboa / IKNP** (Beaver without dealer) | **Implemented in code**; **not** required for “core relay + dealer” story — `phase5-future-work.md` |
| **Production / malicious security / E2E encryption** | **Not done** — future work |

---

## Reduce confusion — what to keep / remove

### Keep (do not delete)

All **`.md` files listed above** serve a distinct role. None are true duplicates of each other.

### Optional cleanup (not required)

| Item | Suggestion |
|------|------------|
| **`benchmark-analysis.md`** | **Keep**, but treat as a **dated performance report** (long). Fresh numbers for papers → run benches per `publication-evaluation-plan.md`. |

---

## Mental model (one sentence each)

- **`architecture.md`** — *how the system is built.*  
- **`threat-model-mpc.md`** — *what privacy means for MPC in this repo.*  
- **`mpc-coordinator-privacy-roadmap.md`** — *what we planned and what we checked off.*  
- **`publication-evaluation-plan.md`** — *what to run and cite for publication.*

If two docs disagree, **`threat-model-mpc.md`** + **`architecture.md`** win for security claims; update others to match.

---

## About `go test ./...` and the `?` line

Packages with **no `*_test.go` files** (many `cmd/` and `internal/` dirs) print **`?   pkg [no test files]`**. That is **normal Go behavior**, not a failure — those packages are still built when imported by tests elsewhere.

- **You cannot turn off `?`** without adding tests or filtering the package list (there is no `go test -hide-empty` flag).
- To run **only** trees that contain real tests (typical output: only `ok` / `FAIL`, no `?`):

```bash
go test ./test/... ./internal/protocol/transport -count=1 -timeout=0
```

(`transport` is the main `internal/` package with its own `*_test.go` files; everything else under `internal/` is covered via `test/unit` imports.)
