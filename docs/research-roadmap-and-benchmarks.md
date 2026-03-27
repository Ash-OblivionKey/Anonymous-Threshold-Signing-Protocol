# TSIG — Research roadmap, evaluation, and benchmark notes

This document consolidates internal discussion: how the **research prototype** relates to **paper claims**, **benchmarks**, and **next steps**. It is not a normative cryptographic specification (see [`architecture.md`](./architecture.md)).

**Last updated:** 2026-03-27

---

## 1. What the codebase is (baseline)

- **TSIG** is a **cryptographic systems research artifact**: PS credentials (BLS12-381), pseudonyms, Fiat–Shamir ZK proofs (\(\pi_{\text{cred}}, \pi_{\text{deriv}}, \pi_{\text{unique}}\)), optional revocation extension (\(\pi_{\text{nonrev}}\), Groth16), and **FROST** (RFC 9591) in `internal/protocol/frost`.
- **Not** production software; deployment hardening is out of scope per [`architecture.md`](./architecture.md).
- **Implementation model:** **Trusted-dealer key generation** on the coordinator (`PrepareFROSTKeys`); **signers** run FROST Round 1 and Round 2 locally (`cmd/signer -command participate`, HTTP `/frost/*`); the coordinator **aggregates** (`FinalizeDistributedFROSTSigning`). This matches the **distributed signing** description in [`architecture.md`](./architecture.md) §10.2–§10.3, except key material is still dealer-generated per session (no DKG, no long-lived shares) — see [`distributed-frost-plan.md`](./distributed-frost-plan.md).

---

## 2. Audit summary (logical / crypto / code hygiene)

**Strengths**

- Domain separation (DSTs), `crypto/rand` for cryptographic randomness (no `math/rand` in core paths).
- FROST implementation aligned with RFC 9591 ciphersuite direction; tests pass.
- README documents benchmark outputs, synthetic CSV rows, and reproducibility hints (`git rev-parse HEAD`, `go version`).

**Gaps / risks to track**

- **§12 vs code:** Item 3 (**`SigningGroupID` / policy ↔ session FROST material**) is **implemented** in the reference code (`PrepareFROSTKeys`, `KeyShareResponse.SigningGroupID`, signer-side check). Remaining honest gap: **DKG** / long-lived keys (not claimed).
- **Trusted-dealer keys** and **session-scoped** GPK must be described honestly wherever “threshold signing” or “distributed” appears.
- **Benchmarks** that look like “security metrics” (e.g. entropy-style summaries) support **heuristic / empirical** views only—not replacements for proofs.

**Code hygiene (addressed in development):** Prefer checking `crypto/rand` errors, `ScalarToBytes` returning `([]byte, error)`, integration tests checking `NewSession` errors, and aligning serialization with error handling where relevant.

---

## 3. “Complete” for a research prototype vs §12

**For a minimal research prototype**, “complete” usually means:

- Core stack runs: issuance → admission → signing path as implemented.
- Tests and benchmarks run; results can be reproduced with a **documented** command and environment.
- **Documentation matches the code** (no stale claims about unwired FROST or signer paths).

**Strict reading of [`architecture.md`](./architecture.md) §12** additionally asks for:

1. FROST in `internal/protocol/frost` — **met** (implementation exists).
2. Wiring **signers** into **FROST Round 1 and Round 2** — **met** for the reference flow (`participate` + `/frost/*`); **DKG** and long-lived keys remain out of scope.
3. Explicit **SigningGroupID / policy ↔ session FROST key material** — **met** in the reference implementation (see **`architecture.md`** §12 item 3).
4. Tests — admission-only, FROST-only, e2e — **largely met**; interpret e2e under the **actual** deployment model.

**Revocation / Groth16** is **optional** for minimal TSIG per §12.

---

## 4. Demos, samples, and “real” cryptographic results

**Security properties** (unlinkability, unforgeability, etc.) are established by **definitions + theorems + proofs** under stated assumptions. The implementation **instantiates** the construction and supports **cost** and **correctness-of-implementation** claims—it does **not** substitute for a security proof.

**Benchmarks** are appropriate for:

- **Performance:** latency, throughput, allocation trends, scaling with \(n\).
- **Sizes:** serialized credential, proofs, messages.
- **Sanity checks:** e.g. invalid proofs rejected (word carefully: “consistent with” soundness, not “we proved soundness empirically”).

**Benchmarks are not** sufficient for:

- Proving unlinkability or full threshold security.
- Replacing a formal security analysis.

---

## 5. Why demos / sample runs feel weak for paper evaluation

- **Too few iterations or too short** (`BENCHTIME` / `BENCHCOUNT`) → noisy timings.
- **Mismatch** between demo path and paper’s **threat model** (e.g. **trusted-dealer keygen** vs **DKG**, or **session-scoped** keys vs **long-lived** shares).
- **Synthetic or summary rows** in CSV pipelines—must not be double-counted or misread as cryptographic proofs.
- **Environment:** thermal throttling, background load, different `GOMAXPROCS` or machines → numbers not comparable across runs.

---

## 6. Making evaluation “real” for a paper (experimental track)

**Goal:** Measured, reproducible **performance** and **size** claims that match the **artifact**.

| Action | Purpose |
|--------|---------|
| Freeze one **benchmark protocol** (command, commit, Go version, machine class, `BENCHTIME`/`BENCHCOUNT`) | Reproducibility |
| Report **variance** (std dev, CV, CI) where the pipeline provides it | Statistical honesty |
| Keep **raw** benchmark logs + derived CSVs next to the paper | Traceability |
| Define **2–3 benchmark scenarios** (e.g. admission-only, FROST path as coded, e2e session) with explicit \(n\) | Clarity |
| Compare **baselines** (e.g. FROST-only vs admission + FROST) under the **same** harness | Fair “overhead” claims |
| Align every sentence in the evaluation section with **what was actually measured** | No overclaiming |

### 6.1 Concrete benchmark functions and parameters

The three distinct measurement layers each have dedicated benchmark functions:

**Layer 1 — Admission overhead (BLS12-381 only, no FROST):**
- `BenchmarkIssueCredential`, `BenchmarkVerifyCredential` — credential issuance/verification cost
- `BenchmarkDerivePseudonym` — `pid = k·HashToG1(round_id)` cost
- `BenchmarkGenerateCredProof`, `BenchmarkVerifyCredProof` — π_cred cost
- `BenchmarkGenerateDerivProof`, `BenchmarkGenerateUniqueProof` — π_deriv / π_unique cost
- `BenchmarkProtocolFlowWithParticipants/Participants_N` for **n ∈ {2, 5, 10, 20, 50, 100}** — full admission path per session (fresh session+pseudonyms+ZK proofs+coordinator verification × n participants)

**Layer 2 — FROST signing overhead (Ristretto255, no admission):**
- `BenchmarkFROSTSigning/t=N_n=N` for **t ∈ {2, 5, 10, 20}** — full protocol: keygen + Round1 + Round2 + Aggregate + Verify
- `BenchmarkFROSTKeyGen/t=N_n=N` for **t ∈ {2, 5, 10, 20}** — trusted-dealer keygen in isolation
- `BenchmarkFROSTAggregate/t=N_n=N` for **t ∈ {2, 5, 10, 20}** — Aggregate + Verify in isolation

**Layer 3 — Client-side E2E (no coordinator, no FROST):**
- `BenchmarkEndToEndFlowClassical` — per-user cost: credential issuance + pseudonym derivation + three proof generations. Measures what a signer pays per round, excluding network and coordinator.

**To claim “admission overhead over plain FROST”:**
Use `BenchmarkEndToEndDistributed/t=N` (full session: admission + distributed FROST, t ∈ {2,5,10,20}) against `BenchmarkFROSTSigning/t=N_n=N` (FROST-only baseline) for matching t. The difference isolates the admission cost. Alternatively, add `BenchmarkProtocolFlowWithParticipants/Participants_N` and `BenchmarkFROSTSigning/t=N_n=N` for matching N (layered approach).

**`BenchmarkEndToEndDistributed`** covers the full admission → distributed FROST path in a single function, enabling direct “combined session cost” measurement.

### 6.2 Benchmark execution commands

```bash
# Full statistical benchmark (5s × 50 runs — use for paper numbers):
make benchmark && make results

# Validation benchmark (2s × 5 runs — quick sanity check):
make benchmark-validate

# FROST benchmarks only:
go test -bench=BenchmarkFROST -benchtime=5s -count=10 ./test/benchmark/...

# Admission scaling only:
go test -bench=BenchmarkProtocolFlow -benchtime=5s -count=10 ./test/benchmark/...
```

Raw output goes to `results/benchmarks/all_benchmarks_raw.txt`; `make results` produces the five CSVs.

---

## 7. What it would take beyond the current prototype (larger efforts)

| Track | Outcome | Effort |
|--------|---------|--------|
| **Paper theory** | Formal games, theorems, proofs for the claims you care about | Research time (math) |
| **DKG (replace trusted dealer)** | Distributed key generation so no single party (coordinator) holds all secrets at keygen; long-lived key shares across sessions | Large engineering + security review |

**Note:** **`SigningGroupID` ↔ session FROST material** is implemented in the reference codebase (see **`architecture.md`** §12 item 3); it is not a remaining “beyond prototype” task.

---

## 8. Recommended direction now (short term)

**North star for the next phase:** A **coherent paper story** + **defensible evaluation** with the implemented distributed signing model.

1. **Writing / scope:** Document the current model explicitly — trusted-dealer keygen, signer-side R1/R2, coordinator aggregation, **`SigningGroupID` checked against session FROST material**. State **DKG** / long-lived keys as deferred if not in scope.
2. **Evaluation:** One **frozen** benchmark campaign for the paper + appendix with reproducibility metadata. Use `BenchmarkEndToEndDistributed` for the combined cost claim.
3. **Theory:** Put **security results** in **proofs** in the paper; use benchmarks only for **cost** and **sanity checks**.
4. **Defer DKG / long-lived key shares** unless the research goal is explicitly widened.

---

## 9. Related documents

| Document | Role |
|----------|------|
| [`architecture.md`](./architecture.md) | Normative TSIG scope, security model, §12 completion criteria |
| [`project-working.md`](./project-working.md) | How the repo is wired |
| [`README.md`](../README.md) | Quick start, benchmarks, CSVs, reproducibility |

---

*This file is a working note for the research team; it does not change the cryptographic specification in `architecture.md`.*
