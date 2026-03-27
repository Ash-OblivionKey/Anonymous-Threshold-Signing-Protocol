# TSIG — How the project works (in-depth)

## What this project is

This is a **cryptographic systems paper artifact**. The goal is a cryptographic result, not a deployed system.

**In scope:** formal definitions + proofs + concrete construction (PS + pseudonym + ZK + FROST) + implementation to validate correctness + benchmarks showing practicality.

**Out of scope — do not add:** deployment, production hardening, network security, key management infrastructure, operational security, compliance.

The implementation validates the construction. See [`architecture.md`](./architecture.md) for the normative cryptographic spec.

---

This document explains **how the codebase implements TSIG**. Normative scope — **admission + FROST** for a specification-complete system — is in [`architecture.md`](./architecture.md) (**TSIG scope** and **§12** completion criteria). The **revocation / Groth16** path is an **extension**, not required for that core.

---

## Table of contents

1. [What TSIG is](#1-what-tsig-is)
2. [Repository map](#2-repository-map)
3. [Cryptographic foundations](#3-cryptographic-foundations)
4. [Credentials (Layer 1)](#4-credentials-layer-1)
5. [Pseudonyms (Layer 2)](#5-pseudonyms-layer-2)
6. [Zero-knowledge bundle (Layer 3)](#6-zero-knowledge-bundle-layer-3)
7. [Revocation and non-revocation proofs](#7-revocation-and-non-revocation-proofs)
8. [Coordinator, sessions, and admission](#8-coordinator-sessions-and-admission)
9. [Transport, TLS, and HTTP messaging](#9-transport-tls-and-http-messaging)
10. [Environment variables and build tags](#10-environment-variables-and-build-tags)
11. [Binaries (`cmd/`)](#11-binaries-cmd)
12. [Testing strategy](#12-testing-strategy)
13. [Benchmark scenarios](#13-benchmark-scenarios)
14. [Known limitations](#14-known-limitations)
15. [Implementation status](#15-implementation-status)

---

## 1. What TSIG is

```
TSIG = Unlinkable admission layer  +  FROST signing (RFC 9591)
```

1. **Credentials:** Pointcheval–Sanders on **BLS12-381**; issuer proves key-share eligibility under policy.
2. **Admission (each round):** \(pid = k_i \cdot \operatorname{HashToG1}(\text{round\_id})\); ZK binds credential + derivation; coordinator admits by **pseudonym** (see `architecture.md` for security).
3. **Signing:** **FROST** [RFC 9591] only — two-round threshold Schnorr.

---

## 2. Repository map

| Area | Path | Role |
|------|------|------|
| Go module | `go.mod` (`module tsig`) | Import prefix `tsig/...`. |
| BLS12-381, PS, hash-to-curve | `internal/crypto/classical/` | Credential-layer crypto (**circl**). |
| DSTs | `internal/crypto/common/` | Hash / challenge domain separation. |
| Credentials | `internal/identity/credential/` | Issue, serialize, revocation, SMT helpers. |
| Pseudonyms | `internal/identity/pseudonym/` | `DerivePseudonym`. |
| ZK proofs | `internal/identity/zkproof/` | π_cred, π_deriv, π_unique (**required**); π_nonrev = **revocation extension** (Groth16; build tag `no_zk_snark` stubs it). |
| **FROST signing** | `internal/protocol/frost/` | **Target:** RFC 9591 implementation (`doc.go`). |
| Coordinator | `internal/protocol/coordinator/` | Sessions, admission, HTTP handlers. |
| Messages / transport | `internal/protocol/messages/`, `transport/` | Wire types, HTTP; TLS is **deployment** configuration. |
| Facade | `internal/protocol/protocol.go` | Re-exports for `tsig/internal/protocol`. |
| **cmd** | `issuer/`, `coordinator/`, `signer/` | CLI entrypoints. |
| Tests | `test/unit/`, `test/integration/`, `test/benchmark/` | Identity, coordinator, and admission-focused. |

---

## 3. Cryptographic foundations

- **BLS12-381** for credentials and pseudonyms (G1/G2/GT as in code).
- **PS** — `classical/ps.go`.
- **RFC 9380**-style **HashToG1** — `hash.go` / circl.
- **FROST** ciphersuite: **FROST(ristretto255, SHA-512)**, context string `"FROST-RISTRETTO255-SHA512-v1"` per RFC 9591 §6.3. Implemented in `internal/protocol/frost/` using Cloudflare circl’s Ristretto255 group.
- **Two curves in use:** BLS12-381 (credential/pseudonym/ZK layer) and Ristretto255 (FROST signing layer). These are separate domains — see `architecture.md §10.4`.
- All DST values: `internal/crypto/common/dst.go` — see `architecture.md §8.2` for the full table.

---

## 4. Credentials (Layer 1)

Same flow as in `architecture.md` §8.3: `IssueCredential`, `K = k_i \cdot G1`, `m = \text{HashToScalar}(K \| \text{expiry} \| \text{attrs})`, PS signature; revocation tag **only if** using the revocation extension.

---

## 5. Pseudonyms (Layer 2)

`pseudonym.DerivePseudonym`: `H = \operatorname{HashToG1}(\text{round\_id}, \text{DST})`, `pid = k_i \cdot H`.

---

## 6. Zero-knowledge bundle (Layer 3)

| Proof | Location | Role |
|-------|----------|------|
| π_cred | `zkproof/credential.go` | PS + Schnorr-in-GT; order: `VerifyCredProof`. |
| π_deriv | `zkproof/derivation.go` | Same \(k\) for \(pid\) and \(K\). |
| π_unique | `zkproof/uniqueness.go` | Independent challenge (`DST_CHALLENGE_UNIQUE` ≠ `DST_CHALLENGE_DERIV`). |
| π_nonrev | `zkproof/nonrevocation*.go` | **Revocation extension only**; Groth16 path. Build tag `no_zk_snark` stubs it for builds that omit SNARKs. |

**K cross-proof consistency (`VerifyZKProof` Step 4):**

`VerifyZKProof` in `zkproof/types.go` verifies the bundle in five ordered steps:
1. `VerifyCredProof` — PS verify + Schnorr-in-GT
2. `VerifyDerivProof` — DLog equality for pid and K
3. `VerifyUniqueProof` — same statement, independent DST
4. **Key binding** — serialize `KeyCommitment` from all three proofs and compare with `crypto/subtle.ConstantTimeCompare`. All three must be identical. Without this, an adversary can present π_cred for key k₁ and π_deriv for k₂ — both pass individually but represent different identities.
5. `VerifyNonRevProof` — only if `revocationList` is non-empty

---

## 7. Revocation and non-revocation proofs

SMT + Groth16 for \(\pi_{\text{nonrev}}\) when that extension is enabled. **Not** part of minimal TSIG. See `architecture.md §4.5` for the full cryptographic specification; this section covers the implementation details.

### 7.1 Circuit implementation

**File:** `internal/identity/zkproof/nonrevocation_zk.go` (build tag `!no_zk_snark`)

```go
const smtDepth = 256   // depth of the Sparse Merkle Tree
```

The circuit struct:

```go
type nonRevocationCircuitClassical struct {
    KeyCommitment [48]uints.U8  `gnark:",public"`   // K = k·G₁
    EpochSalt     [32]uints.U8  `gnark:",public"`   // anti-replay salt
    MerkleRoot    [32]uints.U8  `gnark:",public"`   // published SMT root
    Siblings      [256][32]uints.U8                 // private: 256 Merkle siblings
}
```

`gnark` compiles this to **13,335,445 R1CS constraints** (reported at compile time as `nbConstraints=13335445`). The cost is dominated by 257 SHA-256 invocations inside the circuit (1 for the revocation tag + 1 per tree level). SHA-256 is not ZK-friendly and costs ~50,000 constraints per call.

### 7.2 Artifact files and key loading

Keys are stored under `TSIG_GROTH16_KEYS_DIR` (default: `~/.cache/tsig/groth16_nonrevocation/`). When tests are run via `make test`, the Makefile sets `TSIG_GROTH16_KEYS_DIR=test/testdata/groth16_nonrevocation` to use pre-generated keys.

| File | Role |
|------|------|
| `r1cs.bin` | Compiled constraint system — loaded by both prover and verifier |
| `pk.bin` | Proving key (~1–2 GB) — used by `groth16.Prove` on the signer side |
| `pk.sha256` | SHA-256 checksum of `pk.bin` — verified by loader before use |
| `vk.bin` | Verifying key (small) — used by `groth16.Verify` on the coordinator side |
| `version.txt` | Artifact version string — must match `groth16ArtifactVersion` in code; bumped when the circuit changes |

Key generation flow (`loadOrInitGroth16KeysInDir`):
1. Try to load from disk (`tryLoadGroth16Keys`) — fast path if artifacts exist.
2. Acquire an exclusive lock file (`.setup.lock`) to serialize concurrent first-run setup.
3. Compile R1CS: `frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &circuit)` — ~4 min.
4. Run trusted setup: `groth16.Setup(ccs)` — **~10–40 min, 30–46 GB RAM peak**.
5. Write artifacts atomically (temp file → rename) with `pk.sha256` checksum.

### 7.3 Generating keys (one-time)

```bash
# From repo root, inside WSL (requires ≥14 GB RAM available to WSL):
go run ./scripts/generate-groth16-testdata
# Writes to: test/testdata/groth16_nonrevocation/
```

This uses `MaterializeGroth16KeysToDir` which calls the same locking path as the runtime, so concurrent callers are safe. Once done, the keys are reused for all subsequent test runs.

### 7.4 Test coverage

The four Groth16 tests live in `test/unit/zkproof/nonrevocation_test.go` (skipped with `-tags no_zk_snark`):

| Test | What it proves | Attack it covers |
|------|---------------|-----------------|
| `TestNonRevProofClassical` | Valid credential with a valid non-membership path → proof accepted and verified | Baseline correctness |
| `TestNonRevProofWrongRoot` | Proof generated for one root, verified against a different root → rejected | Coordinator publishing a tampered root to frame a signer |
| `TestNonRevProofEpochSaltMismatch` | Proof from a previous epoch (different salt) submitted in current epoch → rejected | Replay of an old non-revocation proof after a credential is revoked in a later epoch |
| `TestNonRevProofReplayAttack` | Proof for credential A submitted with credential B's public inputs → rejected | Cross-credential proof substitution |

Two integration tests in `test/integration/revocation_test.go` cover the full admission path:
- `TestAdmissionRejectsRevokedCredential` — revoked credential is rejected at coordinator even with a valid ZK bundle.
- `TestMultipleRevocationScenarios` — mix of revoked and valid credentials; only valid ones are admitted.

### 7.5 Build tags

| Tag | Effect |
|-----|--------|
| *(none)* | Full Groth16 path compiled in; requires gnark dependencies |
| `-tags no_zk_snark` | Stubs out `GenerateNonRevProof` / `VerifyNonRevProof` with errors; fast build, no gnark |

The stub is in `nonrevocation_zk_stub.go` (build tag `no_zk_snark`). All other ZK proofs (π_cred, π_deriv, π_unique) are unaffected by this tag.

---

## 8. Coordinator, sessions, and admission

- **`VerifyAdmissionRequest`** (`coordinator/admission.go`): duplicate checks, then ZK, policy, \(\pi_{\text{nonrev}}\) **if** configured, admit under lock.
- **`ProtocolFlow`** orchestrates admission; **FROST** is the signing target after admission (`architecture.md` §12).

**Distributed FROST signing (after admission):**

Triggered when `admittedCount == threshold` inside `admitParticipant` → calls `PrepareFROSTKeys`. The signing flow is:

```
1. PrepareFROSTKeys(session, t)
      TrustedDealerKeyGen(t, t, rand.Reader) → gpk, shares[0..t-1]
      Encrypt each share → session.FROSTKeyShares[pseudonymKey]
      session.Status = FROSTKeyDist

2. Each signer: POST /frost/key-share  (authenticated by pseudonym)
      Coordinator hands out the signer's share → deleted from map
      When all shares distributed → session.Status = FROSTRound1

3. Each signer locally: frost.Commit(index, keyShare, rand.Reader)
      POST /frost/commitment  {Index, Hiding, Binding}
      When t commitments collected → coordinator builds sorted commitment list
      session.Status = FROSTRound2

4. Each signer: GET /frost/commitment-list?session_id=...  (polls until ready)
      Locally: frost.Sign(msg, keyShare, gpk, nonce, commitmentList) → z_i
      POST /frost/partial-sig  {Index, ZI}

5. When t partial sigs collected → FinalizeDistributedFROSTSigning(session)
      frost.Aggregate + frost.Verify
      session.LastResult = {R, Z, GPK, threshold, admitted}
      session.Status = Completed
```

The result is stored in `session.LastResult` and returned by the `ResultQuery` handler.

Legacy **`MessageTypeInputSubmission`** is **not** used for signing: `ProcessInputSubmission` returns **`ErrInputSubmissionDeprecated`**.

**`RequiredAttributes` comparison:**

`validateAdmissionClaims` calls `credential.DecodePolicyAttrs` to strip the 36-byte policy prefix (`KeyShareIndex | SigningGroupID`) from `req.Attributes` before comparing to `session.RequiredAttributes`, which stores bare application attributes. Legacy credentials without the prefix fall back to raw byte comparison.

---

## 9. Transport, TLS, and HTTP messaging

`transport.Transport`: HTTP handlers for session announcement, pseudonym submission, legacy input (deprecated), FROST endpoints under **`/frost/`** (key-share, commitment, commitment-list, partial-sig), results, relay, errors. TLS: `transport/tls.go`; HTTPS terminates at coordinator.

---

## 10. Environment variables and build tags

| Variable | Meaning |
|----------|---------|
| `TSIG_TLS_*`, `TSIG_TLS_INSECURE_SKIP_VERIFY` | TLS for coordinator HTTP (see `transport/tls.go`). |
| `TSIG_DEBUG_SERIALIZATION` | Extra serialization logs. |
| `TSIG_BENCH_TRACE` | Benchmark debug tracing. |
| `TSIG_GROTH16_KEYS_DIR` | Directory for Groth16 proving/verification keys (non-revocation). |
| `TSIG_GO_TEST_P` | **`go test -p`** value. **Unset → default `1`** in `scripts/run-tests` (stable on WSL). Set e.g. **`8`** to run more test packages in parallel. |

**Build:** `go build -tags no_zk_snark ./...` skips heavy gnark SNARK path.

---

## 11. Binaries (`cmd/`)

- **`cmd/issuer`**: Issuer keys and credential issuance.
- **`cmd/coordinator`**: HTTP coordinator.
- **`cmd/signer`**: Signer client — admission (`join`), **distributed FROST** via **`participate`** (HTTP `/frost/*` on the coordinator); **`get-result`** retrieves the aggregated signature. The **`submit-input`** command is removed (prints a message to use **`participate`**).

---

## 12. Testing strategy

- **Unit:** `test/unit/` — crypto, ZK, credentials, coordinator admission, serialization.
- **Integration:** `test/integration/` — HTTP flows, distribution, revocation.
- **Benchmarks:** `test/benchmark/` — admission vs FROST vs e2e-style costs (see `README.md` / `make benchmark`).

```bash
go test ./... -count=1 -timeout=0
```

---

## 13. Benchmark scenarios

All benchmarks are in `test/benchmark/`. Run with `make benchmark` or `go test -bench=. ./test/benchmark/...`.

### Admission-layer benchmarks (BLS12-381, no FROST)

| Function | File | What it measures |
|----------|------|-----------------|
| `BenchmarkPSKeyGen` | `credential_benchmark_test.go` | PS key pair generation |
| `BenchmarkIssueCredential` | `credential_benchmark_test.go` | Full credential issuance |
| `BenchmarkVerifyCredential` | `credential_benchmark_test.go` | Credential verification |
| `BenchmarkDerivePseudonym` | `pseudonym_benchmark_test.go` | Pseudonym derivation `pid = k·H_round` |
| `BenchmarkGenerateCredProof` | `zkproof_benchmark_test.go` | π_cred proof generation |
| `BenchmarkVerifyCredProof` | `zkproof_benchmark_test.go` | π_cred proof verification |
| `BenchmarkGenerateDerivProof` | `zkproof_benchmark_test.go` | π_deriv proof generation |
| `BenchmarkGenerateUniqueProof` | `zkproof_benchmark_test.go` | π_unique proof generation |

### FROST-layer benchmarks (Ristretto255, isolated from admission)

| Function | File | Parameters | What it measures |
|----------|------|-----------|-----------------|
| `BenchmarkFROSTSigning/t=N_n=N` | `frost_benchmark_test.go` | t ∈ {2,5,10,20} | Full FROST: keygen + Round1 + Round2 + Aggregate + Verify |
| `BenchmarkFROSTKeyGen/t=N_n=N` | `frost_benchmark_test.go` | t ∈ {2,5,10,20} | Trusted-dealer key generation only |
| `BenchmarkFROSTAggregate/t=N_n=N` | `frost_benchmark_test.go` | t ∈ {2,5,10,20} | Aggregate + Verify only (keygen/nonces pre-built in setup) |

### End-to-end benchmarks

| Function | File | Parameters | What it measures |
|----------|------|-----------|-----------------|
| `BenchmarkEndToEndFlowClassical` | `e2e_benchmark_test.go` | — | **Client-side only**: credential issuance + pseudonym derivation + π_cred + π_deriv + π_unique generation. Does NOT include coordinator submission or FROST. |
| `BenchmarkProtocolFlowWithParticipants/Participants_N` | `e2e_benchmark_test.go` | n ∈ {2,5,10,20,50,100} | Admission path only: credential issuance (setup), then per-iteration: fresh session + ZK proof generation × n + `ProcessPseudonymSubmission` × n. Does NOT include FROST. |
| `BenchmarkEndToEndDistributed/t=N` | `frost_benchmark_test.go` | t ∈ {2,5,10,20} | **Full session cost**: credential issuance + pseudonym derivation + ZK proof generation + coordinator admission + FROST keygen + Round 1 + Round 2 + Aggregate + Verify. Use this to claim "admission overhead over plain FROST" by comparing with `BenchmarkFROSTSigning/t=N_n=N`. |

### Important benchmark design notes

- **Session per iteration:** `BenchmarkProtocolFlowWithParticipants` creates a fresh `session_id` and `NewProtocolFlow` per `b.N` iteration so every admission goes through full ZK verification. A shared session would hit the cheap duplicate-pseudonym rejection path after the first iteration.
- **Credentials issued once:** In `BenchmarkProtocolFlowWithParticipants`, credentials are issued once in setup (outside `b.N`) since they are session-independent. Only the session and pseudonym derivation are inside the loop.
- **FROST benchmarks are isolated:** The FROST benchmarks (`frost_benchmark_test.go`) do not involve PS credentials or pseudonyms. They measure the pure FROST cryptographic cost for comparison against admission overhead.
- **`BenchmarkEndToEndDistributed`** covers the full admission → distributed FROST path in one function (t ∈ {2,5,10,20}). Compare against `BenchmarkFROSTSigning/t=N_n=N` to isolate admission overhead.

## 14. Known limitations

- Not audited for production.
- **Groth16** in-process setup (research).
- Coordinator sees **TLS** plaintext at app layer unless E2E added.
- **FROST layer:** coordinator still sees **signing indices/partials** during signing ([RFC 9591]); admission pseudonyms are a **separate** guarantee (`architecture.md` §11).

---

## 15. Implementation status

| Item | Status |
|------|--------|
| Admission (PS + pseudonym + ZK) | **Implemented** |
| FROST RFC 9591 in `internal/protocol/frost` | **Implemented** — signing primitives plus **distributed** Round 1/2 on signers; coordinator = trusted-dealer keygen + relay + aggregate (`PrepareFROSTKeys`, `/frost/*`, `FinalizeDistributedFROSTSigning`). |
| Coordinator path after admission | **Wired** — see **`distributed-frost-plan.md`** and **`research-roadmap-and-benchmarks.md`**. **`SigningGroupID` ↔ session FROST key** binding is **implemented** (`PrepareFROSTKeys`, `KeyShareResponse`, signer verify). **DKG** / long-lived keys remain out of scope. |

See **`architecture.md` §12** for the **mandatory** reference-implementation checklist (Groth16 / \(\pi_{\text{nonrev}}\) is **not** on that list). **DKG** (replacing trusted-dealer keygen) and **long-lived** keys across sessions are **not** the current artifact model.

---

## See also

- [`architecture.md`](./architecture.md) — normative TSIG scope, security model, completion criteria (§12).
- [`README.md`](./README.md) — doc index.

---

*This file describes **how the repo works today**; TSIG **definition** is fixed in `architecture.md`.*
