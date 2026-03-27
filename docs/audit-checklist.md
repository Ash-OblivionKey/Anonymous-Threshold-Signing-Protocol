# TSIG Implementation Audit Checklist

**Purpose:** Systematic one-by-one audit of the implementation against the spec in `architecture.md`.
**How to use:** Work top to bottom. One area at a time. Mark each item ✅ PASS / ❌ FAIL / ⚠️ PARTIAL.

---

## Area 1 — Credential Structure

Does the `Credential` struct match what `architecture.md §8.3` specifies?

| # | Check | File | Status |
|---|-------|------|--------|
| 1.1 | `SecretKey [32]byte` present | `credential/types.go:37` | ✅ |
| 1.2 | `KeyCommitment *G1` present | `credential/types.go:40` | ✅ |
| 1.3 | `Attributes []byte` present | `credential/types.go:43` | ✅ |
| 1.4 | `MessageHash [32]byte` present | `credential/types.go:45` | ✅ |
| 1.5 | `Signature PSSignature` present | `credential/types.go:48` | ✅ |
| 1.6 | `ExpiryTime int64` present | `credential/types.go:55` | ✅ |
| 1.7 | `CredentialID [32]byte` present | `credential/types.go:59` | ✅ |
| 1.8 | **`KeyShareIndex uint32` present** | `credential/types.go` | ✅ Added |
| 1.9 | **`SigningGroupID [32]byte` present** | `credential/types.go` | ✅ Added |
| 1.10 | Policy prefix encoded into `attrs`: `KeyShareIndex (4 B BE) \| SigningGroupID (32 B) \| appAttrs` via `EncodePolicyAttrs`; bound in `m` | `credential/message_hash.go`, `credential/credential.go` | ✅ Implemented |

**Area 1 complete.** `IssueCredential` now takes `keyShareIndex uint32, signingGroupID [32]byte`; both fields are stored in `Credential`/`EncryptedCredential` and encoded into the PS-signed message `m` via the attrs prefix. `VerifyCredential` checks consistency. All 38 existing call sites updated to `0, [32]byte{}`. Build clean, tests pass.

---

## Area 2 — ZK Proof Generation

### 2a — π_cred (`zkproof/credential.go`)

| # | Check | Status |
|---|-------|--------|
| 2.1 | `G1IsIdentity(Sigma1')` checked at `VerifyCredProof:176` | ✅ |
| 2.2 | `RandomizePSSignature` generates fresh `t` each call | ✅ |
| 2.3 | `m` uses `cred.Attributes` (full encoded blob, includes policy prefix after Area 1). Prover and verifier both call `BuildCredentialMessageInput` with the same blob | ✅ |
| 2.4 | Schnorr-in-GT: `A = e(σ1', u·Y)`, `s = u + c·m`; verifier: `e(σ1', s·Y) == A · V^c` | ✅ |
| 2.5 | `sessionID` bound via `appendSessionIDCanonical` in `generateCredChallenge` | ✅ |
| 2.6 | `KeyCommitment = k·G1` set in proof, recomputed from `SecretKey` | ✅ |

### 2b — π_deriv (`zkproof/derivation.go`)

| # | Check | Status |
|---|-------|--------|
| 2.7 | Verifier recomputes `H_sid = HashToG1(sessionID, DST_TSIG_PSEUDONYM)` independently — not from prover. `DerivePseudonym` uses same DST | ✅ |
| 2.8 | `response = u + c·k`; checks both `pid = k·H_sid` and `K = k·G1` with same `k` | ✅ |
| 2.9 | `GenerateChallengeWithKeyCommitment` binds `pid`, `commitmentPid`, `commitmentKey`, `K`, `sessionID` | ✅ |

### 2c — π_unique (`zkproof/uniqueness.go`)

| # | Check | Status |
|---|-------|--------|
| 2.10 | `DST_CHALLENGE_UNIQUE` ≠ `DST_CHALLENGE_DERIV` — completely distinct strings | ✅ |
| 2.11 | Identical algebra to π_deriv; difference is DST only; documented in comments | ✅ |

### 2d — π_nonrev (`zkproof/nonrevocation_zk.go`, optional extension)

| # | Check | Status |
|---|-------|--------|
| 2.12–2.14 | Skipped — optional Groth16 extension; not required for minimal TSIG | — |

**K cross-proof consistency:** `VerifyZKProof` enforces all three `KeyCommitment` fields are identical via `subtle.ConstantTimeCompare` — ✅

**Area 2 complete. No code changes needed.**

---

## Area 3 — Coordinator Admission Verification

Does `VerifyAdmissionRequest` in `admission.go` implement the algorithm from `architecture.md §3.1` in the correct order?

| # | Check | File | Status |
|---|-------|------|--------|
| 3.1 | Round/session ID match checked first | `admission.go:25` | ✅ |
| 3.2 | **Duplicate `pid` check before ZK verification** (not after) | `admission.go:36` | ✅ |
| 3.3 | Capacity / full / closed / deadline checks before ZK | `admission.go:36` | ✅ |
| 3.4 | `VerifyCredProof` called — PS verify first, then Schnorr-in-GT | `admission.go:42` → `zkproof.VerifyZKProof` | ✅ |
| 3.5 | **`K` consistency check** — same `K` across `CredProof`, `DerivProof`, `UniqueProof` | `zkproof/types.go` (Area 2) | ✅ |
| 3.6 | `VerifyDerivProof` called — verifier recomputes `H_round` from `round_id` | `zkproof/types.go` (Area 2) | ✅ |
| 3.7 | `VerifyUniqueProof` called | `zkproof/types.go` (Area 2) | ✅ |
| 3.8 | Expiry check (credential not expired) | `admission.go:50` `validateAdmissionClaims` | ✅ |
| 3.9 | Attribute policy check | `admission.go:150` | ✅ Fixed — `validateAdmissionClaims` now calls `credential.DecodePolicyAttrs` to strip the 36-byte policy prefix before comparing to `session.RequiredAttributes` (which stores bare app attrs). Legacy credentials without the prefix fall back to raw byte comparison. |
| 3.10 | `π_nonrev` verified if revocation list non-empty | `admission.go:136` passes `session.RevocationList` to `VerifyZKProof` | ✅ |
| 3.11 | `pid` inserted under lock after all checks pass | `session.go:110` `addParticipant` — write-lock + TOCTOU re-check | ✅ |

**Area 3 complete. All 11 items ✅.**

---

## Area 4 — FROST Integration

### 4a — Distributed signing path (what the code does)

| # | Check | File | Status |
|---|-------|------|--------|
| 4.1 | Trusted-dealer keygen — `PrepareFROSTKeys` → `TrustedDealerKeyGen(t, n)` | `protocol_flow.go` (`PrepareFROSTKeys`) | ✅ |
| 4.2 | **Signers** generate Round 1 nonces — `frost.Commit` in `cmd/signer` `participate` | `cmd/signer/main.go`, `POST /frost/commitment` | ✅ |
| 4.3 | **Signers** compute Round 2 partials — `frost.Sign` in `participate` | `POST /frost/partial-sig` | ✅ |
| 4.4 | Coordinator `Aggregate` + `Verify` after collecting t partials | `FinalizeDistributedFROSTSigning` in `protocol_flow.go` | ✅ |
| 4.5 | **Message signed = `s.SessionID`** (via `FROSTMessageToSign`) — caveat in `architecture.md` §10.3 | `PrepareFROSTKeys` | ✅ |
| 4.6 | Result stored as JSON `{R, Z, GPK, threshold, admitted}` | `FinalizeDistributedFROSTSigning` | ✅ |
| 4.13 | **RFC 9591 §6.3 cryptographic wiring correct throughout** — h1/h2/h3/h4/h5 DSTs, binding factors, group commitment, challenge, partial sig equation, aggregator partial-sig validation, final Schnorr verify, Lagrange coefficients, commitment list sorted before encoding | `frost/internal.go`, `frost/round2.go`, `frost/aggregate.go` | ✅ |

### 4b — Remaining gaps vs ideal deployment

| # | Check | Status |
|---|-------|--------|
| 4.7–4.10 | Distributed R1/R2 on signers, commitment relay, partials to coordinator | ✅ **Implemented** (`participate`, `/frost/*`) |
| 4.11 | **`SigningGroupID` / credential policy bound to FROST GPK** — `PrepareFROSTKeys` verifies all t signers share the same `SigningGroupID`; stored in `session.FROSTSigningGroupID`; delivered in `KeyShareResponse.SigningGroupID`; signer verifies before Round 1 | ✅ |
| 4.12 | **DKG / long-lived key shares** — still trusted-dealer, session-scoped keys | ❌ (deferred; documented in §12) |

**Area 4 complete.** Items 4.1–4.11, 4.13 ✅. Item 4.12 (DKG) deferred; see `architecture.md` §12. **Legacy** coordinator-only execution (`executeFROST`) **removed** — `ProcessInputSubmission` returns **`ErrInputSubmissionDeprecated`**.

---

## Area 5 — End-to-End Protocol Flow (cmd/ binaries)

| # | Check | File | Status |
|---|-------|------|--------|
| 5.1 | `cmd/signer join` generates pseudonym + all three proofs + submits | `cmd/signer/main.go:91` | ✅ |
| 5.2 | `cmd/signer participate` runs distributed FROST (`/frost/*`) after `join` | `cmd/signer/main.go` (`participateFROST`) | ✅ |
| 5.3 | `cmd/signer get-result` retrieves aggregated result — nil response guarded | `cmd/signer/main.go` (`getResult`) | ✅ |
| 5.4 | `cmd/coordinator` HTTP server handles all message types | `coordinator/message_handlers.go:421` `RegisterAllHandlers` | ✅ — registers CredentialRequest, SessionAnnouncement, PseudonymSubmission, InputSubmission, ResultQuery, RelayForward, RelayPoll |
| 5.5 | `cmd/issuer` produces credentials compatible with what `cmd/signer` expects | `cmd/issuer/main.go:63` | ✅ — `issuer issue -password` writes `EncryptedCredential` JSON; `signer loadCredential` decrypts it. Key pair: `issuer generate-keys` → `public_x`/`public_y` format; `coordinator loadIssuerPublicKey` accepts both formats |
| 5.6 | `cmd/signer generate-credential` uses a fresh issuer key each run — incompatible with coordinator's issuer key | `cmd/signer/main.go:549` | ⚠️ By design (demo helper). Use `cmd/issuer generate-keys` + `cmd/issuer issue` for the production flow |

**Area 5 complete.** Fixed 5.3 (nil-deref in `getResult`). Items 5.4 and 5.5 verified ✅. Item 5.6 is a known demo limitation.

---

## Area 6 — Wire Format / Serialization

| # | Check | File | Status |
|---|-------|------|--------|
| 6.1 | **`SerializeMessage` corrupts binary data** — `string(msg.SessionID)` / `string(msg.Payload)` → invalid UTF-8 replaced by `\uFFFD` | `messages/serialization.go:47–48` | ✅ Fixed — now uses `base64.StdEncoding.EncodeToString` |
| 6.2 | **`serializeProof` Commitment1 error ignored** — discards G1ToBytes error; encodes nil as `""` | `messages/serialization.go:744` | ✅ Fixed — now uses `if err == nil` guard like all other G1 fields |
| 6.3 | `DeserializeMessage` correctly round-trips binary session IDs and payloads | `messages/serialization.go:56` | ✅ Fixed — now base64-decodes; legacy array fallback retained |
| 6.4 | ZK proof serialization/deserialization round-trips without data loss | `messages/serialization.go` | ✅ Verified — all 9 serialization unit tests pass (`TestSerializeDeserializeZKProof` etc.) |
| 6.5 | FROST result (`R`, `Z`, `GPK` bytes) deserializes correctly back to group elements | `FinalizeDistributedFROSTSigning` in `protocol_flow.go` | ✅ Go `json.Marshal` on `[]byte` auto-base64; round-trip correct |

**Area 6 complete.** Fixed 6.1 (UTF-8 corruption), 6.2 (silent error discard), 6.3 (unblocked by 6.1). All 9 serialization unit tests pass, build clean.

---

## Area 7 — Benchmarks

Are the benchmarks measuring what the paper claims?

| # | Check | File | Status |
|---|-------|------|--------|
| 7.1 | **Admission-only benchmark** — measures only PS + ZK proof gen + verify, not FROST | `test/benchmark/credential_benchmark_test.go`, `zkproof_benchmark_test.go`, `pseudonym_benchmark_test.go` | ✅ All correctly exclude FROST |
| 7.2 | **FROST-only benchmark** — measures just FROST keygen + R1 + R2 + aggregate, no admission | `test/benchmark/frost_benchmark_test.go` | ✅ Added — `BenchmarkFROSTSigning` (full protocol), `BenchmarkFROSTKeyGen` (keygen only), `BenchmarkFROSTAggregate` (aggregate+verify only) for t ∈ {2,5,10,20} |
| 7.3 | **E2E benchmark** — full admission → distributed FROST path in one function, labeled accurately | `test/benchmark/frost_benchmark_test.go` | ✅ `BenchmarkEndToEndDistributed/t=N` (t ∈ {2,5,10,20}) measures credential issuance + pseudonym + ZK proofs + coordinator admission + FROST keygen + R1 + R2 + Aggregate + Verify per iteration. `BenchmarkEndToEndFlowClassical` accurately labeled as client-side only. |
| 7.4 | Benchmarks report `n` participants correctly (not hardcoded to 1) | `test/benchmark/e2e_benchmark_test.go:67` | ✅ `participantCounts := []int{2, 5, 10, 20, 50, 100}` with sub-benchmarks per count |
| 7.5 | **`BenchmarkProtocolFlowWithParticipants` session not re-initialized per `b.N` iteration** | `test/benchmark/e2e_benchmark_test.go` | ✅ Fixed — session and flow now created inside `b.N` loop with unique `sessionID` per iteration (`bench_flow_N_i`); credentials issued once outside. `b.N=3` verified clean. |
| 7.6 | Benchmark CSV output matches what the paper's evaluation section claims | `scripts/generate-results/main.go` | ✅ Script reads real Go benchmark output, computes mean/stddev/CV/CI95, no hardcoded values |

**Area 7 complete. All 6 items ✅.** Fixed 7.2 (FROST benchmarks added), 7.3 (`BenchmarkEndToEndDistributed` added — full admission+FROST path), and 7.5 (session re-initialized per iteration).

---

## Area 8 — Domain Separation and Hash Binding

| # | Check | File | Status |
|---|-------|------|--------|
| 8.1 | `DST_TSIG_PSEUDONYM` used for `H_round = HashToG1(round_id, DST)` | `crypto/common/dst.go`, `identity/pseudonym/pseudonym.go` | ✅ |
| 8.2 | `DST_CHALLENGE_CRED`, `DST_CHALLENGE_DERIV`, `DST_CHALLENGE_UNIQUE` are distinct | `crypto/common/dst.go` | ✅ |
| 8.3 | No two proof types share the same challenge DST | `zkproof/credential.go`, `zkproof/derivation.go`, `zkproof/uniqueness.go` | ✅ |
| 8.4 | FROST context string matches RFC 9591 §6.3 — `"FROST-RISTRETTO255-SHA512-v1"` | `protocol/frost/types.go` | ✅ |

**Area 8 complete. No code changes needed.**

---

## Audit Order (suggested)

Work in this order — each area unblocks the next:

1. **Area 1** — Credential struct (fast, just reading types)
2. **Area 8** — DSTs (fast, just reading constants)
3. **Area 2** — ZK proofs (read each file carefully)
4. **Area 3** — Admission verification (the glue between proof generation and admission)
5. **Area 6** — Serialization bugs (fix before any integration testing)
6. **Area 4** — FROST integration scope decision (understand what to claim in the paper)
7. **Area 5** — End-to-end binary correctness
8. **Area 7** — Benchmark validity (do last — depends on everything above being correct)

---

*Generated: 2026-03-26 | Based on: `architecture.md` v5.1, `project-working.md`, `research-roadmap-and-benchmarks.md`*
