# UMPC — How the project works (in-depth)

This document explains **end-to-end how the codebase behaves**: components, data flows, cryptography, MPC paths, configuration, and testing. For the formal **security model, threat model, and publication framing**, see [`architecture.md`](./architecture.md), [`threat-model-mpc.md`](./threat-model-mpc.md), and [`publication-evaluation-plan.md`](./publication-evaluation-plan.md).

**Scope:** The implementation is a **research prototype** — not a hardened production system.

---

## Table of contents

1. [What UMPC is](#1-what-umpc-is)
2. [Repository map](#2-repository-map)
3. [Cryptographic foundations](#3-cryptographic-foundations)
4. [Credentials (Layer 1)](#4-credentials-layer-1)
5. [Pseudonyms (Layer 2)](#5-pseudonyms-layer-2)
6. [Zero-knowledge bundle (Layer 3)](#6-zero-knowledge-bundle-layer-3)
7. [Revocation and non-revocation proofs](#7-revocation-and-non-revocation-proofs)
8. [Coordinator, sessions, and admission](#8-coordinator-sessions-and-admission)
9. [MPC: two execution models](#9-mpc-two-execution-models)
10. [Field, Shamir, Beaver, and OT](#10-field-shamir-beaver-and-ot)
11. [Transport, TLS, and HTTP messaging](#11-transport-tls-and-http-messaging)
12. [Environment variables and build tags](#12-environment-variables-and-build-tags)
13. [Binaries (`cmd/`)](#13-binaries-cmd)
14. [Testing strategy](#14-testing-strategy)
15. [Known limitations (honest summary)](#15-known-limitations-honest-summary)

---

## 1. What UMPC is

**Unlinkable Multi-Party Computation (UMPC)** combines:

1. **Anonymous credentials** (Pointcheval–Sanders signatures on BLS12-381) so the coordinator can verify policy without learning long-term identity.
2. **Per-session pseudonyms** derived from the same secret scalar used in the credential, multiplied by a session-specific hash-to-curve point — so different sessions yield **unlinkable** pseudonyms unless you break DDH / the pairing assumptions.
3. **Zero-knowledge proofs** that bind credential possession, correct pseudonym derivation, and uniqueness (per session), optionally non-revocation.
4. **MPC** over participant inputs, identified by pseudonyms — implemented primarily as a **relay** (coordinator forwards messages; participants run logic locally), with **legacy** coordinator-side engines for benchmarks and integration tests.

The **scientific story** is: *authenticate and enforce policy without linking sessions*. The **engineering story** is: *typed message flow + BLS/PS + ZK + field arithmetic + relay or engine*.

---

## 2. Repository map

| Area | Path | Role |
|------|------|------|
| BLS12-381, PS, pairing, hash-to-curve | `internal/core/crypto/classical/` | Elliptic-curve crypto (uses Cloudflare **circl**). |
| Domain separation tags | `internal/core/crypto/common/` | DST strings for hashing / challenges. |
| Credentials | `internal/identity/credential/` | Issue, serialize, revocation lists, Merkle/SMT helpers. |
| Pseudonyms | `internal/identity/pseudonym/` | `DerivePseudonym`. |
| ZK proofs | `internal/identity/zkproof/` | Cred, deriv, unique, sigma, non-revocation (Groth16 behind build tag). |
| MPC core | `internal/protocol/mpc/` | Field25519, Shamir, `SecureMPCEngine`, `PlaceholderMPCEngine`, Beaver, OT, comparison stubs. |
| Participant MPC | `internal/protocol/participant/` | `SumParticipantEngine`, `ProductParticipantEngine`, `ParticipantEngine` interface. |
| Coordinator | `internal/protocol/coordinator/` | Sessions, admission, relay, distribution, `ProtocolFlow`, HTTP handlers. |
| Messages | `internal/protocol/messages/` | Serialization of wire types. |
| Transport | `internal/protocol/transport/` | HTTP server/client, optional TLS. |
| Facade | `internal/protocol/protocol.go` | Re-exports types so tests can import `umpc/internal/protocol`. |
| Issuer CLI | `cmd/issuer/` | Issue credentials (development / demo). |
| Coordinator CLI | `cmd/coordinator/` | Run coordinator. |
| Participant CLI | `cmd/participant/` | Join session, derive pseudonym, build proofs, submit, run relay protocol with optional TLS flags. |
| Tests | `test/unit/`, `test/integration/` | Unit and integration tests. |
| Benchmarks | `test/benchmark/` | Performance / size benchmarks. |

---

## 3. Cryptographic foundations

- **Curve:** BLS12-381 (**G1** for pseudonyms and PS σ in G1; **G2** for issuer public key; **GT** for pairings and π_cred Schnorr step).
- **PS signatures:** `internal/core/crypto/classical/ps.go` — sign/verify/randomize per Pointcheval–Sanders.
- **Hashing:** `hash.go` — XMD-SHA-256 for `HashToScalar`; **RFC 9380**-style hash-to-G1 via circl for `HashToG1`.
- **MPC field:** Prime **p = 2²⁵⁵ − 19** (`field25519`), big-endian 32-byte field elements for Shamir shares and additive operations.

---

## 4. Credentials (Layer 1)

**Issuance** (`credential.IssueCredential`):

1. Sample a random scalar `k_i`; store **32-byte** `SecretKey`.
2. **Key commitment** `K = k_i · G1` (G1 generator).
3. Build message scalar `m = HashToScalar( K || expiry || attrs )` with domain `DST_UMPC_CRED` (see `BuildCredentialMessageInput` / `message_hash.go`).
4. PS-sign `m` → `(σ₁, σ₂)` in G1.
5. Optional revocation id from `K` for SMT enrollment.

The **coordinator never sees `k_i` in the clear**; it sees ZK proofs and public/advertised fields (`Attributes`, `ExpiryTime`, pseudonym bytes).

---

## 5. Pseudonyms (Layer 2)

**Derivation** (`pseudonym.DerivePseudonym`):

- Parse `k_i` from `SecretKey` with `ScalarFromBytes` — **the same scalar** as in issuance (`K = k_i·G1`).
- `H_sid = HashToG1(sessionID, DST_UMPC_PSEUDONYM)` (RFC 9380 / circl).
- `pid = k_i · H_sid` (G1).

**Unlinkability across sessions:** For fixed `k_i`, changing `sessionID` changes `H_sid`, hence changes `pid`. The ZK proofs (π_deriv / π_unique) prove the **same** `k_i` satisfies both `K = k_i·G1` and `pid = k_i·H_sid` for the declared session — so the proof bundle is **consistent** with one credential secret.

**Encoding:** Pseudonym is **48 bytes** compressed G1 (`G1ToBytes` / `BytesCompressed`).

---

## 6. Zero-knowledge bundle (Layer 3)

The participant sends a **`ZKProof`** structure containing:

| Proof | File(s) | What it shows |
|-------|---------|----------------|
| **π_cred** | `zkproof/credential.go` | Knowledge of `m` with valid **randomized** PS signature on `m`; PS verify + Schnorr-in-GT; binds `K`, expiry, attrs, `messageHash`, `sid`. |
| **π_deriv** | `zkproof/derivation.go` | Same `k`: `pid = k·H_sid` and `K = k·G1` (Schnorr-style, Fiat–Shamir with `DST_CHALLENGE_DERIV`). |
| **π_unique** | `zkproof/uniqueness.go` | **Same statement** as π_deriv but independent challenge (`DST_CHALLENGE_UNIQUE`) — duplicate detection is still primarily **coordinator map of pseudonym bytes**; see `architecture.md` §4.4. |
| **π_nonrev** (optional) | `zkproof/nonrevocation*.go` | Non-membership of revocation tag in SMT; **Groth16** when built with ZK-SNARK support. |

**Verifier order matters for π_cred:** identity of σ₁′, context match, message hash recompute, **`PSVerify`**, then Schnorr-in-GT — see `VerifyCredProof` and `architecture.md` §3.1.

**Key consistency:** Admission requires **byte-equal** `K` across CredProof, DerivProof, UniqueProof (`admission.go`).

---

## 7. Revocation and non-revocation proofs

- **Off-chain structure:** Sparse Merkle Tree (SMT) over revocation tags; proofs and roots in `credential/revocation_smt.go` and related files.
- **On-chain ZK:** With tag `no_zk_snark` **disabled**, `nonrevocation_zk.go` compiles Groth16 prove/verify for a fixed circuit (BLS12-381 scalar field). With `-tags no_zk_snark`, stubs return errors (faster builds).
- **Trusted setup:** Groth16 `Setup` runs in-process; this is a **research artifact** — not a production MPC ceremony.

---

## 8. Coordinator, sessions, and admission

### Session object

- Holds `SessionID`, min/max participants, deadline, MPC function name, **participants map** keyed by **string(48-byte pseudonym)**, optional revocation list, result storage, relay state.

### Admission (`coordinator/admission.go` → `VerifyAdmissionRequest`)

Rough order:

1. **Session ID** matches (constant-time compare).
2. **Fast rejects:** deadline, session not open, full, **duplicate pseudonym**.
3. **ZK:** `verifyZKProofs` — π_cred, key alignment, π_deriv, π_unique.
4. **Policy:** expiry, required attributes.
5. **Non-revocation** if revocation list non-empty.
6. **`AddParticipant`** under lock (atomic re-check; prevents TOCTOU races).

### Protocol flow (`coordinator/protocol_flow.go`)

- **`ProtocolFlow`** holds issuer `PSKeyPair`, **`MPCEngine`** (see §9), and **`Session`**.
- **Pseudonym submission:** Deserialize ZK proof, validate pseudonym bytes vs G1, `VerifyAdmissionRequest`, optionally **`updateMPCEngineForClassical`** to register participants in the **legacy** engine when using centralized input submission.

### Relay (`coordinator/relay.go`)

- **`RelayRouter`**: opaque forwarding of `MPCRelayMessage` payloads between admitted participants; no field arithmetic here.

---

## 9. MPC: two execution models

### A. Primary (relay) — privacy-aligned with “blind coordinator”

- Participants run **`ParticipantEngine`** implementations:
  - **`SumParticipantEngine`** — sum / average: two rounds (additive shares + local sums).
  - **`ProductParticipantEngine`** — product: input sharing + **Beaver** multiplications; `d`, `e` openings are public among parties.
- Coordinator only **routes** messages; **does not** run the secure arithmetic on inputs in this mode.

### B. Legacy (coordinator `MPCEngine`) — tests, benchmarks, HTTP `ProcessInputSubmission`

Used when shares are submitted to the coordinator and accumulated in **`SecureMPCEngine`** or **`PlaceholderMPCEngine`**:

| Engine | When | Sum/avg | Product | Max/min |
|--------|------|---------|---------|---------|
| **SecureMPCEngine** | Default in `NewProtocolFlow` | Adds shares; reconstructs **only** aggregate for sum/avg (no per-user input in that path). | Uses Beaver triples; reconstructs at end. | **Not implemented** (returns error) — needs secure comparison circuit. |
| **PlaceholderMPCEngine** | If `UMPC_ALLOW_INSECURE_MPC=1` **and** session MPC function is **max** or **min** | N/A | Reconstructs secrets | Reconstructs all inputs — **no input privacy** |

**Malicious-hardening (partial):** `UMPC_MALICIOUS_MPC=1` and `UMPC_MALICIOUS_MPC_KEY` enable **linear MACs** on field-element shares in `SecureMPCEngine` — not full malicious security; see `field25519.go` `ComputeShareMAC`.

**Secure comparison:** `comparison.go` — `CompareSharesSecurely` / greater-than **not implemented**; `CompareEqualSecurely` returns **difference shares**, not a boolean equality bit (documented limitation).

---

## 10. Field, Shamir, Beaver, and OT

- **Shamir:** Degree **n−1** for **n** shares → threshold **n** (all shares needed to reconstruct in this codebase).
- **Additive splitting:** `SplitAdditiveShares`, range checks — `field_export.go` for participant engines.
- **Beaver triples:** `(a,b,c)` with `c = ab`; distributed as shares for multiplication steps in product protocol and in `SecureMPCEngine.multiplyShares`.
- **OT / Gilboa / IKNP:** `internal/protocol/mpc/ot*.go` — optional generation of Beaver material (see integration tests `ot_*_test.go`); detailed assumptions in docs and test names.

---

## 11. Transport, TLS, and HTTP messaging

- **`transport.Transport`**: HTTP client/server; handlers registered for `MessageType*` values (session announcement, pseudonym submission, input submission, execute MPC, result query, relay, errors, etc.).
- **TLS:** `transport/tls.go` — optional CA file and `UMPC_TLS_INSECURE_SKIP_VERIFY` for development. **HTTPS terminates at the coordinator** — the CO process still sees application-layer payloads unless you add participant-to-participant E2E encryption (not implemented).

---

## 12. Environment variables and build tags

| Variable | Meaning |
|----------|---------|
| `UMPC_ALLOW_INSECURE_MPC=1` | Allows **PlaceholderMPCEngine** (and coordinator uses it for **max/min** when this is set — **reconstructs secrets**). |
| `UMPC_MALICIOUS_MPC=1` | Enables MAC verification path in `SecureMPCEngine` when MAC key configured. |
| `UMPC_MALICIOUS_MPC_KEY` | Hex-encoded 32-byte field element for MAC. |
| `UMPC_TLS_INSECURE_SKIP_VERIFY` | Dev-only TLS verify skip for HTTPS clients. |
| `UMPC_RUN_SLOW_ZK` | Some tests skip slow Groth16 unless set. |

**Build:** `go build -tags no_zk_snark ./...` — omits heavy gnark stack; non-revocation SNARK prover/verifier **stubbed**.

---

## 13. Binaries (`cmd/`)

- **`cmd/issuer`**: Generate issuer keys; issue credentials to disk or stdout.
- **`cmd/coordinator`**: Start HTTP coordinator; load issuer key; session lifecycle.
- **`cmd/participant`**: Join session, derive pseudonym, build proofs, submit, run relay protocol with optional TLS flags.

Exact flags evolve — use `--help` on each command.

---

## 14. Testing strategy

- **Unit tests (`test/unit/`)**: Crypto (PS, BLS, hash), ZK sub-protocols, credential issuance, MPC field/shamir/engine, coordinator admission (including **full ZK bundle** acceptance test), serialization.
- **Integration tests (`test/integration/`)**: HTTP + full protocol flows, relay sum/product, OT variants, MPC function suites (with insecure placeholder where max/min required), result query.
- **Benchmarks (`test/benchmark/`)**: Timing and size metrics for publication pipelines.

Run everything:

```bash
go test ./... -count=1
```

---

## 15. Known limitations (honest summary)

- **Research prototype** — not audited for production.
- **Max/min** on `SecureMPCEngine`: not implemented securely; placeholder path **leaks** inputs to the computation model that reconstructs.
- **Groth16** trusted setup per process build; toxic waste not addressed.
- **Coordinator** in relay mode still sees **plaintext** relay payloads at app layer; TLS protects **wire** only to the CO.
- **π_unique** duplicates π_deriv’s statement with a different Fiat–Shamir domain — sybil resistance within a session is primarily **duplicate pseudonym enforcement**.
- **Post-quantum** / PQ branches (if present in types) are out of scope for classical security claims unless explicitly enabled and tested.

---

## See also

- [`architecture.md`](./architecture.md) — formal layers, constructions, admission order, notation.
- [`threat-model-mpc.md`](./threat-model-mpc.md) — what is and is not guaranteed.
- [`phases-0-and-1.md`](./phases-0-and-1.md) — relay vs legacy engine, TLS notes.
- [`publication-evaluation-plan.md`](./publication-evaluation-plan.md) — evaluation checklist and commands.

---

*This file focuses on **how the implementation works**. For theorem-level security claims, cite the architecture doc and threat model alongside this map.*
