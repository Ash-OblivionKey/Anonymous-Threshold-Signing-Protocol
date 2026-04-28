# TSIG: Unlinkable Threshold Signing Architecture and Security Model

## What this project is

This is a **cryptographic systems paper artifact**. The goal is a cryptographic result, not a deployed system.

**In scope:**
- Formal definitions and security proofs (unlinkability, Sybil resistance, unforgeability)
- Concrete construction: PS credentials + pseudonyms + ZK proofs + FROST
- Go implementation to validate the construction is correct
- Benchmarks showing overhead over plain FROST is acceptable
- FROST integration to demonstrate end-to-end completeness

**Out of scope — do not add, do not discuss:**
- Deployment, production hardening, network security (TLS, Tor)
- Key management infrastructure, abuse prevention, rate limiting
- Operational security, compliance

The implementation exists to **validate the construction**, not to deploy anything. This is the same posture as FROST (Komlo & Goldberg 2020), OPPID, and Threshold BBS+ (Doerner et al. IEEE S&P 2023).

---

**Related:** [`README.md`](../README.md). **Admission + FROST** — below and §§2–11.

---

## TSIG scope (normative)

**What TSIG is — nothing else:**

```
TSIG = Unlinkable admission layer  +  FROST signing (RFC 9591)
```

**In scope (the stack):**

| Layer | Technology |
|-------|------------|
| Credential issuance (one-time, offline) | Pointcheval–Sanders signatures on **BLS12-381** |
| Pseudonym + proofs (each signing round) | **Hash-to-curve** [RFC 9380], **Fiat–Shamir** ZK: \(\pi_{\text{cred}}\), \(\pi_{\text{deriv}}\) (**required in current verifier**). `UniqueProof` is carried for legacy wire compatibility and is not verified. \(\pi_{\text{nonrev}}\) is reserved for revocation extension migration. |
| Signing after admission | **FROST** [RFC 9591] — two-round threshold Schnorr |
| Implementation | **Go**, **Cloudflare Circl** (and dependencies as pinned in `go.mod`) |

**Current implementation baseline:** PS issuance + \(\pi_{\text{cred}}\) + \(\pi_{\text{deriv}}\) + **FROST** after `AdmissionVerify`.

**Revocation extension status:** Groth16 + SMT code and artifacts exist in the codebase, but the current admission verifier rejects non-empty revocation lists pending revocation-tag migration to Path-B (`VerifyZKProof`).

**Plain English:**

1. **Credential issuance (once, offline).** Issuer gives each signer a PS credential proving they are a valid key-share holder under policy.
2. **Round admission (each signing round).** Signer derives \(pid = k_i \cdot \operatorname{HashToG1}(\text{round\_id})\) and proves possession of a valid credential and correct derivation. Coordinator admits by **pseudonym** so that, at the admission layer, it **cannot link** that signer to other rounds (under the stated assumptions; see §5–6, §11).
3. **FROST signing.** Standard [RFC 9591]: commitments, partial signatures, aggregate.

**Stack (nothing more):**

```
┌─────────────────────────────────┐
│   Application / message         │
├─────────────────────────────────┤
│   FROST signing (RFC 9591)      │   ← standard threshold Schnorr
├─────────────────────────────────┤
│   Admission layer (this work)   │   ← PS + pseudonym + ZK proofs
├─────────────────────────────────┤
│   Credential issuance (PS/BLS)  │   ← one-time, offline
└─────────────────────────────────┘
```

**Target directory layout (Go module `tsig`):**

```
internal/
  crypto/
    classical/           BLS12-381, PS, hash-to-curve (credential layer)
    common/              DSTs, domain separation
  identity/
    credential/          PS credentials on BLS12-381
    pseudonym/           pid = k_i · HashToG1(round_id)
    zkproof/             π_cred, π_deriv (+ legacy UniqueProof field; π_nonrev pending migration)
  protocol/
    coordinator/         admission, round orchestration, FROST aggregation hooks
    frost/               RFC 9591 FROST signing
cmd/
  issuer/
  coordinator/
  signer/
```

**One-line description:** TSIG adds an **anonymous credential-backed admission layer** to **FROST** threshold signing so that a coordinator **cannot link which signers participate across rounds** (at the pseudonym layer; §11 scopes limitations).

---

## Table of Contents

[TSIG scope (normative)](#tsig-scope-normative)

1. [System Overview](#1-system-overview)
2. [Architectural Layers](#2-architectural-layers)
3. [End-to-End Protocol Flow](#3-end-to-end-protocol-flow)
   - [3.1 Coordinator Admission Algorithm](#31-coordinator-admission-algorithm)
4. [Cryptographic Construction](#4-cryptographic-construction)
5. [Security Model](#5-security-model)
6. [Threat Model](#6-threat-model)
7. [Field and Encoding](#7-field-and-encoding)
8. [Implementation Details](#8-implementation-details)
9. [Performance Considerations](#9-performance-considerations)
10. [FROST integration (post-admission)](#10-frost-integration-post-admission)
11. [Privacy analysis and scope boundaries](#11-privacy-analysis-and-scope-boundaries)
12. [Implementation completion criteria](#12-implementation-completion-criteria)
13. [Status and references](#13-status-and-references)

---

## 1. System Overview

This architecture enables **threshold signing** where signers remain **unlinkable across multiple signing rounds**: a coordinator orchestrating \(t\)-of-\(n\) FROST signing rounds **cannot link which signers participate across rounds** at the **pseudonym** layer, under the same DDH-style argument as for round pseudonyms in this document. **Admission** (who may join a round under policy) is separated from **signing** (FROST nonces, partial signatures, aggregation).

**Cryptographic scope (fixed layers):** The **admission layer** is BLS12-381, Pointcheval–Sanders, and Fiat–Shamir proofs for \(\pi_{\text{cred}}\), \(\pi_{\text{deriv}}\). `UniqueProof` remains in the wire bundle for compatibility but is not checked by `VerifyZKProof`. **Groth16** appears only in the **revocation extension** code path; current admission rejects non-empty revocation lists pending migration. **FROST** runs on a **prime-order signing curve** ([RFC 9591]); in this reference implementation the ciphersuite is **FROST(ristretto255, SHA-512)** (Section 10.1). BLS12-381 is the credential and pseudonym curve; any binding between credential identifiers and the FROST group key must be **specified explicitly** in implementation and policy.

### 1.1 Core Components

- **Credential Issuer (CI)**: Issues anonymous credentials (offline, one-time) that certify **key-share eligibility** (or group membership), not merely abstract “eligibility” without a threshold context.
- **Signer Client (SC)**: Stores credentials, derives a **round pseudonym**, generates ZK proof bundles.
- **Coordinator (CO)**: Orchestrates **signing rounds** (identified by `round_id`), verifies proofs, enforces policies, may aggregate partial signatures.
- **FROST layer**: Nonce generation, partial signatures, and signature aggregation per [RFC 9591] (who acts as aggregator is a **deployment role**, not an extra cryptographic mode).

### 1.2 Key Design Principles

1. **Strict identity separation**: CI is the only entity that sees real identities at issuance (policy-dependent).
2. **Admission vs signing**: Unlinkability is enforced at **admission**; FROST security is standard threshold Schnorr analysis **after** admission.
3. **Auditability**: Coordinator can verify credentials and policies without learning long-term identity **beyond what the credential commits to** (see \(K_i\) and partial-signature scope below).
4. **Modularity**: Replace FROST parameters or curves without changing PS + pseudonym + proof machinery, modulo encoding details.

---

## 2. Architectural Layers

### 2.1 Layer 1 — Credential Management

**Purpose:** Authenticate **key-share possession** (or registered signer status) without revealing long-term identity at the presentation layer.

- **Credential Issuance**: Pointcheval–Sanders (PS) signatures [PS16] on BLS12-381.
- **Credential structure**: `cred_i = (k_i, K_i, m_i, attr_i, sigma_i, pp, …)` where `K_i = k_i * G1`; **semantic**: `m_i` binds policy fields that now include **threshold group** and **share index** as required by deployment (see Section 8.3).
- **Revocation (extension only):** Sparse Merkle Tree (SMT) with ZK non-membership proofs (**Groth16**). Omit this layer entirely if the deployment does not use \(\pi_{\text{nonrev}}\).

### 2.2 Layer 2 — Round Pseudonymization

**Purpose:** One unlinkable pseudonym per **signing round** (formerly “session” in older drafts).

- **Derivation**: `pid_{i,round} = k_i * H_round` where `H_round = HashToG1(msg=round_id, DST=DST_TSIG_PSEUDONYM)` [RFC 9380].
- **Naming**: `round_id` is the protocol context identifier for a FROST round.
- **Encoding**: 48 bytes (compressed BLS12-381 G1 point).
- **Properties**: Unlinkable across rounds (DDH-hard), deterministic for `(k_i, round_id)`, Sybil-resistant per round.

### 2.3 Layer 3 — Zero-Knowledge Validation

**Purpose:** Prove credential validity and correct derivation without revealing identity.

| Proof | Statement (TSIG semantics) | Protocol |
|-------|---------------------------|----------|
| π_cred | Prover knows `k` with `K = k·G1` **and** holds a valid PS credential whose message `m` binds `K` to issuer policy (**including key-share / group membership**). Same *algebra* as before: randomized PS signature on `m` + Schnorr-in-GT. | PS verify + Schnorr PoK in GT (Section 4.2) |
| π_deriv | `pid = k * H_round` and `K = k * G1` | Schnorr DLog equality |
| π_unique | Same as π_deriv; independent Fiat–Shamir challenge | Present in wire format for compatibility; not verified in current admission path |
| π_nonrev | Revocation tag not in SMT | Groth16 path exists; current admission path rejects non-empty revocation lists pending migration |

### 2.4 Layer 4 — FROST Signing

**Purpose:** Produce threshold Schnorr signatures after admission.

- Per-round **nonce** generation and commitments (FROST Round 1).
- Per-signer **partial signature** shares (FROST Round 2).
- Coordinator or designated **aggregator** collects partials and outputs the final signature.

### 2.5 Layer 5 — Signature aggregation

**Purpose:** Output a **threshold signature** on an agreed message.

- Verify partial signatures against group public key and nonce commitments (FROST verification path).
- **Result**: signature \(\sigma\), not \(f(x_1,\ldots,x_n)\).
- Coordinator may see partials and commitments — **privacy of signing metadata** is **not** covered by the admission-layer pseudonym guarantee (Section 11).

---

## 3. End-to-End Protocol Flow

```
     Issuer                Signer                    Coordinator
       |                       |                           |
       |--- cred_i = PS.Sign(sk, m_i) -->|                 |
       |                       |                           |
       |                       |--- Round Announcement ---|
       |                       |    (round_id, policy)     |
       |                   Derive pid = k_i * H_round     |
       |                   Generate (pi_cred, pi_deriv      |
       |                             [, legacy pi_unique] [, pi_nonrev]) |
       |                       |                           |
       |                       |--- (pid, ZK proofs) ----->|
       |                       |                           |
       |                       |     Verify all proofs     |
       |                       |     Check duplicates      |
       |                       |                           |
       |                       |<-- Admission Response ----|
       |                       |                           |
       |                  FROST Round 1 (nonce commits) -->|--> (forward / aggregate)
       |                  FROST Round 2 (partial sigs) --->|--> final signature σ
```

1. **Credential Issuance** (one-time, offline): Signer authenticates to Issuer; receives PS credential (binding \(K_i\) to key-share role).
2. **Round Initialization**: Coordinator announces `round_id` and signing parameters.
3. **Pseudonym + ZK Proof Generation**: Signer derives round pseudonym and proof bundle.
4. **Validation and Admission**: Coordinator runs `AdmissionVerify` (Section 3.1).
5. **FROST Round 1**: Nonce commitments broadcast or relayed.
6. **FROST Round 2**: Partial signatures; aggregation.
7. **Output**: Threshold signature; distribution to participants is **application-defined** (not specified here).

### 3.1 Coordinator Admission Algorithm

Consolidated verifier for one admission request. **Reference implementation (conceptual):** `internal/protocol/coordinator/admission.go` (`VerifyAdmissionRequest`) — wire types may still say “session” in code; **logically** a **round** is the admission scope.

**Data structure (per round):** `session.Participants` (or equivalent) is keyed by 48-byte compressed `pid`. Duplicates are **per round**, not global across rounds.

**Ordering:** Duplicate `pid` and round-state checks **before** expensive ZK verification.

**Algorithm `AdmissionVerify` (conceptual):**

1. Verify `round_id` matches the active round; reject otherwise.
2. **Duplicate / capacity checks:** If `pid` already admitted, or round full / closed / past deadline, reject.
3. **`π_cred`:** `VerifyCredProof` in the order given in Section 8.3 (PS before Schnorr-in-GT).
4. **`π_deriv`:** Schnorr verification; verifier recomputes `H_round = HashToG1(round_id, DST_TSIG_PSEUDONYM)`.
5. **Legacy fields:** `UniqueProof` may be present on wire but is not used by current verifier.
6. **Policies:** Expiry, attributes, **group / share-index** policy if encoded in `attrs`.
7. **Revocation list handling:** if revocation list is non-empty, current verifier rejects admission pending Path-B revocation migration.
8. **Admit:** Insert `pid` under lock.

---

## 4. Cryptographic Construction

### 4.1 Pointcheval-Sanders Signatures [PS16]

(Unchanged mathematically.)

**Key Generation:**
```
sk = (x, y)  <-- random scalars in Z_p
pk = (X, Y) = (x * G2, y * G2)
```

**Signing** (on message scalar `m`):
```
h  <-- random non-identity element of G1
sigma = (h, (x + y * m) * h)
```

**Verification:**
```
e(sigma_1, X + m * Y) == e(sigma_2, G2)
```

**Randomization:**
```
t  <-- random non-zero scalar
sigma' = (t * sigma_1, t * sigma_2)
```

### 4.2 Credential Proof π_cred — PS Proof of Knowledge in GT

**TSIG semantics (what the credential *means*):** The proof establishes that the prover knows **`k`** such that **`K = k·G1`**, and holds a valid **PS credential** certifying that **`K` is a registered key-share holder** (or equivalent policy) in the **threshold signing group**. The **algebra** is unchanged from the PS credential layer: knowledge of `m` such that `(sigma_1', sigma_2')` is a valid randomized PS signature on `m`, with `m = HashToScalar(K || expiry || attrs)` binding issuer policy into `attrs` (including `KeyShareIndex`, `SigningGroupID` when present — Section 8.3).

**Mechanics (unchanged):** Schnorr-in-GT + mandatory PS verification + message binding; Fiat–Shamir challenge includes `round_id` (or `sid` in legacy strings) where applicable.

**Public inputs:** `pid`, randomized signature, `K`, `attr`, expiry, `messageHash`, **round** identifier, issuer PK.

**Verifier order:** Identity check on `sigma_1'` → context match → `m` binding → **PSVerify** → Schnorr-in-GT (full detail as in prior spec; do not reorder).

**Key property:** Randomization `t` is never disclosed; different rounds yield independent-looking presentation transcripts.

**Path-B verifier behavior:** `VerifyZKProof` verifies credential possession and derivation using a joint transcript path for Path-B issuer keys. `UniqueProof` is ignored by design in this path.

### 4.3 Derivation Proof π_deriv

Proves `pid = k * H_round` and `K = k * G1`. Verifier recomputes `H_round = HashToG1(round_id, DST_TSIG_PSEUDONYM)`.

### 4.4 Uniqueness Proof π_unique

Same algebraic statement as π_deriv with an independent Fiat–Shamir domain (`DST_CHALLENGE_UNIQUE`). In the current codebase this proof is kept only for wire compatibility and is not verified by `VerifyZKProof`. Sybil resistance in admission is enforced by duplicate-`pid` checks at the coordinator.

### 4.5 Non-Revocation Proof π_nonrev (revocation extension only)

Applies only when revocation checking is enabled. This design uses one path: Groth16 proof over an SMT non-membership statement. Current admission verification rejects non-empty revocation lists until revocation-tag migration is completed in the Path-B verifier.

Architecture summary:
- Revocation tag: `SHA-256(K || epochSalt || DST_TSIG_REVOKE)`.
- Tree model: sparse Merkle tree, depth 256, coordinator publishes the epoch root.
- Statement: prover shows the tag maps to an empty leaf under the published root.
- Proof system: Groth16 circuit over BLS12-381 (`internal/identity/zkproof/nonrevocation_zk.go`).
- Binding: `KeyCommitment` is a public input, so non-revocation proof is tied to the same credential key commitment used by admission proofs.

Implementation constraints (for planning and capacity):
- Constraint scale is high (~13.3M constraints for current depth-256 circuit).
- Trusted setup is required; setup artifacts include `r1cs.bin`, `pk.bin`, and `vk.bin`.
- `pk.bin` integrity is checked via `pk.sha256` before loading.
- Setup is one-time but resource-heavy; key generation trust remains a deployment assumption.

### 4.6 Pseudonym Derivation

```
H_round = HashToG1(msg = round_id, DST = DST_TSIG_PSEUDONYM)
pid     = k_i * H_round
```

**Unlinkability:** For `round_1 ≠ round_2`, bases are independent in the ROM model; same-scalar linkage game as Section 5.1.1.

---

## 5. Security Model

### 5.1 Security Properties

#### 5.1.1 Identity Obliviousness (pseudonym indistinguishability across rounds)

Coordinator’s view of pseudonyms in **different rounds** is computationally indistinguishable from random (idealization of `pid` handles), **given** the rest of the view including **`K_i`** — same scope as the \(K_i\) remark in §11.

#### 5.1.2 Sybil Resistance

At most one `pid` per credential per **round**; duplicate detection on 48-byte `pid` key.

#### 5.1.3 Credential Unforgeability

PS EUF-CMA under GGM/q-MSDH [PS16].

#### 5.1.4 HVZK and Fiat–Shamir

As in prior spec (π_cred combined verifier not full malicious-ZK; ROM for NIZK).

#### 5.1.5 Proof Malleability (Within Round)

Challenges bind to `round_id`.

#### 5.1.6 Auditability

Coordinator verifies credentials and policy without learning long-term identity **beyond committed fields**.

#### 5.1.7 **Scope: FROST partial signatures (new)**

**Admission-layer guarantee:** `pid_{i,round}` is unlinkable across rounds under the usual DDH + ROM story **for the pseudonym handle**.

**Outside that guarantee:** FROST **partial signatures** \(z_i\) and **nonce commitments** are bound to the **signing protocol** and, in some instantiations, may **correlate** with long-term key material or allow **round-internal** linkage that the pseudonym layer does not address. **Analysing and limiting leakage via partial signatures and aggregator view** is **explicitly outside** the admission-layer pseudonym guarantee and must be stated in any theorem statement about end-to-end unlinkability of **signing activity**.

### 5.2 Cryptographic Assumptions

| Assumption | Used by |
|------------|---------|
| DDH in G1 (BLS12-381) | Pseudonym unlinkability (admission) |
| ROM | Hash-to-curve, Fiat–Shamir |
| GGM / q-MSDH | PS [PS16] |
| KoE (Groth16) | \(\pi_{\text{nonrev}}\) **only when** the revocation extension is used |
| **FROST / Schnorr assumptions** | **Signing layer** (curve-specific; see implementation doc) |

---

## 6. Threat Model

### 6.1 Adversary Types

#### 6.1.1 Malicious Coordinator

**Capabilities:**
- May try to **link signing participants across rounds** (mitigated at **pseudonym** layer; not claimed for partial-sig metadata).
- May try to exclude valid signers.
- May observe **nonce commitments and partial signatures** during FROST.
- **With trusted-dealer keygen:** holds all generated FROST secret shares during `TrustedDealerKeyGen` before distributing them. A *malicious* coordinator could retain these shares and reconstruct the group signing key, allowing it to forge signatures on arbitrary messages without any participant involvement. See §10.5 for full analysis.

**Limitations (honest-but-curious coordinator):**
- Cannot forge credentials without issuer key.
- Cannot break DDH in G1 or ROM modelling for **admission** proofs.
- Cannot link a signer across rounds — pseudonyms are round-specific (`pid = k·HashToG1(round_id)`) and are the only identifiers the admission layer presents.

**The two coordinator trust levels:**

| Coordinator model | Unlinkability holds? | Unforgeability holds? |
|-------------------|---------------------|----------------------|
| **Honest-but-curious** (follows protocol, tries to learn) | **Yes** — pseudonyms change each round | **Yes** — shares are distributed and discarded |
| **Malicious** (deviates from protocol) | **Yes** — admission ZK proofs do not reveal identity regardless | **No** — coordinator already knows all shares from keygen; can forge |

**Canonical trust framing:** Trusted-dealer key generation impacts **unforgeability** only. It does not change the admission-layer pseudonym statement. Any claim about full signing-activity privacy must include FROST-layer metadata scope (partials, commitments, aggregator view).

**Security guarantee:** Pseudonym-level indistinguishability for the admission view **does not** assert unlinkability of **FROST-level** artefacts.

#### 6.1.2 Malicious Participants

- Sybil attempts (mitigated by unique `pid` per round + proofs).
- **Invalid partial signatures** — detected by FROST verification, not by admission alone.

#### 6.1.3 Network Adversary

Traffic analysis; mitigations (Tor, TLS) as in operational docs.

### 6.2 Attack Scenarios (sketch)

| Attack | Defense |
|--------|---------|
| Cross-**round** linkage at pid | DDH + ROM + PS randomization |
| Sybil in one round | Unique pid + duplicate map |
| Forged credential | PS EUF-CMA |
| Replay across rounds | `round_id` in challenges |

### 6.3 Reference implementation trust assumptions (this repository)

The code is a **research artifact**, not a production deployment profile. Additional assumptions beyond §§6.1–6.2:

- **Trusted-dealer key generation:** The coordinator runs `TrustedDealerKeyGen` to produce FROST key shares and distributes each share to its signer via `POST /frost/key-share` (authenticated with a Schnorr proof-of-key-ownership). During key generation the coordinator holds all `t` secret shares simultaneously. The **security assumption** is that the coordinator is *honest-but-curious*: it follows the key distribution protocol faithfully and discards shares after sending. A *malicious* coordinator that retains shares breaks threshold unforgeability — it can sign without any participants. This assumption does **not** affect the unlinkability claim; see §6.1.1 and §10.5 for the full treatment. DKG is the standard remedy and is explicitly deferred to future work (§10.5).
- **Groth16 non-revocation:** Proving/verifying keys are produced by local `groth16.Setup` (per-machine CRS). The toxic waste (secret trapdoor τ) exists in process memory during setup and is discarded by the GC — it is never written to disk. Any process with memory access at setup time could extract τ and forge non-revocation proofs. A real deployment should use an audited multi-party trusted setup (e.g. Powers-of-Tau). On disk, `pk.bin` is accompanied by `pk.sha256`; the loader verifies the hash, but **filesystem access control** remains essential.
- **TLS:** `TSIG_TLS_INSECURE_SKIP_VERIFY` / `-tls-insecure` disables server certificate verification — **development only** (a warning is logged when enabled).

---

## 7. Field and Encoding

### 7.1 Signing curve (FROST)

**TSIG** uses the **FROST signing curve’s** scalar field ([RFC 9591]) — e.g. Ristretto255 or secp256k1 — for nonces, partial signatures, and aggregation.

### 7.2 Encoding Rules

- **Credential / pseudonym plane:** BLS12-381, **RFC 9380** hash-to-G1, 48-byte compressed G1 encodings as elsewhere in this document.
- **FROST plane:** Per [RFC 9591] and the chosen curve’s encodings.

### 7.3 Range Policy

Signing messages are hashed and bounded by the **FROST / application** signing API.

---

## 8. Implementation Details

### 8.1 Cryptographic Primitives

| Primitive | Algorithm | Output Size |
|-----------|-----------|-------------|
| Hash-to-curve | HashToG1 (RFC 9380) | 48 B (G1) |
| Credential | PS on BLS12-381 | 96 B (sig) |
| Key commitment | `K = k * G1` | 48 B |
| Pseudonym | `pid = k * HashToG1(round_id, DST_TSIG_PSEUDONYM)` | 48 B |
| Fiat–Shamir | HashToScalar | 32 B |
| FROST | Nonce + partial sig + aggregate | curve-dependent |

### 8.2 Domain Separation Tags

All DSTs are defined in `internal/crypto/common/dst.go`. The wire-format prefix is `UMPC_BLS12381_XMD:SHA-256_*` throughout (RFC 9380–style strings). No two operations share a DST.

| Go constant | Wire string | Used in |
|-------------|-------------|---------|
| `DST_TSIG_PSEUDONYM` | `UMPC_BLS12381_XMD:SHA-256_PSEUDONYM_` | `H_round = HashToG1(round_id, DST)` — pseudonym base point |
| `DST_CHALLENGE_CRED` | `UMPC_BLS12381_XMD:SHA-256_CHALLENGE_CRED_` | Fiat–Shamir challenge for π_cred |
| `DST_CHALLENGE_DERIV` | `UMPC_BLS12381_XMD:SHA-256_CHALLENGE_DERIV_` | Fiat–Shamir challenge for π_deriv |
| `DST_CHALLENGE_UNIQUE` | `UMPC_BLS12381_XMD:SHA-256_CHALLENGE_UNIQUE_` | Fiat–Shamir challenge for legacy π_unique (not checked by current verifier) |
| `DST_TSIG_REVOKE` | `UMPC_BLS12381_XMD:SHA-256_REVOKE_` | Revocation tag: `SHA-256(K ‖ epochSalt ‖ DST_TSIG_REVOKE)` |
| `DST_TSIG_REVOKE_SNAPSHOT` | `UMPC_BLS12381_XMD:SHA-256_REVOKE_SNAPSHOT_` | Revocation snapshot signing |
| `DST_TSIG_CRED` | `UMPC_BLS12381_XMD:SHA-256_CRED_` | Credential message hashing |
| `DST_TSIG_KEY_COMMIT` | `UMPC_BLS12381_XMD:SHA-256_KEY_COMMIT_` | Key commitment derivation |
| `DST_TSIG_KDF` | `UMPC_BLS12381_XMD:SHA-256_KDF_` | Key derivation function |
| `DST_TSIG_HASH` | `UMPC_BLS12381_XMD:SHA-256_HASH_` | Ad-hoc hash-to-curve / tests |
| `DST_MSG` | `UMPC_BLS12381_XMD:SHA-256_MSG_` | Message hashing in proofs |

The three challenge DSTs (`CHALLENGE_CRED`, `CHALLENGE_DERIV`, `CHALLENGE_UNIQUE`) are strictly distinct, preventing cross-proof challenge substitution.

### 8.3 Key Data Structures

**Credential (TSIG extension):**

```go
type Credential struct {
    SecretKey       [32]byte        // k_i — admission secret
    KeyCommitment   *bls12381.G1    // K_i = k_i * G1
    KeyShareIndex   uint32          // signer index in t-of-n group (policy)
    SigningGroupID  [32]byte        // threshold group identifier
    Attributes      []byte          // attr_i — policy attrs + encoded share metadata
    MessageHash     [32]byte        // m_i = HashToScalar(K || expiry || attrs)
    Signature       PSSignature     // issuer PS signature
    PublicParams    PublicParams
    ExpiryTime      int64
    CredentialID    [32]byte
}
```

**Policy attribute encoding (`EncodePolicyAttrs`):**

`Credential.Attributes` carries a fixed 36-byte policy prefix followed by application-specific bytes:

```
Attributes = [ KeyShareIndex (4 B, big-endian) | SigningGroupID (32 B) | appAttrs (variable) ]
```

`PolicyAttrsPrefixLen = 36`. The full `Attributes` blob (including the prefix) is passed to `BuildCredentialMessageInput` and hashed into `m`, so the issuer's PS signature commits to the signer's FROST group membership. `DecodePolicyAttrs` extracts the prefix; the coordinator strips it before comparing application attributes against `session.RequiredAttributes`.

**Credential message input wire format (`BuildCredentialMessageInput`):**

```
m_input = K_bytes (48 B) || expiryTime (8 B, big-endian uint64) || len(attrs) (4 B, big-endian uint32) || attrs
m       = HashToScalar(m_input, DST_TSIG_CRED)
```

The explicit `len(attrs)` field prevents length-extension confusion between the expiry and attribute boundaries.

**Credential issuance request (`CredentialRequest` wire type):**

```go
type CredentialRequest struct {
    UserID         []byte
    Attributes     []byte
    KeyShareIndex  uint32   `json:"key_share_index,omitempty"`
    SigningGroupID [32]byte `json:"signing_group_id,omitempty"`
}
```

`KeyShareIndex` and `SigningGroupID` in the HTTP request carry the same values that will be encoded by `EncodePolicyAttrs` into the 36-byte policy prefix of `Credential.Attributes`. The HTTP issuer passes them directly to `IssueCredential`; the resulting credential's `Attributes` field embeds them so the PS signature commits to the signer's group membership. `KeyShareIndex = 0` and a zero `SigningGroupID` mean legacy / no policy binding.

**ZK bundle:** current admission verification uses `CredProof` and `DerivProof`. `UniqueProof` is retained for wire compatibility and not checked. `NonRevProof` is part of the revocation migration path and is not currently accepted when the revocation list is non-empty.

**VerifyCredProof order:** As specified in Section 4.2.

### 8.4 Software Architecture

```
internal/
  crypto/classical/        BLS12-381, PS, Pedersen (credential layer)
  crypto/common/         DSTs, domain separation helpers
  identity/                credential/, pseudonym/, zkproof/
  protocol/coordinator/    Rounds/sessions, admission, FROST orchestration; message handlers
  protocol/frost/          RFC 9591 FROST signing (must be the only signing path; see §12)
  protocol/messages/       Wire types
  protocol/transport/      HTTP; TLS is a **deployment** concern
cmd/
  issuer/                  Offline / dev credential issuance
  coordinator/             HTTP coordinator
  signer/                  Signer client (admission + FROST path)
```

**Implementation:** `internal/protocol/frost` holds the FROST signing implementation (see **§12** and `doc.go`).

---

## 9. Performance Considerations

### 9.1 Overhead Sources

Admission costs dominate **before** FROST: PS + pairings + three Schnorr-style proofs (benchmarks should measure **admission** separately from **FROST**).

### 9.2 Scalability

- **Per round:** \(O(n)\) participants for broadcast/relay patterns.
- **FROST:** Standard round count (2 online rounds + DKG offline if applicable).

### 9.3 Optimization

Batch pairing verification for many π_cred; cache `H_round` per `round_id`.

### 9.4 FROST benchmarks

See `test/benchmark/frost_benchmark_test.go` — keygen, Round 1/2, aggregate, verify — **separate** from admission microbenchmarks.

---

## 10. FROST integration (post-admission)

**Target:** After all signers are **admitted** under pseudonyms, run **FROST** ([RFC 9591]) — two-round threshold Schnorr. **§12** lists what the reference implementation must satisfy to match this spec.

### 10.1 Ciphersuite

The reference implementation uses **FROST(ristretto255, SHA-512)** per RFC 9591 §6.3.

```
contextString = "FROST-RISTRETTO255-SHA512-v1"
```

The five hash functions defined by this ciphersuite:

| Function | Definition | Purpose |
|----------|-----------|---------|
| H1 | `HashToScalar(data, contextString‖"rho")` | Binding factor ρ_i per participant |
| H2 | `HashToScalar(data, contextString‖"chal")` | Schnorr challenge `c = H2(R ‖ PK ‖ msg)` |
| H3 | `HashToScalar(data, contextString‖"nonce")` | Deterministic nonce derivation |
| H4 | `SHA-512(contextString‖"msg"‖m)` | Message digest sub-input |
| H5 | `SHA-512(contextString‖"com"‖data)` | Commitment list digest sub-input |

`HashToScalar` uses Cloudflare's `circl/group.Ristretto255.HashToScalar` (RFC 9380–style). The group is the prime-order Ristretto255 group with scalar field order q.

### 10.2 Protocol phases

**Round 1 — Nonce commitment:**
Each signer i generates a nonce pair `(d_i, e_i)` and publishes commitments `(D_i, E_i) = (d_i·G, e_i·G)`. The coordinator collects the full commitment list `[(i, D_i, E_i)]` sorted by index.

**Binding factor computation (RFC 9591 §4.4):**
```
rho_prefix = SerializeElement(PK) || H4(msg) || H5(encodeCommitmentList(sorted))
ρ_i        = H1(rho_prefix || I2OSP(i, 2))
```
Each participant's binding factor is unique, preventing malicious nonce substitution.

**Group commitment (RFC 9591 §4.5):**
```
R = Σ_j (D_j + ρ_j · E_j)
```

**Challenge (RFC 9591 §4.6):**
```
c = H2(R || PK || msg)
```

**Round 2 — Partial signature:**
Each signer i computes:
```
z_i = d_i + e_i·ρ_i + λ_i·s_i·c
```
where `λ_i` is the Lagrange coefficient for participant i in the signing set `S`, and `s_i` is i's secret key share.

**Aggregation (RFC 9591 §5.3):**
```
z = Σ_i z_i
σ = (R, z)
```

**Verification:**
```
c = H2(R || PK || msg)
R' = z·G − c·PK
Accept iff R' == R
```

### 10.3 Reference implementation model (trusted dealer + distributed rounds)

The normative protocol in §10.2 is **distributed**: each signer holds a key share and runs Round 1 and Round 2 locally. The **reference codebase** follows that for signing rounds, with two documented simplifications:

| Aspect | Ideal deployment (RFC 9591) | Reference implementation |
|--------|-----------------------------|---------------------------|
| Key generation | DKG among signers | **Trusted dealer:** coordinator runs `TrustedDealerKeyGen(t, t)` in `PrepareFROSTKeys` when the admitted count reaches the threshold; shares are delivered to signers over HTTP (`POST /frost/key-share`). |
| Round 1 nonces | Each signer generates locally | **Signers** run `frost.Commit` locally; commitments are posted (`POST /frost/commitment`). Coordinator publishes the full list (`GET /frost/commitment-list`). |
| Round 2 partials | Each signer computes locally | **Signers** run `frost.Sign` locally; partials are posted (`POST /frost/partial-sig`). |
| Aggregation | Any aggregator | **Coordinator** runs `FinalizeDistributedFROSTSigning` (`protocol_flow.go`) after collecting t partial signatures. |
| Signer count | t-of-n (t ≤ n) | **n = t** (exact threshold signing set for this artifact). |

**t-of-t limitation:** `TrustedDealerKeyGen` is called with `(t, t, …)` — threshold equals the total signer count. This is **t-of-t signing, not general t-of-n**. Every admitted signer must participate; there is no tolerance for absent signers once a round starts. A general t-of-n deployment (n > t admitted, any t can sign) would require a different keygen/DKG model and share distribution strategy; that is deferred to future work.

**KeyShareIndex behavior:** in `PrepareFROSTKeys`, credential `KeyShareIndex` is informational only. Actual FROST indices are coordinator-assigned as `1..t` over the selected admitted participants.

**Relay:** The coordinator provides a per-round in-memory relay channel (`MessageTypeRelayForward` / `MessageTypeRelayPoll`) for participants to exchange messages without direct peer-to-peer contact. Payloads and queue depth are bounded by constants in `internal/crypto/common/limits.go`. The relay is not durable: messages are lost if the coordinator restarts before they are polled.

**Message signed:** In the current code path, `msg = session.SessionID` (via `FROSTMessageToSign`) as the round context identifier, unless a deployment overrides it. Production systems should sign an application-defined message agreed by all parties.

**Trigger:** After threshold admission, the coordinator prepares key material (`PrepareFROSTKeys`). Signing completes when each of the t admitted signers has finished the **`participate`** flow (`cmd/signer`) so that partial signatures are aggregated. The legacy **`MessageTypeInputSubmission`** path is **deprecated** (`ProcessInputSubmission` returns `ErrInputSubmissionDeprecated`); it does not run FROST.

**Result wire format:** Stored as JSON with fields:
```json
{"R": "<base64>", "Z": "<base64>", "GPK": "<base64>", "threshold": t, "admitted": n}
```
`R` and `Z` are the Ristretto255 group element and scalar of the final signature. `GPK` is the group public key. `threshold` is the FROST signing threshold t; `admitted` is the total admitted participant count (may equal t in the reference model).

### 10.4 Trusted Dealer vs. DKG — Security Analysis and Future Work

The reference implementation uses trusted-dealer key generation (`TrustedDealerKeyGen`) for FROST shares. This means:

- Admission-layer unlinkability claims are unchanged.
- Signing-layer unforgeability requires an honest-but-curious coordinator that discards key material after distribution.

Pedersen-style DKG removes this trust assumption and is the architectural upgrade path for a deployment that needs malicious-coordinator resilience at the signing layer.

---

### 10.5 Two-curve architecture

The system operates on **two separate elliptic curves**:

| Layer | Curve | Purpose |
|-------|-------|---------|
| Credential / pseudonym / ZK | BLS12-381 | PS signatures, G1/G2/GT pairings, hash-to-curve |
| FROST signing | Ristretto255 | Schnorr threshold signatures |

These two domains are deliberately separate. The credential layer proves *who* is allowed to sign; the FROST layer performs the actual signing. The reference implementation binds policy to the round's FROST key material by requiring all \(t\) admitted signers to share the same `SigningGroupID` (from the credential policy prefix) before `TrustedDealerKeyGen`, storing it in `session.FROSTSigningGroupID`, and having signers verify `KeyShareResponse.SigningGroupID` against their credential before Round 1 (**§12** item 3). Deployments may add further policy beyond that check.

**Coordinator role:** Acts as aggregator (sees all partials). **Neither** aggregator visibility into partials and nonces, **nor** FROST signing-side metadata, is covered by the admission-layer pseudonym guarantee (Section 5.1.7).

---

## 11. Privacy analysis and scope boundaries

### 11.1 Admission layer (unchanged claims)

- **Pseudonym unlinkability across rounds** for the **handles** `pid` under DDH + ROM, **given** visible `K_i` and policy fields (if the coordinator records stable `K_i` values, those values themselves can be used for linkage).

### 11.2 What FROST adds (and does not guarantee)

- **Partial signatures** and **nonce commitments** are **not** idealized as uniformly random pseudonyms; linkage risks depend on FROST instantiation, aggregator model, and whether participants reuse nonces across rounds (forbidden by FROST).
- **Aggregator** learning: if the coordinator aggregates, it sees **all partials** — this is **orthogonal** to admission pseudonyms.

### 11.3 TLS and transport

TLS for HTTP/WebSocket is a **deployment** hardening choice; it does not change TSIG’s cryptographic semantics. Terminates at the coordinator unless the application adds E2E encryption.

---

## 12. Implementation completion criteria

TSIG is **defined** in [TSIG scope](#tsig-scope-normative). For the **reference implementation** to match that definition, the following are **mandatory** (not optional “nice-to-haves”):

1. **Implement** [RFC 9591] FROST (or integrate a vetted library) in `internal/protocol/frost` as the signing implementation.
2. **Wire** coordinator and signer **after** `VerifyAdmissionRequest` into FROST round 1 and round 2 — **signers** run the cryptographic rounds locally (`participate` + `/frost/*`); the coordinator prepares keys (trusted dealer), relays commitments, and aggregates (**§10.3**).
3. **Bind** `SigningGroupID` / credential policy to the FROST group public key — **implemented**: `PrepareFROSTKeys` verifies all t admitted signers share the same `SigningGroupID` (extracted from the credential policy prefix via `DecodePolicyAttrs` at admission); stored in `session.FROSTSigningGroupID`; delivered to signers in `KeyShareResponse.SigningGroupID`; signer rejects mismatches before Round 1. Tests: `TestPrepareFROSTKeys_MatchingGroupID`, `TestPrepareFROSTKeys_MismatchedGroupID`, `TestSigningGroupID_ExtractedAtAdmission`.
4. **Tests and benchmarks** covering admission-only, FROST-only, and **end-to-end** admission → FROST.

**Revocation (\(\pi_{\text{nonrev}}\), Groth16)** is **not** on this list: it is an **extension**. Track it separately; minimal TSIG is complete without it.

**Why FROST:** [RFC 9591], two online rounds, coordinator-shaped round flow, fixed signer indices (§5.1.7, §11 — coordinator still sees signing-side metadata).

---

## 13. Status and references

This document specifies architecture and cryptographic scope only. Build/run instructions, benchmark procedures, and operational deployment guidance belong in `README.md` and project runbooks.

---

**Document Version:** 5.4 (architecture-only revision)
**Last Updated:** 2026-04-28
**Status:** Experimental Research Architecture Specification
**Project Type:** Research — NOT FOR PRODUCTION USE  

**References:**  
- [PS16] D. Pointcheval and O. Sanders, “Short Randomizable Signatures,” CT-RSA 2016.  
- [Gro16] J. Groth, “On the Size of Pairing-based Non-interactive Arguments,” EUROCRYPT 2016.  
- [RFC 9380] “Hashing to Elliptic Curves,” IETF RFC 9380.  
- [RFC 9591] D. Connolly, C. Komlo, I. Goldberg, and C. A. Wood, “The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures,” IETF RFC 9591.  

**Related documents:** [README.md](../README.md).
