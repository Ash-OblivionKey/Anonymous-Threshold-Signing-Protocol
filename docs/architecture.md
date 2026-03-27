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

**Related:** [`README.md`](./README.md), [`project-working.md`](./project-working.md). **Admission + FROST** — below and §§2–11.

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
| Pseudonym + proofs (each signing round) | **Hash-to-curve** [RFC 9380], **Fiat–Shamir** ZK: \(\pi_{\text{cred}}\), \(\pi_{\text{deriv}}\), \(\pi_{\text{unique}}\) (**required**). \(\pi_{\text{nonrev}}\) only if the **revocation extension** is deployed (see below). |
| Signing after admission | **FROST** [RFC 9591] — two-round threshold Schnorr |
| Implementation | **Go**, **Cloudflare Circl** (and dependencies as pinned in `go.mod`) |

**Specification-complete TSIG (minimal, normative):** PS issuance + the three admission proofs above + **FROST** after `AdmissionVerify`. That set is **closed** — it is what “finishing TSIG” means cryptographically.

**Revocation extension (separate, optional at the product level):** Proving non-revocation via SMT + \(\pi_{\text{nonrev}}\) uses **Groth16** in this codebase. You **do not** need Groth16 to deliver minimal TSIG. If you **enable** revocation checking, Groth16 is **required for that extension** — there is no second, weaker path for \(\pi_{\text{nonrev}}\) within this design.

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
    zkproof/             π_cred, π_deriv, π_unique (+ π_nonrev if revocation extension)
  protocol/
    coordinator/         admission, session orchestration, FROST aggregation hooks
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

---

## 1. System Overview

This architecture enables **threshold signing** where signers remain **unlinkable across multiple signing rounds**: a coordinator orchestrating \(t\)-of-\(n\) FROST signing rounds **cannot link which signers participate across rounds** at the **pseudonym** layer, under the same DDH-style argument as for round pseudonyms in this document. **Admission** (who may join a round under policy) is separated from **signing** (FROST nonces, partial signatures, aggregation).

**Cryptographic scope (fixed layers):** The **admission layer** is BLS12-381, Pointcheval–Sanders, and Fiat–Shamir proofs for \(\pi_{\text{cred}}\), \(\pi_{\text{deriv}}\), \(\pi_{\text{unique}}\). **Groth16** appears **only** in the **revocation extension** (\(\pi_{\text{nonrev}}\)), not in minimal TSIG. **FROST** runs on a **prime-order signing curve** ([RFC 9591]); the concrete curve is a **documented implementation parameter** (see `project-working.md`), not an open-ended design space. BLS12-381 is the credential and pseudonym curve; any binding between credential identifiers and the FROST group key must be **specified explicitly** in implementation and policy.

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

**Purpose:** Prove credential validity, correct derivation, and uniqueness without revealing identity.

| Proof | Statement (TSIG semantics) | Protocol |
|-------|---------------------------|----------|
| π_cred | Prover knows `k` with `K = k·G1` **and** holds a valid PS credential whose message `m` binds `K` to issuer policy (**including key-share / group membership**). Same *algebra* as before: randomized PS signature on `m` + Schnorr-in-GT. | PS verify + Schnorr PoK in GT (Section 4.2) |
| π_deriv | `pid = k * H_round` and `K = k * G1` | Schnorr DLog equality |
| π_unique | Same as π_deriv; independent Fiat–Shamir challenge | Schnorr DLog equality |
| π_nonrev | Revocation tag not in SMT | Groth16 (**only if** revocation extension is enabled; not part of minimal TSIG) |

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
       |                   Generate (pi_cred, pi_deriv,    |
       |                             pi_unique [, pi_nonrev]) |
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
4. **Key consistency:** `K` equal across `CredProof`, `DerivProof`, `UniqueProof`.
5. **`π_deriv` / `π_unique`:** Schnorr verification; verifier recomputes `H_round = HashToG1(round_id, DST_TSIG_PSEUDONYM)`.
6. **Policies:** Expiry, attributes, **group / share-index** policy if encoded in `attrs`.
7. **`π_nonrev`** if revocation list non-empty.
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

**K cross-proof consistency (Step 4 of `VerifyZKProof`):** All three proofs in the bundle (π_cred, π_deriv, π_unique) each embed a `KeyCommitment` field carrying `K = k·G₁`. `VerifyZKProof` serializes all three and compares them with `crypto/subtle.ConstantTimeCompare` before accepting the bundle. Without this check, an adversary could present a valid π_cred for key `k₁` alongside valid π_deriv / π_unique for a different key `k₂` — each proof would pass in isolation but together they would not represent a coherent credential holder.

### 4.3 Derivation Proof π_deriv

Proves `pid = k * H_round` and `K = k * G1`. Verifier recomputes `H_round = HashToG1(round_id, DST_TSIG_PSEUDONYM)`.

### 4.4 Uniqueness Proof π_unique

Same algebraic statement as π_deriv with an independent Fiat–Shamir domain (`DST_CHALLENGE_UNIQUE`). **Sybil resistance within a round** is enforced by the coordinator’s duplicate-`pid` map; π_unique does not prove a strictly stronger relation than π_deriv.

### 4.5 Non-Revocation Proof π_nonrev (revocation extension only)

Applies **only** when the deployment enables revocation checking. **Groth16 + SMT** is the defined path for \(\pi_{\text{nonrev}}\) here — there is no “light” alternative within this specification.

#### 4.5.1 Revocation structure

Revoked credentials are stored in a **Sparse Merkle Tree (SMT)** with **depth 256**. The tree has 2²⁵⁶ possible leaf positions — effectively unlimited — so collisions on revocation IDs are computationally impossible. Most leaves are empty. Each revoked credential occupies exactly one leaf.

The **revocation tag** for a credential is derived as:

```
revocationTag = SHA-256(K || epochSalt || DST_TSIG_REVOKE)
```

where `K` is the 48-byte compressed G1 key commitment and `epochSalt` is a 32-byte per-epoch random value. The epoch salt prevents replay of non-revocation proofs across revocation epochs. The coordinator publishes the SMT root (32 bytes) at the start of each epoch.

A signer proves non-revocation by demonstrating knowledge of a valid **Merkle non-membership path** — a sequence of 256 sibling hashes leading from an **empty leaf** at position `revocationTag` to the published root. This is proven **inside a ZK-SNARK** so the verifier learns nothing about the signer's identity.

#### 4.5.2 Circuit structure

The non-revocation circuit (`internal/identity/zkproof/nonrevocation_zk.go`) is a **Groth16 circuit over BLS12-381**.

**Public inputs (112 bytes total):**

| Field | Size | Meaning |
|-------|------|---------|
| `KeyCommitment` | 48 bytes | K = k·G₁ (links proof to credential) |
| `EpochSalt` | 32 bytes | Epoch-specific salt (anti-replay) |
| `MerkleRoot` | 32 bytes | Published SMT root for this epoch |

**Secret inputs (private witness):**

| Field | Size | Meaning |
|-------|------|---------|
| `Siblings[256]` | 256 × 32 bytes | Sibling hashes for the 256-level Merkle path |

**Circuit logic:**

1. Compute `tag = SHA-256(KeyCommitment || EpochSalt || DST_TSIG_REVOKE)` inside the circuit.
2. Decompose `tag` into 256 bits (LSB first) — one bit per tree level.
3. Walk 256 levels: at each level, use the bit to select left/right, then compute `SHA-256(0x01 || left || right)`.
4. Assert the final hash equals `MerkleRoot`.

The proof establishes: “I know 256 sibling hashes that, combined with my revocation tag, reconstruct the published root, and the leaf at my tag position is empty (zero-hash).”

#### 4.5.3 Constraint count

SHA-256 is not ZK-friendly. Implementing it as a gnark circuit requires approximately **50,000 R1CS constraints** per invocation. The circuit executes SHA-256 once for the initial tag computation and once per tree level:

```
1 SHA-256 (compute tag)              ≈    50,000 constraints
256 SHA-256 (one per Merkle level)   ≈ 12,800,000 constraints
Bit decomposition + select gadgets   ≈    485,000 constraints
─────────────────────────────────────────────────────────────
Total                                ≈ 13,335,445 constraints
```

This matches the output reported by gnark at compile time (`nbConstraints=13335445`).

**Depth-vs-cost tradeoff:** Reducing depth to 32 would yield ~1.6M constraints (8× smaller, significantly faster setup and proving) but limits the tree to 2³² ≈ 4 billion entries. Depth 256 gives unlimited practical capacity at the cost of ~30–46 GB RAM during one-time trusted setup. The depth is a **deployment parameter** — the circuit must be recompiled if changed.

#### 4.5.4 Curve choice

The circuit is instantiated over **BLS12-381** — the same curve used for PS credentials and pseudonyms throughout the admission layer. This means:

- The 48-byte `KeyCommitment` (a G₁ point on BLS12-381) is passed directly as a public circuit input without re-encoding or cross-curve translation.
- The verifier shares field arithmetic with the rest of the ZK bundle, keeping the verifying key compact (~few KB).
- The prover (signer) uses the same elliptic curve library (`gnark-crypto/ecc/bls12381`) as the rest of the credential layer.

#### 4.5.5 Trusted setup artifacts

Groth16 requires a one-time **trusted setup** (Common Reference String generation). Three artifacts are produced:

| File | Contents | Size | Used by |
|------|----------|------|---------|
| `r1cs.bin` | Compiled R1CS constraint system (13.3M constraints) | ~MB | Prover + verifier |
| `pk.bin` | Proving key — SRS points proportional to circuit size | ~1–2 GB | Prover (signer) only |
| `vk.bin` | Verifying key — constant size | ~KB | Verifier (coordinator) only |

The setup generates random “toxic waste” scalars, uses them to produce `pk` and `vk`, and must then discard them. If the toxic waste is recovered, an adversary could forge non-revocation proofs. In the reference implementation, setup is performed locally via `groth16.Setup` (single-party CRS). A production deployment should use an **audited multi-party computation ceremony**.

**RAM requirement:** ~30–46 GB peak during `groth16.Setup` for 13.3M constraints on BLS12-381. Setup runs once per machine; subsequent proof generation and verification use the cached artifacts and require only a few hundred MB.

**Integrity:** `pk.bin` is accompanied by `pk.sha256`; the key loader verifies the SHA-256 checksum before use (`nonrevocation_groth16_keys.go:tryLoadGroth16Keys`).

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

**Limitations:**
- Cannot forge credentials without issuer key.
- Cannot break DDH in G1 or ROM modelling for **admission** proofs.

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

- **Trusted-dealer key generation:** The coordinator runs `TrustedDealerKeyGen` to produce key shares and distributes each share to its signer via `POST /frost/key-share`. Signers hold their own secret share and execute Round 1 (`POST /frost/commitment`) and Round 2 (`POST /frost/partial-sig`) locally; the coordinator only aggregates. Treat the coordinator as **fully trusted** for key distribution integrity (trusted-dealer model); a DKG-based alternative is deferred to future work.
- **Groth16 non-revocation:** Proving/verifying keys are produced by local `groth16.Setup` (per-machine CRS). A real deployment should use an **audited or multi-party** trusted setup. On disk, `pk.bin` is accompanied by `pk.sha256`; the loader verifies the hash, but **filesystem access control** remains essential.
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
| `DST_CHALLENGE_UNIQUE` | `UMPC_BLS12381_XMD:SHA-256_CHALLENGE_UNIQUE_` | Fiat–Shamir challenge for π_unique |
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

**ZK bundle:** `CredProof`, `DerivProof`, `UniqueProof` are **always** present for admission; `NonRevProof` is present **iff** the revocation extension is used.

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
  protocol/transport/      HTTP; TLS is a **deployment** concern (see `project-working.md`)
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
| Key generation | DKG among signers | **Trusted dealer:** coordinator runs `TrustedDealerKeyGen(t, n)` in `PrepareFROSTKeys` when the admitted count reaches the threshold; shares are delivered to signers over HTTP (`POST /frost/key-share`). |
| Round 1 nonces | Each signer generates locally | **Signers** run `frost.Commit` locally; commitments are posted (`POST /frost/commitment`). Coordinator publishes the full list (`GET /frost/commitment-list`). |
| Round 2 partials | Each signer computes locally | **Signers** run `frost.Sign` locally; partials are posted (`POST /frost/partial-sig`). |
| Aggregation | Any aggregator | **Coordinator** runs `FinalizeDistributedFROSTSigning` (`protocol_flow.go`) after collecting t partial signatures. |
| Signer count | t-of-n (t ≤ n) | **n = t** (exact threshold signing set for this artifact). |

**Message signed:** `msg = session.SessionID` (via `FROSTMessageToSign`), unless a deployment overrides it. Production systems should sign an application-defined message agreed by all parties.

**Trigger:** After threshold admission, the coordinator prepares key material (`PrepareFROSTKeys`). Signing completes when each of the t admitted signers has finished the **`participate`** flow (`cmd/signer`) so that partial signatures are aggregated. The legacy **`MessageTypeInputSubmission`** path is **deprecated** (`ProcessInputSubmission` returns `ErrInputSubmissionDeprecated`); it does not run FROST.

**Result wire format:** Stored as JSON with fields:
```json
{"R": "<base64>", "Z": "<base64>", "GPK": "<base64>", "threshold": t, "admitted": n}
```
`R` and `Z` are the Ristretto255 group element and scalar of the final signature. `GPK` is the group public key. `threshold` is the FROST signing threshold t; `admitted` is the total admitted participant count (may equal t in the reference model).

### 10.4 Two-curve architecture

The system operates on **two separate elliptic curves**:

| Layer | Curve | Purpose |
|-------|-------|---------|
| Credential / pseudonym / ZK | BLS12-381 | PS signatures, G1/G2/GT pairings, hash-to-curve |
| FROST signing | Ristretto255 | Schnorr threshold signatures |

These two domains are deliberately separate. The credential layer proves *who* is allowed to sign; the FROST layer performs the actual signing. The reference implementation binds policy to the session’s FROST key material by requiring all \(t\) admitted signers to share the same `SigningGroupID` (from the credential policy prefix) before `TrustedDealerKeyGen`, storing it in `session.FROSTSigningGroupID`, and having signers verify `KeyShareResponse.SigningGroupID` against their credential before Round 1 (**§12** item 3). Deployments may add further policy beyond that check.

**Coordinator role:** Acts as aggregator (sees all partials). **Neither** aggregator visibility into partials and nonces, **nor** FROST signing-side metadata, is covered by the admission-layer pseudonym guarantee (Section 5.1.7).

---

## 11. Privacy analysis and scope boundaries

### 11.1 Admission layer (unchanged claims)

- **Pseudonym unlinkability across rounds** for the **handles** `pid` under DDH + ROM, **given** visible `K_i` and policy fields (same limitation as in §11: coordinator can link by **`K_i`** if it records it).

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

**Why FROST:** [RFC 9591], two online rounds, coordinator-shaped session flow, fixed signer indices (§5.1.7, §11 — coordinator still sees signing-side metadata).

---

**Document Version:** 5.1 (TSIG = admission + FROST; distributed signing rounds)  
**Last Updated:** 2026-03-27  
**Status:** Experimental Research Architecture Specification  
**Project Type:** Research — NOT FOR PRODUCTION USE  

**References:**  
- [PS16] D. Pointcheval and O. Sanders, “Short Randomizable Signatures,” CT-RSA 2016.  
- [Gro16] J. Groth, “On the Size of Pairing-based Non-interactive Arguments,” EUROCRYPT 2016.  
- [RFC 9380] “Hashing to Elliptic Curves,” IETF RFC 9380.  
- [RFC 9591] D. Connolly, C. Komlo, I. Goldberg, and C. A. Wood, “The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures,” IETF RFC 9591.  

**Related documents:** [README.md](../README.md), [project-working.md](./project-working.md).
