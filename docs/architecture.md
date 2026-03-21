# UMPC Architecture and Security Model

**Research-oriented artifact — not for production deployment.** This document supports **cryptographic and systems claims** for **peer-reviewed publication**: it specifies constructions and assumptions under which the implementation should be interpreted. Operational security (hardening, compliance, abuse prevention) is **out of scope** unless explicitly stated.

This document describes the architecture, security model, threat model, and implementation details for Unlinkable Multi-Party Computation (UMPC).

**Related:** **Implementation walkthrough (code paths, engines, env)** — [`project-working.md`](./project-working.md). **Coordinator-blind MPC roadmap** — [`mpc-coordinator-privacy-roadmap.md`](./mpc-coordinator-privacy-roadmap.md). **MPC threat model (relay)** — [`threat-model-mpc.md`](./threat-model-mpc.md). **Publication / evaluation checklist** — [`publication-evaluation-plan.md`](./publication-evaluation-plan.md). **Phases 0–1 + TLS** — [`phases-0-and-1.md`](./phases-0-and-1.md) (topology/dealer/max-min decisions, Phase 1.1–1.3 closure, HTTPS flags). **Reviewer one-pager** — [`reviewer-one-pager-mpc.md`](./reviewer-one-pager-mpc.md). **Phase 5 future work** — [`phase5-future-work.md`](./phase5-future-work.md).

---

## Table of Contents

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
10. [Future Work: Post-Quantum Security](#10-future-work-post-quantum-security)

---

## 1. System Overview

The **Unlinkable MPC (UMPC)** architecture enables secure multi-party computation where participants remain unlinkable across multiple computation sessions.

### 1.1 Core Components

- **Credential Issuer (CI)**: Issues anonymous credentials (offline, one-time)
- **Participant Client (PC)**: Handles credential storage, pseudonym derivation, ZK proof generation
- **Coordinator (CO)**: Orchestrates sessions, verifies proofs, enforces policies
- **MPC Engine (ME)**: Executes MPC protocol using pseudonyms as identifiers

### 1.2 Key Design Principles

1. **Strict Identity Separation**: CI is the only entity that sees real identities
2. **Minimal Overhead**: Only the ZK layer adds cost; the MPC execution path remains unchanged
3. **Auditability**: Coordinator can enforce policies without learning identities
4. **Compatibility**: Works with existing MPC frameworks (plug-and-play)

---

## 2. Architectural Layers

### 2.1 Layer 1 — Credential Management

**Purpose:** Enable authentication without identity revelation.

- **Credential Issuance**: Pointcheval-Sanders (PS) signatures [PS16] on BLS12-381
- **Credential Structure**: `cred_i = (k_i, K_i, m_i, attr_i, sigma_i, pp)` where `K_i = k_i * G1`
- **Revocation**: Sparse Merkle Tree (SMT) with ZK non-membership proofs (Groth16 SNARK)

### 2.2 Layer 2 — Session Pseudonymization

**Purpose:** Generate one unlinkable pseudonym per session.

- **Derivation**: `pid_{i,sid} = k_i * H_sid` where `H_sid = HashToG1(msg=sid, DST=DST_UMPC_PSEUDONYM)` [RFC 9380]
- **Encoding**: 48 bytes (compressed BLS12-381 G1 point)
- **Properties**: Unlinkable across sessions (DDH-hard), deterministic for a given `(k_i, sid)`, Sybil-resistant

### 2.3 Layer 3 — Zero-Knowledge Validation

**Purpose:** Prove credential validity, correct derivation, and uniqueness without revealing identity.

| Proof | Statement | Protocol |
|-------|-----------|----------|
| pi_cred | Prover knows `m` such that `(sigma_1', sigma_2')` is a valid randomized PS signature on `m`; `m` binds to `K` via issuance (Section 4.2) | PS verify on `sigma'` + Schnorr PoK in GT |
| pi_deriv | `pid = k * H_sid` and `K = k * G1` for the same `k` | Schnorr DLog equality |
| pi_unique | Same statement as pi_deriv; independent Fiat–Shamir challenge (`DST_CHALLENGE_UNIQUE`) — not a second *cryptographic* guarantee (Section 4.4) | Schnorr DLog equality |
| pi_nonrev | Credential revocation tag is not in the SMT | Groth16 SNARK (optional) |

### 2.4 Layer 4 — MPC Input Preparation

**Purpose:** Prepare participant inputs for MPC while remaining unlinkable.

- Secret sharing (Shamir over field25519)
- Share tagging with pseudonyms
- Optional input validity proofs

### 2.5 Layer 5 — MPC Execution

**Purpose:** Compute a function over participant inputs using session pseudonyms as identifiers, without the coordinator learning individual inputs.

**Current implementation (Phases 0–3 complete):** Coordinator = blind relay; participant engines run locally.

| Component | Location | Notes |
|-----------|----------|-------|
| `ParticipantEngine` interface | `internal/protocol/participant/engine.go` | Typed contract; frozen before Phase 2 |
| `SumParticipantEngine` | `internal/protocol/participant/sum_engine.go` | Sum + average; 2-round additive sharing; range-checked |
| `ProductParticipantEngine` | `internal/protocol/participant/product_engine.go` | Product; n-round Beaver triple multiplication |
| `RelayRouter` | `internal/protocol/coordinator/relay.go` | Coordinator-side pure relay; no MPC arithmetic |
| Relay wire types | `internal/protocol/messages/relay.go` | `MPCRelayMessage`, `SessionReadyNotification`, poll types |
| Field helpers | `internal/protocol/mpc/field_export.go` | Exported field arithmetic, `SplitAdditiveShares`, `GenerateAdditiveBeaverShares`, `ValidateInputRange` |

**Protocol (sum / average — 2 rounds):**

1. Round 0: Each participant i splits x_i into n additive shares; unicasts share j to participant j via coordinator relay.
2. Round 1: Each participant j computes local_j = Σ received shares and broadcasts it.
3. Result: Σ local_j = Σ x_i. For average: multiply sum by modular inverse of n.

**Protocol (product — n+1 rounds):**

1. Round 0: Input sharing (same as sum).
2. Rounds 1..n-1: Sequential Beaver triple multiplications. Each round: broadcast masked differences (d, e); compute new running-product share locally.
3. Round n: Broadcast final product share for reconstruction.

**Privacy properties:**

- **Coordinator:** Sees relay payloads at the application layer (random additive shares in round 0; public (d, e) masks in product rounds). Cannot reconstruct any individual input from round-0 payloads alone. **Wire confidentiality** for observers on the network path requires **optional TLS** (`docs/phases-0-and-1.md` §1.3); HTTPS still terminates at the coordinator, so the CO process sees plaintext relay payloads unless you add **end-to-end** encryption to participants (not implemented).
- **Participants:** Each sees only one additive share per peer input (semi-honest model).
- See [`threat-model-mpc.md`](./threat-model-mpc.md) for the full security analysis, assumptions, and what is NOT guaranteed.

**Legacy engines (research / testing only):**

- `SecureMPCEngine` — sum/avg privacy-preserving; max/min/product reconstruct secrets in standard mode. `UMPC_MALICIOUS_MPC=1` enables MAC-authenticated paths.
- `PlaceholderMPCEngine` — reconstructs all secrets. **Not input-private.** Requires `UMPC_ALLOW_INSECURE_MPC=1`.

**Max / min:** Deferred; requires secure comparison circuits (Phase 3+ future work). See Decision 0.3 in [`phases-0-and-1.md`](./phases-0-and-1.md).

---

## 3. End-to-End Protocol Flow

```
     Issuer                Participant                Coordinator
       |                       |                           |
       |--- cred_i = PS.Sign(sk, m_i) -->|                 |
       |                       |                           |
       |                       |--- Session Announcement --|
       |                       |                           |
       |                   Derive pid = k_i * H_sid        |
       |                   Generate (pi_cred, pi_deriv,    |
       |                             pi_unique, pi_nonrev) |
       |                       |                           |
       |                       |--- (pid, ZK proofs) ----->|
       |                       |                           |
       |                       |     Verify all proofs     |
       |                       |     Check duplicates      |
       |                       |                           |
       |                       |<-- Admission Response ----|
       |                       |                           |
       |                       |-- Relay: Round 0 shares -->|-- (forward) --> Peers
       |                       |                           |
       |                       |<- Relay: Peer shares ---  |
       |                       |                           |
       |                       | (Run MPC rounds locally)  |
       |                       |-- Relay: Round 1+ msgs -->|-- (forward) --> Peers
       |                       |                           |
       |                       |<- Relay: Peer msgs -----  |
       |                       |                           |
       |                       |<-- Result Distribution ---|
```

1. **Credential Issuance** (one-time, offline): User authenticates to Issuer, receives PS credential
2. **Session Initialization**: Coordinator announces session with parameters (function, participant bounds, deadline)
3. **Pseudonym + ZK Proof Generation**: Participant derives session pseudonym, generates proof bundle
4. **Validation and Admission**: Coordinator runs `AdmissionVerify` (Section 3.1): cheap checks first (duplicate `pid`), then ZK verification, then policy checks
5. **MPC Input Submission**: Participants submit Shamir secret-shared inputs tagged with pseudonyms
6. **MPC Execution**: Engine computes on shares without reconstructing individual inputs
7. **Result Distribution**: Coordinator distributes result to participants by pseudonym

### 3.1 Coordinator Admission Algorithm

Consolidated verifier for one admission request. **Reference implementation:** `internal/protocol/coordinator/admission.go` (`VerifyAdmissionRequest`).

**Data structure (per session):** `session.Participants` is a map keyed by the 48-byte compressed encoding of `pid` (string key). Duplicates are **per session**, not global across sessions.

**Ordering (security + performance):** The coordinator performs **duplicate pseudonym** and session-state checks (session open, not full, deadline, duplicate `pid` key) **before** expensive ZK verification. This avoids wasting pairings on requests that will be rejected anyway; the authoritative `AddParticipant` re-checks atomically under lock to prevent races. Rejected requests return an explicit admission response with `Accepted: false` and a `Reason` string (not a silent drop).

**Algorithm `AdmissionVerify` (conceptual):**

1. Verify `sid` in the request matches the session; reject otherwise.
2. **Duplicate / session checks:** If `pid` (as 48-byte key) is already in `session.Participants`, or session is full / closed / past deadline, reject with reason (no admission).
3. **`π_cred`:** Run `VerifyCredProof` in the **exact order** given in Section 8.3 (steps 0–4: identity check, context match, message binding, `PSVerify`, Schnorr-in-`GT`). Do not reorder (Schnorr before `PSVerify` breaks soundness).
4. **Key consistency:** `K` byte-equal across `CredProof`, `DerivProof`, `UniqueProof` (before interpreting `π_deriv` / `π_unique` as referring to the same credential).
5. **`π_deriv` and `π_unique`:** Schnorr verification with `DST_CHALLENGE_DERIV` / `DST_CHALLENGE_UNIQUE`. Each verifier recomputes `H_sid = HashToG1(sid, DST_UMPC_PSEUDONYM)` from the session/request `sid` only — `H_sid` is never taken as an unconstrained prover-supplied input.
6. **Policies:** Credential not expired; attributes match session policy if required.
7. **π_nonrev** (if revocation list non-empty): Groth16 / SMT verification.
8. **Admit:** Insert `pid` into `session.Participants` under lock (atomic re-check of duplicates and capacity).

**Note:** `expiry` and `attrs` are carried in the **admission request** and **must** match the values embedded in `pi_cred` (`CredentialExpiry`, `CredentialAttributes` in the proof struct) and the credential issuance-time message. The issuer does not run admission; the coordinator obtains these fields from the participant’s signed request, not from private issuer state.

---

## 4. Cryptographic Construction

### 4.1 Pointcheval-Sanders Signatures [PS16]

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

**Randomization** (critical for unlinkability):
```
t  <-- random non-zero scalar
sigma' = (t * sigma_1, t * sigma_2)
```

Verification is preserved by bilinearity without knowing `t`:
```
e(t * sigma_1, X + m * Y) = e(sigma_1, X + m * Y)^t = e(sigma_2, G2)^t = e(t * sigma_2, G2)
```

### 4.2 Credential Proof pi_cred — PS Proof of Knowledge in GT

The credential proof proves knowledge of the signed message `m` such that the **randomized** signature `(sigma_1', sigma_2')` is a valid PS signature on `m` under `(X, Y)`, without revealing `m`, the original signature, or the randomization factor `t`.

**Critical:** The Schnorr-in-`GT` step alone proves knowledge of *some* `m` such that `V = e(sigma_1', Y)^m` for `V = e(sigma_2', G2) / e(sigma_1', X)`. It does **not** by itself guarantee that `(sigma_1', sigma_2')` is a well-formed PS signature. The verifier must therefore (a) **bind** `m` to the key commitment `K` used across the proof bundle, and (b) **verify PS** on `(sigma_1', sigma_2')` for that `m` before accepting the Schnorr response.

**Public inputs:** pseudonym `pid`, randomized signature `(sigma_1', sigma_2')`, key commitment `K`, credential attributes `attr`, expiry, `messageHash` (or recomputation inputs), session ID `sid`, issuer public key `(X, Y)`.

**Witness:** message scalar `m` (must satisfy issuance binding below).

**Binding (credential message).** At issuance, `m = HashToScalar(K || expiry || attrs)` (see Section 8.1). The `MessageHash` field in the proof carries the 32-byte encoding of `m`. The proof also embeds **`CredentialExpiry`** and **`CredentialAttributes`** (same encoding as in `BuildCredentialMessageInput`). The verifier must require these to match the admission request’s `expiry` and `attrs`, then recompute `m` from `(K, expiry, attrs)` and check `MessageHash`. This ties `pi_cred` to the same `K` as `pi_deriv` / coordinator checks: an adversary cannot mix a foreign `pi_cred` with their own `K`.

**Fiat–Shamir binding.** The challenge includes an explicit suffix **`expiry`** (8-byte big-endian) and **`attrs`** (4-byte length + bytes), aligned with the non-`K` portion of the credential message preimage, so `expiry` and `attrs` are bound to the transcript without relying on collision resistance of `HashToScalar` alone. `messageHash` remains in the hash input as the committed scalar.

**Prover (Schnorr-style in GT):**

1. **Setup.** Randomize `sigma' = (t * sigma_1, t * sigma_2)` with fresh `t` (never revealed).

2. Let `V = e(sigma_2', G2) / e(sigma_1', X)`. If `(sigma_1', sigma_2')` is a valid randomized PS signature on `m`, then `V = e(sigma_1', Y)^m`.

3. **Commit.** Prover picks random `u`, computes `A = e(sigma_1', u * Y)`.

4. **Challenge.** Fiat-Shamir:
   ```
   c = HashToScalar(pid || sigma_1' || sigma_2' || A || K || expiry(8) || len(attrs)||attrs || messageHash || sid, DST_CHALLENGE_CRED)
   ```

5. **Response:** `s = u + c * m`.

**Verifier (required order):**

0. **Non-trivial `sigma_1'`.** Reject if `sigma_1'` is the identity in `G1`. Otherwise `e(sigma_1', Y)` is trivial (identity in `GT`) and the Schnorr relation is meaningless; PS verification would also be vacuous for identity points.

1. **Context match:** Require `CredentialExpiry` / `CredentialAttributes` in the proof to match the verifier-supplied `expiry` and `attrs` (from the admission request).

2. **Message binding:** Compute `m` from `(K, expiry, attrs)` and check it matches `MessageHash`.

3. **PS verification on the randomized signature:**
   ```
   e(sigma_1', X + m * Y) == e(sigma_2', G2)
   ```
   **Note:** With `V := e(sigma_2', G2) / e(sigma_1', X)`, the identity `e(sigma_2', G2) = e(sigma_1', X) · V` in `GT` holds *by definition* of `V` for any `sigma'` — it is not a substitute for the PS equation. The PS check is what constrains `(sigma_1', sigma_2')` to a valid signature on `m`.

4. Recompute `c` as the prover did.

5. **Schnorr verification:** With `V = e(sigma_2', G2) / e(sigma_1', X)`, check:
   ```
   e(sigma_1', s * Y) == A * V^c
   ```

**Correctness (Schnorr step):** `e(sigma_1', s * Y) = e(sigma_1', Y)^s = e(sigma_1', Y)^(u + c*m) = A * V^c`.

**Soundness sketch:** Under ROM, the Schnorr proof is sound for the relation `V = e(sigma_1', Y)^m` *given* that `(sigma_1', sigma_2')` is a valid PS signature on `m` (step 3) and `sigma_1'` is non-identity (step 0). EUF-CMA for PS ensures an adversary cannot forge such a pair for the issuer’s key except with negligible probability. Binding (steps 1–2) aligns `m` with the `K` proven in `pi_deriv`.

**Key property:** The randomization factor `t` is never disclosed. Different sessions produce independent-looking `(sigma_1', sigma_2')` pairs, preventing cross-session linkage.

### 4.3 Derivation Proof pi_deriv — Schnorr DLog Equality

Proves that the pseudonym `pid` and key commitment `K` share the same discrete logarithm `k`:
```
pid = k * H_sid    and    K = k * G1
```

**Verifier-side `H_sid`:** The verifier recomputes `H_sid = HashToG1(sid, DST_UMPC_PSEUDONYM)` from the **session identifier** `sid` (same inputs as pseudonym derivation, Section 4.6). It does **not** trust a separate prover-supplied `H_sid` point. The Fiat–Shamir challenge includes `K`; the coordinator still enforces one `K` across `CredProof` and `DerivProof` (Section 3.1, step 4) so `π_deriv` cannot be paired with an unrelated `π_cred`.

**Protocol (standard Schnorr DLog equality):**

1. Prover picks random `u`, computes `a_pid = u * H_sid`, `a_key = u * G1`
2. `c = HashToScalar(pid || a_pid || a_key || K || sid, DST_CHALLENGE_DERIV)`
3. `r = u + c * k`
4. Verifier checks: `r * H_sid == a_pid + c * pid` and `r * G1 == a_key + c * K` using recomputed `H_sid`.

### 4.4 Uniqueness Proof pi_unique

Structurally identical to `pi_deriv` but uses `DST_CHALLENGE_UNIQUE` instead of `DST_CHALLENGE_DERIV`. It proves the **same** statement (`pid = k * H_sid` and `K = k * G1` for one `k`). It does **not** add a distinct security property beyond an independent Fiat–Shamir challenge (domain separation between two transcripts). **Sybil resistance** in one session comes from: fixed `k`, fixed `H_sid` ⇒ a single `pid = k * H_sid`; `pi_deriv` proves correct derivation; **duplicate `pid` detection** catches two submissions. Implementations may retain `pi_unique` for legacy wire formats or to keep two independent challenge oracles; minimal deployments could omit it only if the protocol stack is adjusted accordingly.

### 4.5 Non-Revocation Proof pi_nonrev (Optional)

Groth16 ZK-SNARK proving that the credential's revocation tag is not a member of the revocation Sparse Merkle Tree. The circuit hashes `SHA256(K || epochSalt || DST_UMPC_REVOKE)` (same preimage as `credential.computeRevocationTagSHA256`) and walks the SMT path, proving the leaf is empty.

**`epochSalt` (32 bytes):** Public **epoch** value for revocation-tag derivation. It is **not** a per-credential secret. The coordinator (or the entity maintaining the revocation list) chooses `epochSalt`, stores it on `RevocationList` (`SetEpochSalt`), and publishes it with the list / signed snapshot so all parties use the same salt when mapping `K` to `rev_tag`. The `NonRevProof` carries `EpochSalt`; verification requires it to match `RevocationList.EpochSalt()`. A zero salt corresponds to `ComputeRevocationIDFromKeyCommitment` (default credential `CredentialID` at issuance); a non-zero salt requires `ComputeRevocationIDFromKeyCommitmentWithSalt` for tag alignment with that epoch. The issuer does not need to embed `epochSalt` in the credential object unless your deployment ties issuance to a fixed epoch.

### 4.6 Pseudonym Derivation

RFC 9380 hash-to-curve separates the **message** from the **DST**. Use a dedicated tag for pseudonyms:

```
H_sid = HashToG1(msg = sid, DST = DST_UMPC_PSEUDONYM)
pid   = k_i * H_sid
```

Do not concatenate `DST` into `msg` and also pass the same byte string as the `DST` parameter — that duplicates the domain-separation role of RFC 9380’s internal `expand_message_xmd` step.

**Unlinkability argument:** For two sessions `sid_1 != sid_2`, `H_{sid_1}` and `H_{sid_2}` are independent random G1 elements (random oracle model). Hiding whether the same `k` is used in `pid_1 = k * H_{sid_1}` and `pid_2 = k * H_{sid_2}` is captured by the same-scalar / two-base game in Section 5.1.1 (not the generic “single DDH tuple” formulation).

---

## 5. Security Model

### 5.1 Security Properties

#### 5.1.1 Identity Obliviousness

Coordinator's view of pseudonyms in different sessions is computationally indistinguishable from random.

**Formal Definition:**
```
For any PPT adversary A, any two sessions sid_1, sid_2:
|Pr[A(View_CO(sid_1), View_CO(sid_2)) = 1] - Pr[A(R_1, R_2) = 1]| <= negl(lambda)
```

**Reduction (informal):** Linking two pseudonyms across sessions amounts to deciding whether the same secret scalar `k` was used with two independent bases `H_1 = H(sid_1)`, `H_2 = H(sid_2)`. Consider the game: given `(H_1, P_1, H_2, P_2)` where either (i) `P_1 = k * H_1` and `P_2 = k * H_2` for a single `k`, or (ii) `P_1 = k_1 * H_1` and `P_2 = k_2 * H_2` for independent uniform `k_1, k_2` — distinguish the two cases. This is a standard two-base / “same-scalar” DDH-style problem and is implied by DDH in G1 (BLS12-381): a generic `(g, g^a, g^b, g^{ab})` vs `(g, g^a, g^b, g^c)` distinguisher is not the direct game here; the correct statement is hardness of linking `(k * H_1, k * H_2)` across independent `H_i`.

#### 5.1.2 Sybil Resistance

Each valid credential can generate at most one pseudonym per session:
- For fixed `sid`, `H_sid` is fixed; for one credential, `k` is fixed, so `pid = k * H_sid` is uniquely determined.
- `pi_cred` binds `m` to `K`; `pi_deriv` proves `pid` and `K` share the same `k`; the coordinator requires matching `K` across proofs (Section 4.2).
- **Duplicate detection:** Per-session map from 48-byte compressed `pid` to participant record (Section 3.1). Checked before expensive ZK verification in the fast path; **authoritatively** re-checked when inserting under lock. Two submissions with the same `pid` in one session cannot both succeed.
- `pi_unique` duplicates the derivation proof with a different DST (Section 4.4); primary Sybil resistance is not from “two proofs” but from uniqueness of `pid` given `(k, H_sid)` plus duplicate checks.

#### 5.1.3 Credential Unforgeability

PS signatures provide EUF-CMA security under the GGM/q-MSDH assumption [PS16]. An adversary without the issuer's secret key `(x, y)` cannot produce a valid signature on any message.

#### 5.1.4 Honest-Verifier Zero-Knowledge and Fiat–Shamir

- **pi_cred:** The Schnorr-in-`GT` layer is **honest-verifier zero-knowledge (HVZK)** (standard Schnorr simulation for fixed statement). The **full** verifier also runs PS verification and message binding, which the simulator must treat as in the honest verifier’s distribution; the combined protocol is not claimed as full “zero-knowledge” against arbitrary malicious verifiers in this document. **Fiat–Shamir** yields **computational zero-knowledge** in the **random oracle model** for the NIZK form.
- **pi_deriv, pi_unique:** Standard Schnorr HVZK; Fiat–Shamir → computational ZK in ROM.

#### 5.1.5 Proof Malleability (Within Session)

A valid transcript binds to `sid` and to the Fiat–Shamir challenge inputs (including `expiry` and `attrs` for `pi_cred`). **Within-session malleability:** Changing any commitment or response without re-rolling the challenge breaks verification. **Replay across sessions** is prevented by `sid` in `pi_deriv` / `pi_unique` challenges and in `pi_cred`. Reusing a proof bundle for another session is not expected to verify. A full formal proof of non-malleability is out of scope for this spec; the ROM + binding hashes are the intended design.

#### 5.1.6 Auditability

Coordinator can verify credential validity and detect policy violations without learning participant identities.

### 5.2 Cryptographic Assumptions

| Assumption | Used by | Standard |
|------------|---------|----------|
| DDH in G1 (BLS12-381) | Pseudonym unlinkability | Standard |
| Random Oracle Model | Hash-to-curve, Fiat-Shamir | Standard |
| GGM / q-MSDH | PS signature unforgeability | [PS16] |
| Knowledge-of-exponent (Groth16) | pi_nonrev | [Gro16] |

---

## 6. Threat Model

### 6.1 Adversary Types

#### 6.1.1 Malicious Coordinator

**Capabilities:**
- Can try to link pseudonyms across sessions
- Can try to exclude valid participants
- Can observe all MPC protocol messages

**Limitations:**
- Cannot forge credentials (requires Issuer secret key)
- Cannot break DDH in G1 or invert hash-to-curve

**Security Guarantee:** Identity obliviousness holds even against a malicious coordinator who records all sessions.

#### 6.1.2 Malicious Participants

**Capabilities:**
- Can try to submit multiple pseudonyms (Sybil attack)
- Can try to submit invalid inputs
- Can collude with other participants

**Security Guarantees:**
- Sybil resistance: unique `pid` from `(k, H_sid)`, `pi_deriv`, optional `pi_unique` (Section 4.4), duplicate detection
- Input validity: Enforced by MPC protocol (semi-honest model) or MAC checks (malicious mode)

#### 6.1.3 Network Adversary

**Capabilities:** Traffic observation, timing analysis.

**Mitigation:** Out-of-scope for this implementation. In production, combine with Tor or mixnets.

### 6.2 Attack Scenarios

| Attack | Defense | Assumption |
|--------|---------|------------|
| Cross-session linkage | DDH-hard pseudonyms + signature randomization (t not disclosed) | DDH in G1 |
| Sybil (multiple pseudonyms) | Unique `pid` from `(k, H_sid)` + `pi_deriv` + duplicate detection; `pi_unique` optional (Section 4.4) | Soundness of Schnorr; PS unforgeability for one credential |
| Credential forgery | PS EUF-CMA | GGM / q-MSDH |
| Proof replay | Session-bound Fiat-Shamir challenge (includes `sid`) | ROM |
| Revocation evasion | Groth16 SMT non-membership proof | Knowledge-of-exponent |

---

## 7. Field and Encoding

### 7.1 Field Choice

- **Field**: Prime field p = 2^255 - 19 (ed25519 field, "field25519")
- **Modulus**: `0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed`
- **Rationale**: 255-bit prime provides >128-bit security margin for MACs and masking

### 7.2 Encoding Rules

**Field Element:**
- Encode: 32-byte big-endian integer in [0, p-1]
- Decode: Reject non-canonical values (>= p)

**Signed Integer (for MPC inputs/outputs):**
- If x >= 0: fe = x
- If x < 0: fe = p - |x|
- Decode: If fe <= (p-1)/2: x = fe, else: x = fe - p

### 7.3 Range Policy

Let B be the maximum absolute input value and n the participant count:
- **Sum/average**: Require n * B < (p-1)/2
- **Product**: Require B^n < (p-1)/2 for non-modular outputs

These checks are enforced at admission or input validation time.

---

## 8. Implementation Details

### 8.1 Cryptographic Primitives

| Primitive | Algorithm | Output Size |
|-----------|-----------|-------------|
| Hash-to-curve | HashToG1 (RFC 9380, XMD:SHA-256) | 48 bytes (compressed G1) |
| Credential signature | PS [PS16] on BLS12-381 | 96 bytes (two G1 points) |
| Key commitment | `K = k * G1` | 48 bytes (compressed G1) |
| Pseudonym | `pid = k * HashToG1(sid, DST_UMPC_PSEUDONYM)` | 48 bytes (compressed G1) |
| Fiat-Shamir hash | HashToScalar (XMD:SHA-256) | 32 bytes (scalar) |
| Revocation proof | Groth16 over BLS12-381 scalar field | Variable |

### 8.2 Domain Separation Tags

All hash operations use RFC 9380-style domain separation:

```
DST_UMPC_PSEUDONYM       = "UMPC_BLS12381_XMD:SHA-256_PSEUDONYM_"
DST_UMPC_HASH            = "UMPC_BLS12381_XMD:SHA-256_HASH_"
DST_UMPC_CRED            = "UMPC_BLS12381_XMD:SHA-256_CRED_"
DST_CHALLENGE_CRED       = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_CRED_"
DST_CHALLENGE_DERIV      = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_DERIV_"
DST_CHALLENGE_UNIQUE     = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_UNIQUE_"
DST_UMPC_REVOKE          = "UMPC_BLS12381_XMD:SHA-256_REVOKE_"
DST_UMPC_REVOKE_SNAPSHOT = "UMPC_BLS12381_XMD:SHA-256_REVOKE_SNAPSHOT_"
```

**`DST_UMPC_PSEUDONYM`:** Used for session pseudonym base `H_sid` (Section 4.6). **`DST_UMPC_HASH`:** Reserved for **generic** `HashToG1` tests and demos in this codebase; **not** used for `H_sid` or protocol admission—do not substitute it for `DST_UMPC_PSEUDONYM` in the pseudonym pipeline.

### 8.3 Key Data Structures

**PS Key Pair:**
```go
type PSKeyPair struct {
    PrivateX, PrivateY *bls12381.Scalar  // sk = (x, y)
    PublicX, PublicY    *bls12381.G2      // pk = (x*G2, y*G2)
}
```

**Credential:**
```go
type Credential struct {
    SecretKey     [32]byte        // k_i
    KeyCommitment *bls12381.G1    // K_i = k_i * G1
    Attributes    []byte          // attr_i
    MessageHash   [32]byte        // m_i = HashToScalar(K || expiry || attrs)
    Signature     PSSignature     // sigma_i = (sigma_1, sigma_2) in G1^2
    PublicParams  PublicParams    // (IssuerPublicX, IssuerPublicY)
    ExpiryTime    int64
    CredentialID  [32]byte        // SHA256(K || epochSalt || DST_UMPC_REVOKE); issuance uses zero salt unless policy sets epoch
}
```

**ZK Proof Bundle:**
```go
type ZKProof struct {
    CredProof   Proof       // π_cred payload (logical type below)
    DerivProof  Proof       // π_deriv payload
    UniqueProof Proof       // π_unique payload
    NonRevProof *NonRevProof // π_nonrev (optional)
}
```

The reference Go package uses a **single** concrete type `zkproof.Proof` for `CredProof`, `DerivProof`, and `UniqueProof`; only the relevant fields are populated for each proof kind. The **logical** shapes are:

**`CredProof` (π_cred — fields used in `ZKProof.CredProof`):**
```go
type CredProof struct {
    CommitmentGT  *bls12381.Gt    // A = e(sigma_1', u*Y)
    KeyCommitment *bls12381.G1    // K = k*G1
    Response1     *bls12381.Scalar // s = u + c*m
    MessageHash   [32]byte         // credential message binding
    CredentialExpiry     int64     // must match admission request; in Fiat–Shamir
    CredentialAttributes []byte    // must match admission request; in Fiat–Shamir
    RandomizedSig *PSSignatureProof // (sigma_1', sigma_2')
}
```

**`DerivProof` / `UniqueProof` (π_deriv / π_unique — fields used in `ZKProof.DerivProof` / `UniqueProof`):**
```go
type DerivProof struct {
    Commitment1   *bls12381.G1    // a_pid = u * H_sid
    CommitmentKey *bls12381.G1    // a_key = u * G1
    KeyCommitment *bls12381.G1    // K = k * G1
    Response1     *bls12381.Scalar // r = u + c*k
}
```
(`UniqueProof` uses the same field layout with `DST_CHALLENGE_UNIQUE` for Fiat–Shamir.)

**`VerifyCredProof` order (reference implementation):** (0) reject identity `sigma_1'`; (1) require embedded `CredentialExpiry` / `CredentialAttributes` to match verifier inputs; (2) recompute `m` from `(K, expiry, attrs)` and require `MessageHash` to match; (3) `PSVerify` on the randomized `(sigma_1', sigma_2')` with `m`; (4) Schnorr-in-`GT` check `e(sigma_1', s*Y) == A * V^c` with challenge as in Section 4.2. The coordinator additionally requires byte-wise equality of `K` across `CredProof`, `DerivProof`, and `UniqueProof`.

### 8.4 Software Architecture

```
internal/
  core/crypto/
    classical/          BLS12-381, PS signatures, Pedersen commitments
    common/             Domain separation tags, bench tracing
  identity/
    credential/         Issuance, verification, encryption, revocation (Merkle + SMT)
    pseudonym/          Derivation, validation
    zkproof/            pi_cred, pi_deriv, pi_unique, pi_nonrev (Groth16)
  protocol/
    coordinator/        Session management, admission, distribution
    messages/           Serialization, message types
    mpc/                Shamir sharing, field25519, MPC engines
    transport/          HTTP handler stubs
```

---

## 9. Performance Considerations

### 9.1 Overhead Sources

| Operation | Typical Latency |
|-----------|----------------|
| PS key generation | < 1ms |
| Credential issuance | < 2ms |
| Pseudonym derivation | < 2ms |
| ZK proof generation (full bundle) | 12-18ms |
| ZK proof verification (full bundle) | 4-8ms |
| Duplicate detection | O(n) hash set lookups |

### 9.2 Scalability

- **Per Session**: O(n) where n = number of participants
- **Per Participant**: O(1) cryptographic operations
- **Total**: Linear in participants (acceptable for most applications)
- **MPC**: Dominated by the MPC protocol itself, not the ZK layer

### 9.3 Optimization Opportunities

- **Batch pairing verification**: Amortize pairing cost across multiple pi_cred proofs
- **Parallel proof generation**: Generate pi_cred, pi_deriv, pi_unique concurrently
- **Precomputation**: Cache `H_sid` per session; precompute `e(sigma_1', Y)` once per proof

---

## 10. Future Work: Post-Quantum Security

The current implementation uses classical cryptography on BLS12-381. Post-quantum security is a planned direction for future versions.

### 10.1 Challenges

Achieving post-quantum unlinkable anonymous credentials requires solving several open problems:

1. **Signature randomization**: PS-style signature randomization relies on bilinear pairings. Lattice-based or hash-based signatures (e.g., ML-DSA) do not support efficient randomization, making it difficult to prove credential possession without revealing a linkable signature.

2. **Algebraic proof structure**: The Schnorr-style proofs in GT rely on the discrete-log structure of BLS12-381. Post-quantum alternatives (lattice PoK, hash-based sigma protocols) have different algebraic properties and larger proof sizes.

3. **Proof of correct derivation**: The pseudonym derivation `pid = k * H_sid` depends on elliptic curve scalar multiplication. A PQ analogue would need a different one-way function with compatible ZK proof support.

### 10.2 Planned Directions

- **Lattice-based anonymous credentials**: Module-LWE based schemes with formal security reductions
- **PQ ZK-SNARKs/STARKs**: For non-revocation proofs and potentially credential proofs
- **Hybrid mode**: Classical signatures with PQ hash-based commitments as a transitional design
- **Standardized PQ NIZK**: Track NIST post-quantum standardization efforts

### 10.3 Migration Path

When a suitable PQ construction becomes available:
1. Replace PS signatures with a PQ credential scheme supporting randomization (or commitment-based presentation)
2. Replace Schnorr DLog equality proofs with lattice-based PoK or STARK-based proofs
3. Replace HashToG1-based pseudonym derivation with a PQ one-way function + compatible ZK proof
4. Proof sizes will increase significantly; protocol message formats will need updating

---

**Document Version:** 3.5
**Last Updated:** 2026-03-20
**Status:** Experimental Research Architecture Specification
**Project Type:** Research Experiment — NOT FOR PRODUCTION USE

**References:**
- [PS16] D. Pointcheval and O. Sanders, "Short Randomizable Signatures," CT-RSA 2016.
- [Gro16] J. Groth, "On the Size of Pairing-based Non-interactive Arguments," EUROCRYPT 2016.
- [RFC 9380] "Hashing to Elliptic Curves," IETF RFC 9380.

**Related Documents:**
- [README.md](../README.md) - Project overview and quick start
- [docs/benchmark-analysis.md](benchmark-analysis.md) - Comprehensive benchmark analysis
- [docs/test-vectors.md](test-vectors.md) - Interoperability test vectors (format and fixtures)
