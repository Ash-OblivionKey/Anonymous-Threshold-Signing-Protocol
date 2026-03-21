# UMPC MPC Threat Model

**Scope:** **Research / conference evaluation only.** This document states **assumptions and guarantees** for analyzing the **implemented protocols** in an academic sense (semi-honest adversaries, trusted dealer where noted, optional TLS as wire protection). It does **not** constitute a product security certification, penetration-test report, or guarantee of fitness for any deployment.

**Status:** Phase 4.2 deliverable. Covers Phases 0–3 as implemented.

**Cross-references:**
- `docs/mpc-coordinator-privacy-roadmap.md` — roadmap and exit checklists
- `docs/publication-evaluation-plan.md` — publication evaluation checklist (tests, benchmarks, reproducibility); must stay consistent with §4.2 test citations
- `docs/phases-0-and-1.md` — Phase 0 decisions + Phase 1 closure + TLS reference (§1.3)
- `docs/architecture.md` — full system architecture including identity / unlinkability layer
- `docs/diagrams/relay-topology.md` — sequence diagram for the relay protocol

---

## 1. Parties

| Party | Role | Codebase location |
|-------|------|-------------------|
| **Issuer** | Generates PS credentials (offline). Signs `m_i = HashToScalar(K_i ‖ expiry ‖ attrs)`. | `cmd/issuer/`, `internal/identity/credential/` |
| **Coordinator** | Runs admission (ZK proof verification), session lifecycle, and message relay. Does NOT perform MPC computations in the relay model. | `cmd/coordinator/`, `internal/protocol/coordinator/` |
| **Participants** (P_0 … P_{n-1}) | Each holds a credential, derives a session pseudonym, submits a ZK proof, and runs the participant-side MPC engine locally. | `cmd/participant/`, `internal/protocol/participant/` |
| **Dealer** (offline, Phase 3 only) | Generates Beaver triples and distributes one share per participant. Present only during the pre-processing phase; offline during the online MPC rounds. | `internal/protocol/mpc/field_export.go` (`GenerateAdditiveBeaverShares`) |

---

## 2. Honest vs corrupted parties

### 2.1 Adversary model

The base model is **semi-honest (honest-but-curious)**: corrupted parties follow the protocol but attempt to learn additional information from observed messages. Malicious security (active cheating) is **not** guaranteed in the current implementation and is deferred to Phase 5.

| Party | Corruption model | Notes |
|-------|-----------------|-------|
| **Issuer** | Assumed fully honest | Compromised issuer can issue credentials to adversarial identities. Not in scope for the MPC privacy guarantee. |
| **Coordinator** | **Honest-but-curious** | May record all protocol messages and attempt to infer participant inputs. Must not perform any MPC arithmetic. |
| **Participants** | Semi-honest majority assumed | Up to t < n/2 corrupted participants (colluding with each other but not with the coordinator). For the linear sum protocol, t can be up to n-1 (each participant only learns the aggregate). For the product protocol, the semi-honest bound is the standard Beaver construction. |
| **Dealer** (Phase 3) | **Honest** (trusted dealer assumption) | Must generate correct triples (c = a·b), distribute exactly one share per participant, and delete all triple material after distribution. See Section 5.1. |

### 2.2 Adversary capabilities

A semi-honest adversary controlling a set S of parties may:
- Read all messages sent to or from parties in S.
- Correlate messages across sessions (attempting to link participants; the identity layer prevents this — see `architecture.md` §5).
- Attempt to compute individual participant inputs from the messages it observes.

A semi-honest adversary may **not**:
- Deviate from the protocol (send wrong values, refuse to participate, etc.).
- Break the underlying cryptographic primitives (DDH in G1, pairing assumptions on BLS12-381, security of SHA-256).

---

## 3. Cryptographic assumptions

| Assumption | Used for | Notes |
|-----------|---------|-------|
| **DDH in G1 of BLS12-381** | Pseudonym unlinkability: pid = k · H_1(sid ‖ DST); different sessions produce unlinkable pseudonyms | Standard, well-studied. See `architecture.md` §5.2. |
| **Generic Group Model / q-MSDH** | PS16 signature unforgeability | Pointcheval-Sanders [PS16], CT-RSA 2016. |
| **Fiat-Shamir (Random Oracle)** | Non-interactive Schnorr-style ZK proofs | H(·) modelled as a RO. architecture.md §5.2. |
| **SHA-256 collision resistance** | Fiat-Shamir challenges, PBKDF2 key derivation | Standard. |
| **AES-256-GCM** | Credential encryption at rest | Standard. |
| **Additive sharing information-theoretic privacy** | Sum / average: each individual share is uniformly random and reveals nothing about the input | No computational assumption needed; holds unconditionally with n ≥ 2 participants. |
| **Beaver triple correctness** | Product: c = a·b must hold for the multiplication to be correct | Trusted dealer assumption (Section 5.1). Violated if dealer is malicious. |
| **Transport security (TLS)** | Confidentiality of relay payloads on the wire | **Optional.** Enable with `-tls-cert`/`-tls-key` (coordinator) and `https://` + `-tls-ca`/`-tls-insecure` (participant); see `docs/phases-0-and-1.md` §1.3). Without TLS, the coordinator sees plaintext on the network path (Section 4.2, §5.6). |

---

## 4. What is guaranteed

### 4.1 Identity-layer guarantees (existing, Phase 0)

These hold independently of the MPC protocol:

| Property | Guarantee | Assumption |
|----------|-----------|-----------|
| **Session-pseudonym unlinkability** | Different sessions produce unlinkable pseudonyms; the coordinator cannot link P_i's identity across sessions | DDH in G1 (semi-honest coordinator, up to n-1 semi-honest participants) |
| **Sybil resistance** | A participant cannot register two distinct pseudonyms in the same session | Credential unforgeability (q-MSDH) |
| **Credential unforgeability** | Only the issuer can produce valid credentials | q-MSDH, honest issuer |
| **Non-revocation** | Optional Groth16 proof; if enabled, proves membership in the non-revoked set | Soundness of Groth16, correct SMT |

### 4.2 MPC input privacy — relay model (Phase 2)

**Sum and average:**

The coordinator relay router (`RelayRouter`) forwards 32-byte field-element payloads between participants. It performs no arithmetic. Individual shares are uniformly random additive shares of the input; the coordinator never observes a value equal to any participant's raw input (verified empirically: `TestRelayCoordinatorDoesNotSeeInputs`; observed payload count is logged at runtime, 0 matches to raw inputs).

**Formal statement (semi-honest coordinator, additive sharing):**

> In a session with n ≥ 2 participants using additive secret sharing, a semi-honest coordinator that observes all n(n−1) round-0 relay payloads learns each participant's additive share s_{i,j} for j ≠ i. Without access to all n shares of participant i's input (the remaining share s_{i,i} is never transmitted to the coordinator), the coordinator cannot reconstruct x_i. The round-1 payloads (local sums) are partial aggregates; knowledge of all n local sums is equivalent to knowing the final sum Σx_i (the public output) but not any individual x_i.

**Important caveat: wire confidentiality requires TLS to be enabled.** Optional TLS is implemented for the HTTP relay transport (`docs/phases-0-and-1.md` §1.3). Without TLS, **network observers** (not necessarily the coordinator process) can read plaintext share material on the path. The semi-honest-coordinator additive-sharing argument above still holds for the **coordinator’s application-layer view** when it only relays: it does not see s_{i,i}. **Note:** With standard HTTPS, the coordinator **terminates TLS** and still sees relay payloads at the application layer; only **end-to-end** encryption to participants would hide payloads from the coordinator (not implemented; see §5.6).

**Product:**

The coordinator relay router forwards 64-byte (d ‖ e) mask payloads during multiplication rounds. Values d = Σd_j and e = Σe_j are **public by protocol design** (standard Beaver multiplication reveals d and e). The coordinator learns d, e for each multiplication step. From d = x − a and e = y − b, knowing d and e does not reveal x or y individually, only their differences from the random Beaver triple elements. This is the standard semi-honest security guarantee of Beaver multiplication.

### 4.3 Output distribution

The final result (sum / average / product) is a public output of the protocol. All admitted participants receive the same result. The coordinator may learn the final result if the application layer distributes it through the coordinator (current research prototype) or not (in a pure relay model where reconstruction happens participant-side).

---

## 5. What is NOT guaranteed

### 5.1 Trusted dealer assumption (Phase 3)

The Beaver triple dealer is assumed honest. If the dealer is compromised:
- It can generate invalid triples (c ≠ a·b), causing incorrect computation (integrity violation).
- It can retain copies of triple shares and, combined with the d and e reveals, reconstruct individual inputs (privacy violation).

**Mitigation:** OT-based triple generation (Phase 5, no trusted dealer) is the long-term fix. For Phase 3 prototypes, the dealer is operated by the same entity as the issuer or as an offline trusted setup, and triple material is deleted immediately after distribution.

### 5.2 MAC key distribution problem (malicious mode)

When `UMPC_MALICIOUS_MPC=1` is set, the coordinator loads the MAC key from the environment via `configureMACKey()` (`internal/protocol/coordinator/protocol_flow.go`). The linear MACs `MAC(x) = x·α mod p` provide **no security against a malicious coordinator** because the coordinator knows `α` and can forge any MAC.

**What the malicious-mode MACs DO provide:** Authentication of shares **between participants** in the old centralized engine model, when the coordinator is honest and does not share `α` with corrupted participants. This is a limited guarantee.

**What is needed for proper MAC-based authentication in the relay model:** MAC keys must be established between participants only, never seen by the coordinator. This requires a participant-to-participant key-exchange protocol (**not yet implemented**). Optional TLS to the coordinator (`docs/phases-0-and-1.md` §1.3) protects the **wire** against third parties but does **not** by itself distribute MAC keys between peers.

### 5.3 PlaceholderMPCEngine

The `PlaceholderMPCEngine` (enabled by `UMPC_ALLOW_INSECURE_MPC=1`) reconstructs ALL participant secrets before computing. It provides **zero input privacy**. It must never be used in any context where input privacy is required.

### 5.4 Max / min (standard mode)

`SecureMPCEngine` max and min in standard mode call `reconstructSecretsFromShares()`. This is **not input-private** for the coordinator. Max / min are deferred to Phase 3 (comparison circuits) per Decision 0.3.

### 5.5 No malicious security

The current implementation does not provide security against active (malicious) adversaries who deviate from the protocol, send wrong values, abort selectively, or perform substitution attacks. Full malicious security (UC proofs, consistency checks, authentication) is Phase 5.

### 5.6 Transport-layer encryption (TLS)

The HTTP transport (`internal/protocol/transport/`) supports **optional TLS** (`http.Server.ServeTLS`, TLS client config for `https://` URLs). See **`docs/phases-0-and-1.md` §1.3`** for flags and environment variables (`UMPC_TLS_CERT_FILE`, `UMPC_TLS_KEY_FILE`, `UMPC_TLS_CA_FILE`, `UMPC_TLS_INSECURE_SKIP_VERIFY`).

**Default / lab:** If TLS is not configured, relay payloads are **plaintext on the wire**; a network observer or untrusted hop can read them. **With TLS enabled and certificate verification**, the **network path** is encrypted; the coordinator can still read payloads at the application layer when terminating TLS (standard HTTPS model).

**End-to-end** encryption (coordinator never sees plaintext) is **not** implemented; that would require encrypting payloads to participant keys before relay.

### 5.7 No rate limiting or DoS protection

The coordinator HTTP server has no rate limiting. An adversary can flood the coordinator with admission requests or relay messages.

---

## 6. Feature matrix — privacy by mode

| Function | Engine / mode | Input private vs coordinator | Input private vs participants | Notes |
|----------|--------------|------------------------------|-------------------------------|-------|
| Sum | `SumParticipantEngine` (relay) | ✓ (semi-honest relay; §4.2 — TLS is for **wire** observers, not what makes CO blind) | ✓ (each sees only one share per input) | Phase 2 |
| Average | `SumParticipantEngine` with `NewAverageEngine()` | ✓ (semi-honest relay; §4.2) | ✓ | Phase 2 |
| Product | `ProductParticipantEngine` (relay) | ✓ (semi-honest relay; §4.2; d,e public by design) | ✓ (semi-honest) | Phase 3; requires honest dealer |
| Max / min | `SecureMPCEngine` standard mode | ✗ (reconstructs secrets) | n/a | Legacy; deferred to Phase 3+ comparison circuits |
| Max / min | `SecureMPCEngine` malicious mode | Partial (MAC authenticated, honest coordinator required) | Partial | `UMPC_MALICIOUS_MPC=1`; see §5.2 |
| Any | `PlaceholderMPCEngine` | ✗ (reconstructs all secrets) | ✗ | `UMPC_ALLOW_INSECURE_MPC=1`; research only |

---

## 7. Environment variables — security classification

| Variable | Effect | Safe for production? |
|----------|--------|----------------------|
| `UMPC_ALLOW_INSECURE_MPC=1` | Enables `PlaceholderMPCEngine` (reconstructs all secrets) | **No.** Research / testing only. |
| `UMPC_MALICIOUS_MPC=1` | Enables MAC-authenticated shares in legacy `SecureMPCEngine` | **Partial.** Protects against malicious participants if coordinator is honest. Does not protect against malicious coordinator. |
| `UMPC_MALICIOUS_MPC_KEY=<hex>` | Sets MAC key on the coordinator. Coordinator knows the key. | **Not suitable for coordinator-blind model.** Key must be moved to participant-side in Phase 2 follow-up. |

---

## 8. Scope of this document

This document covers the **MPC privacy and correctness guarantees** for the relay model (Phases 0–3). The identity-layer guarantees (unlinkability, credential unforgeability, Sybil resistance, non-revocation) are specified formally in `docs/architecture.md` §5 and are not repeated here.
