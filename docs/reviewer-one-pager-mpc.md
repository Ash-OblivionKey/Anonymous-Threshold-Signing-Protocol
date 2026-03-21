# UMPC — Reviewer one-pager (identity + relay MPC)

**Purpose:** Single-page summary for **conference / journal reviewers** and program committees. The artifact is **research-oriented**; evaluate **cryptographic constructions, assumptions, and empirical evidence** under the stated model — **not** production readiness.

**Full detail:** `docs/architecture.md` (identity), `docs/threat-model-mpc.md` (MPC privacy).

---

## 1. Problem

Enable **multi-party computation** where **participants are unlinkable across sessions** and, in the relay model, the **coordinator does not learn individual inputs** (subject to assumptions below).

---

## 2. Identity layer (strong)

- **PS anonymous credentials** on BLS12-381; **session pseudonyms** `pid = k · H(sid)`.
- **ZK bundle:** credential proof, derivation proof, uniqueness proof; optional revocation (Groth16 + SMT).
- **Coordinator admission:** Verifies proofs and policy **without** learning real identity (see `architecture.md` §3.1, §4–6).

---

## 3. Computation layer — relay MPC (Phases 0–3)

| Phase 0 decision | Choice |
|------------------|--------|
| Topology | **Blind relay** — coordinator routes messages only. |
| Preprocessing | **Trusted dealer** default for online product demos; **OT-based** Beaver generation also implemented (`phase5-future-work.md`, `mpc/ot*.go`). |
| Max / min | **Deferred** — legacy `SecureMPCEngine` paths not input-private vs CO in standard mode. |

- **Phase 2:** `SumParticipantEngine` — sum / average over **additive** shares; `RelayRouter` forwards only.
- **Phase 3:** `ProductParticipantEngine` — Beaver multiplication; coordinator **does not** aggregate `d_i`/`e_i` server-side.
- **Tests:** Integration tests for correctness, privacy (`TestRelayCoordinatorDoesNotSeeInputs`, `TestRelayProductCoordinatorBlindness`), range policy (`ValidateInputRange` vs `architecture.md` §7.3), abort (`TestRelayAbortSignal`). See `docs/publication-evaluation-plan.md` for the full evaluation command list.

---

## 4. What is guaranteed vs not

| Guaranteed (with stated assumptions) | Not guaranteed |
|-------------------------------------|----------------|
| Unlinkability across sessions (DDH / PS / proofs) | **PlaceholderMPCEngine** — any use with `UMPC_ALLOW_INSECURE_MPC=1` |
| Relay MPC **correctness** (semi-honest model) | **Malicious** participants (Phase 5) |
| Input privacy vs coordinator **in relay design** (shares ≠ inputs); formal statement in THREAT_MODEL §4.2 | **Wire plaintext** if TLS disabled (observers); **HTTPS** optional (`docs/phases-0-and-1.md` §1.3). CO still sees app-layer relay payloads; **E2E** to participants not implemented (§5.6). |
| Product privacy vs semi-honest CO/participants with **honest dealer** | **Malicious coordinator** forging MACs if `UMPC_MALICIOUS_MPC_KEY` known to CO (legacy MAC path §5.2) |

---

## 5. Environment flags (quick reference)

| Variable | Meaning |
|----------|---------|
| `UMPC_ALLOW_INSECURE_MPC=1` | Enables insecure reconstructing engine — **research only**. |
| `UMPC_MALICIOUS_MPC` / `_KEY` | Legacy MAC path on coordinator — **does not** defend against malicious CO. |

---

## 6. Future work (Phase 5)

OT-based Beaver triples, full malicious security, full P2P, PQ MPC — see `docs/phase5-future-work.md` and `mpc-coordinator-privacy-roadmap.md` Phase 5.
