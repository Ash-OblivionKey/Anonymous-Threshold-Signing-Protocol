# Phase 5 — Future work (out of band for core milestone)

This document **scopes** roadmap Phase 5 so it stays **tracked** without blocking Phases 0–4.

**Rule (from roadmap):** Issues for this scope should use label **`future-mpc`** where applicable. They **must not** block relay + sum/average + product + documentation deliverables.

---

## Tracks

| Track | Status | Description | Rough effort |
|-------|--------|-------------|--------------|
| **OT-based Beaver triple generation** | ✓ Steps 1–4 done | Step 1: `GenerateAdditiveBeaverSharesOT` (5 tests). Step 2: interactive state machines (6 tests). Step 3a: channel + TCP transports (7 tests). Step 3b: mutual TLS (4 tests). Step 4: IKNP OT extension (`mpc/ot_iknp.go`), `GenerateAdditiveBeaverSharesIKNP`, ~2× speedup (7 tests). | ✓ complete |
| **Malicious security** | ☐ | UC-style or game-based proofs; consistency checks, authenticated protocols beyond semi-honest relay. | Multi-month + audit |
| **Full P2P** | ☐ | Participants connect without CO relay; NAT, discovery, session sync. | Engineering-heavy |
| **Post-quantum MPC** | ☐ | Align with `docs/architecture.md` §10 PQ discussion; PQ-friendly primitives for MPC layer. | Research |

## OT Step 1 — What was built

| File | Description |
|------|-------------|
| `internal/protocol/mpc/ot.go` | 2-party DDH-based Random OT over BLS12-381 G1 (Naor-Pinkas style, 2-round). |
| `internal/protocol/mpc/ot_triple.go` | n-party triple generation via pairwise Gilboa. `GenerateAdditiveBeaverSharesOT(n)` is a drop-in for `GenerateAdditiveBeaverShares(n)`. |
| `test/integration/ot_triple_test.go` | 5 tests: triple validity n=2..5, parity with dealer, product engine with OT triples, coordinator blindness. |

## OT Step 2 — What was built

| File | Description |
|------|-------------|
| `internal/protocol/mpc/ot_gilboa.go` | Interactive `GilboaSender` / `GilboaReceiver` state machines with typed wire messages `GilboaRound1`, `GilboaRound2`, `GilboaRound3`. Messages are self-contained byte-array structs safe for serialization and network transport. |
| `test/integration/gilboa_interactive_test.go` | 6 tests: correctness for various (x,y) pairs, large values (p-1 × p-2), additive split property, multiple independent executions, zero multiplicand/multiplier. |

## OT Step 3a — What was built

| File | Description |
|------|-------------|
| `internal/protocol/mpc/ot_conn.go` | `GilboaSenderConn` / `GilboaReceiverConn` transport interfaces. `GilboaChanPair` (in-process goroutine-separated). `GilboaTCPSenderConn` / `GilboaTCPReceiverConn` wrapping any `net.Conn` (TCP, TLS, `net.Pipe`). Binary wire encoding (flat fixed-size read/write per round). |
| `internal/protocol/mpc/ot_run.go` | `RunGilboaSender(x, conn)` / `RunGilboaReceiver(y, conn)` — each party's half of the protocol, ready to run on separate hosts. `gilboaMulConcurrent` — goroutine-separated in-process executor (now the backing implementation of `gilboaMulInMemory`). |
| `test/integration/gilboa_network_test.go` | 7 tests: channel transport (correctness + large values), TCP/net.Pipe transport (correctness + large values + sequential pairs), concurrent parallel pairs, OT triple regression. |

**Network deployment path:** Party A dials Party B over TLS → each wraps its end with `NewGilboaTCPSenderConn` / `NewGilboaTCPReceiverConn` → calls `RunGilboaSender` / `RunGilboaReceiver`. No other code changes required.

## OT Step 3b — What was built

| File | Description |
|------|-------------|
| `internal/protocol/mpc/ot_tls.go` | `GilboaTLSDial(addr, tlsConfig)` — TLS dial for Party A. `GilboaTLSAccept(listener, tlsConfig)` — TLS accept + explicit handshake for Party B. Both return typed Gilboa connection interfaces; `RequireAndVerifyClientCert` enforces mutual authentication. |
| `test/integration/gilboa_tls_test.go` | 4 tests: correctness over TLS (5 input pairs), large values (p-1 × p-2), mutual auth rejection (unauthenticated client refused), multiple sequential pairs. |

**Security property verified:** `GilboaTLSAccept` with `RequireAndVerifyClientCert` returns an error (`tls: client didn't provide a certificate`) when the connecting client presents no certificate — active adversaries without a valid credential are denied channel access.

## OT Step 4 — What was built

| File | Description |
|------|-------------|
| `internal/protocol/mpc/ot_iknp.go` | IKNP OT extension: `IKNPGilboaSender` / `IKNPGilboaReceiver` state machines with 4-round protocol (128 base DDH-ROTs + PRG correction + ciphertexts). `gilboaMulIKNP` (goroutine-separated). `GenerateAdditiveBeaverSharesIKNP(n)` drop-in for `GenerateAdditiveBeaverSharesOT`. |
| `test/integration/gilboa_iknp_test.go` | 7 tests: correctness (7 pairs), large values, additive split, triple validity (n=2..4), n=1 rejection, parity with DDH-ROT, concurrent executions. |

**Performance:** 128 base DDH-ROTs + O(m·k) PRG calls vs 255 DDH-ROTs. Measured: `TestIKNPBeaverTripleValidity` (n=2..4) ≈ 6 s vs 22 s for `TestOTBeaverTripleValidity` (n=2..5) — approximately 2× reduction in per-pair cost.

## What is still needed for production

1. **Session-bound certificate issuance**: TLS tests use self-signed certs. In production, certificates must be issued during the admission phase (Phase 1.5) and bound to session identifiers to prevent cross-session reuse.
2. **Malicious security**: All steps above are semi-honest. Full malicious security requires consistency checks, committed OT, or UC-secure compilation — a separate multi-month research track.

## Implemented alongside Phases 0–4 (infrastructure)

- **Transport-layer TLS (HTTPS)** for participant ↔ coordinator HTTP relay is **implemented** (`internal/protocol/transport/`, `docs/phases-0-and-1.md` §1.3; see `threat-model-mpc.md` §5.6). **End-to-end** encryption (coordinator never decrypts relay payloads) is **not** implemented and remains future work.

## Explicitly not started in Phases 0–4

- **E2E encryption** of relay payloads to participant-held keys (coordinator-blind ciphertext relay) — distinct from TLS-to-coordinator.

## How to use

1. Open a GitHub issue per track (or sub-task) with **`future-mpc`**.
2. Reference this file and `docs/mpc-coordinator-privacy-roadmap.md` Phase 5.
3. Do not merge blocking dependencies from this list into core relay PRs without a separate ADR.

---

**Cross-reference:** `docs/mpc-coordinator-privacy-roadmap.md` §Phase 5.
