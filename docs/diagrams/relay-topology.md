# Relay Topology — Sequence Diagram

**Decision:** Phase 0.1 — Coordinator = blind relay (Option A)

**Scope:** Sum / average with additive sharing (Phase 2). This diagram **does not draw** TLS handshakes (for clarity). **Optional HTTPS** between participants and the coordinator is supported in code (`docs/phases-0-and-1.md` §1.3, `internal/protocol/transport/`). TLS encrypts the **wire** for network observers; the coordinator still **terminates TLS** and sees application-layer relay payloads (standard HTTPS model). End-to-end encryption to participant-held keys is **not** shown here and is **not** implemented.

## Parties

| Symbol | Role |
|--------|------|
| **P_i** | Participant i (runs `SumParticipantEngine` locally) |
| **CO** | Coordinator (runs `RelayRouter`; blind relay — no MPC logic) |
| **Dealer** | Trusted dealer (Beaver triple pre-processing, Phase 3 only) |

---

## Phase 0 — Admission (existing flow, unchanged)

```
P_1        CO
 |--ZKProof-->|  (pi_cred, pi_deriv, pi_unique; optional pi_nonrev)
 |<--Admitted-|

P_2        CO
 |--ZKProof-->|
 |<--Admitted-|

P_n        CO
 |--ZKProof-->|
 |<--Admitted-|

CO: n >= MinParticipants → status = Ready
CO--SessionReady{Version, SessionID, Participants[P_1..P_n], Function}-->P_1
CO--SessionReady{...}-->P_2
...
CO--SessionReady{...}-->P_n
```

**What CO stores after admission:** SessionID, Participants list (PIDs only), session status.
**What CO does NOT store:** any share material, individual inputs, MAC keys.

---

## Phase 1.5 — Setup ordering (linear sum; no Beaver triples needed for sum/average)

```
Each P_i: OnInput(x_i)   [local call only; nothing sent to CO yet]
Each P_i: NextMessages() → Outbound[Round=0] for each peer
```

---

## Phase 2 — Online: Round 0 (share distribution)

Participant i holds input x_i. It generates n-1 random additive shares
r_{i,1}, ..., r_{i,n-1} and derives the last share as r_{i,n} = x_i − Σ(random shares) mod p.
It sends r_{i,j} unicast to participant j.

```
P_1                CO                P_2       P_3 ... P_n
 |--Relay(To=P_2, Round=0, r_{1,2})-->|
 |--Relay(To=P_3, Round=0, r_{1,3})-->|
 |--Relay(To=P_n, Round=0, r_{1,n})-->|
                    |--r_{1,2}------->|
                    |--r_{1,3}---------------->|
                    ...
P_2                CO
 |--Relay(To=P_1, Round=0, r_{2,1})-->|
 |--Relay(To=P_3, Round=0, r_{2,3})-->|
                    |--r_{2,1}------->| (→ P_1's queue)
                    |--r_{2,3}---------------->|
 ...
```

**CO actions in Round 0:**
- Validate sender is admitted (PID in session participant list)
- Validate session ID
- Enqueue payload in recipient's per-session queue
- **CO does NOT:** decode the payload, accumulate shares, perform arithmetic

**Coordinator view in Round 0:** relay messages with opaque 32-byte payloads.
With transport encryption (Phase 1.3): ciphertexts only.
Without encryption (research prototype): individual shares r_{i,j} (random field elements,
not equal to any x_i except with negligible probability).

---

## Phase 2 — Online: Round 1 (local sum broadcast)

After P_j receives shares from all other participants:
- local_j = r_{j,j} + Σ_{i≠j}(r_{i,j})  mod p

P_j broadcasts local_j to all other participants.

```
P_j                CO                P_k (all k≠j)
 |--Relay(To=all, Round=1, local_j)-->|
                    |--local_j------->| (→ each peer's queue)
```

**CO actions in Round 1:** same as Round 0 — validate, enqueue, forward. No arithmetic.

**Coordinator view in Round 1:** partial aggregate local_j (sum of shares, not a raw input).

---

## Phase 2 — Result aggregation (participant-local)

After P_k receives local sums from all n-1 peers:
- result = local_k + Σ_{j≠k}(local_j) = Σ_i(x_i)   [mod p, then decoded as integer]

```
P_k: Result() → (MPCResult{Function: sum, Value: Σx_i}, ok=true)
```

No result message is sent to CO. CO learns the final aggregate only if the application layer
explicitly sends it (e.g., for result distribution to all participants). CO does NOT learn
individual inputs at any point.

---

## Round deadline / abort

```
CO: RoundDeadline timer fires for Round r
CO--SessionAbort{Version, SessionID, Round=r, Reason, Missing=[...]}-->P_1
CO--SessionAbort{...}-->P_2
...
Each P_i: Reset()   [clears engine state; Result() stays ok=false]
```

---

## Information summary per party

| Party | Learns | Never learns |
|-------|--------|--------------|
| **P_i** | own input x_i; shares received from peers; final result Σx_j | other participants' inputs x_j (j≠i) in the semi-honest model |
| **CO** | session metadata; admitted PIDs; relay payloads at app layer (TLS hides payloads from **network observers**, not from the CO process); final aggregate if explicitly sent | individual inputs x_i from relay shares alone (semi-honest relay model); not computable from partial aggregates without the missing share per §4.2 |
| **Dealer** | Beaver triple material (Phase 3 only); no online inputs | n/a (not present in linear sum) |
