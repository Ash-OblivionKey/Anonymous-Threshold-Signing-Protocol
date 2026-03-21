# MPC + Coordinator Privacy Roadmap

**Purpose:** Single source of truth for **research and publication** (conference/journal/thesis): phased design of a **coordinator-blind computation model** aligned with the **identity / unlinkability layer** (PS credentials, pseudonyms, ZK proofs). **Not** a product roadmap — deliverables are **documented assumptions, code, and tests** that support **cryptographic claims**, not commercial deployment.

**How to use this doc:** Follow phases in order. **Do not skip Phase 0** or Phase 4. Use the checklists at the end of each phase to mark progress. Expand `<details>` sections in a Markdown viewer that supports HTML (GitHub web interface; VS Code built-in preview does **not** render Markdown inside `<details>` — use the Markdown Preview Enhanced extension or view on GitHub).

**Related docs:**

- [`architecture.md`](./architecture.md) — full system architecture and security narrative
- [`phases-0-and-1.md`](./phases-0-and-1.md) — Phase 0 decisions, Phase 1 closure (1.1–1.3), TLS operational reference (§1.3)
- [`threat-model-mpc.md`](./threat-model-mpc.md) — MPC privacy assumptions and guarantees
- [`reviewer-one-pager-mpc.md`](./reviewer-one-pager-mpc.md) — single-page summary for reviewers
- [`phase5-future-work.md`](./phase5-future-work.md) — Phase 5 backlog (out of band)
- [`publication-evaluation-plan.md`](./publication-evaluation-plan.md) — **Publication results checklist** (tests, benchmarks, repro commands)
- `internal/protocol/mpc/mpc.go` — package-level security warnings and `MPCEngine` API

---

## Vision (why this matters)

| Layer | Role |
|-------------|------|
| **Identity** | Unlinkable pseudonyms per session, PS + ZK — **already strong** in this repo |
| **Computation** | Aggregation / MPC without the coordinator learning individual inputs — **must be explicitly designed**; placeholder and several non-linear paths are **not** privacy-preserving |

**Target property:** Participants remain **unlinkable across sessions** (existing layer) **and** the **coordinator does not learn inputs** (new/strict computation layer). Each layer increases the value of the other.

---

## Rigid dependency chain

1. **Phase 0 — must be decided before any new implementation.** Three choices (topology, preprocessing, max/min scope) fix constraints for everything else.
2. **Phase 1 — foundation.** Task **1.4 `ParticipantEngine` interface** is the single most important API decision; Phases 2–3 are implementations of it.
3. **Phase 2 before Phase 3.** Prove **sum/average + coordinator as pure router** end-to-end before Beaver triples / multiplication.
4. **Phase 4 — not optional.** Threat model + assumptions (task 4.2) are **documentation deliverables**, not extras.
5. **Phase 5 — explicitly future work.** OT-based triples and malicious security are **multi-month** tracks; they must **not** block the core relay + linear-MPC story.

---

## Current state (repository truth)

Use this section when onboarding or writing papers; it reflects the codebase as of the last doc update.

### What is solid today

- **Credentials & pseudonyms:** PS signatures on BLS12-381, pseudonym derivation `pid = k * H_sid`, ZK proof bundle (`pi_cred`, `pi_deriv`, `pi_unique`, optional `pi_nonrev`) — see `architecture.md` §4–6.
- **Coordinator admission:** Ordered checks, duplicate `pid` keying, atomic `AddParticipant` under lock — `internal/protocol/coordinator/admission.go`.
- **MPC package is real field/share math** (Shamir, `field25519`, share tagging, optional MACs) — not “fake random numbers.”
- **Default engine:** `ProtocolFlow` uses `mpc.SecureMPCEngine` — `internal/protocol/coordinator/protocol_flow.go` (`MPCEngine: &mpc.SecureMPCEngine{}`).

### What the code does *not* promise globally

| Topic | Reality |
|--------|---------|
| **Package disclaimer** | `internal/protocol/mpc/mpc.go` — research implementation; warns against treating as production MPC without protocol replacement. |
| **`PlaceholderMPCEngine`** | Reconstructs **all** secrets before computing — **insecure**; requires `UMPC_ALLOW_INSECURE_MPC=1`. |
| **`SecureMPCEngine` — sum / average** | Aggregates shares per index, then reconstructs the **aggregate** (sum) once — **does not** walk per-participant plaintext in the same way as max/min in standard mode. |
| **`SecureMPCEngine` — max / min (standard mode)** | Uses `reconstructSecretsFromShares()` — **not input-private** for the coordinator. |
| **`SecureMPCEngine` — max / min (malicious / MAC path)** | Uses `computeMaxSecurely` / `computeMinSecurely` when `MACKey` set — different privacy story; still evaluate against Phase 0 **max/min scope**. |
| **Product** | Beaver-triple machinery exists (`BeaverTriples`, `multiplyShares`, etc.); **security depends on where triples come from** and who sees what — **not** “free” privacy. |

### Centralization caveat (critical)

- **Input path:** Participants submit `InputSubmission` messages; `ProcessInputSubmission` builds `mpc.InputShare` and calls `MPCEngine.AddInputShare` on the **coordinator** — `internal/protocol/coordinator/protocol_flow.go`.
- If the **coordinator** collects a **full Shamir threshold** of shares **per participant secret**, it can **reconstruct individual inputs** regardless of whether `Execute()` avoids reconstructing them in code for sum/average.
- **Therefore:** “Coordinator learns nothing” is **not** achieved by engine tweaks alone; it requires **Phase 0 topology** (e.g. relay-only coordinator, or shares split across parties) **plus** Phase 1–2 message flow.

### MAC key distribution caveat (critical for Phase 1 design)

- **Current state:** The coordinator loads the MAC key itself via `configureMACKey()` (`internal/protocol/coordinator/protocol_flow.go`), which reads `UMPC_MALICIOUS_MPC_KEY` from the environment.
- **Implication:** Because the coordinator **sets** the MAC key, the linear MACs (`MAC(x) = x·α mod p`) provide **no protection against a malicious coordinator** — it can forge any MAC value since it knows `α`.
- **Therefore:** A privacy-preserving MAC scheme requires either (a) MAC keys established **between participants** only (never seen by the coordinator), or (b) a separate authenticated preprocessing phase. This is a **Phase 1 design constraint** and must be addressed in the threat model (Phase 4.2).

### Environment knobs (reference)

| Variable | Role |
|----------|------|
| `UMPC_ALLOW_INSECURE_MPC` | Must be `1` to allow `PlaceholderMPCEngine`. |
| `UMPC_MALICIOUS_MPC` | Enables MAC/authenticated-path behavior in secure engine paths. |
| `UMPC_MALICIOUS_MPC_KEY` | Hex-encoded 32-byte field element used as MAC key; required when `UMPC_MALICIOUS_MPC=1`. |

### Key files (quick map)

| Area | Path |
|------|------|
| MPC warnings + `MPCEngine` | `internal/protocol/mpc/mpc.go` |
| Secure engine | `internal/protocol/mpc/secure_engine.go` |
| Placeholder engine | `internal/protocol/mpc/mpc.go`, `internal/protocol/mpc/types.go` |
| Coordinator flow + engine wiring | `internal/protocol/coordinator/protocol_flow.go` |
| Input submission handling | `internal/protocol/coordinator/protocol_flow.go` (`ProcessInputSubmission`) |
| Architecture narrative | `docs/architecture.md` |

---

## Phase 0 — Architecture decisions (blocker for all code)

**Rule:** No new MPC/coordinator code until these three are **written down** (this section + team sign-off).

<details>
<summary><strong>0.1 Relay vs peer-to-peer (network topology)</strong></summary>

**Question:** Who holds shares? Is the coordinator only a **message relay** (router), or is it a **computing party** that sees ciphertexts/shares?

| Option | Pros | Cons |
|--------|------|------|
| **A. Coordinator = relay only** | Matches “CO learns nothing”; simpler trust story | Requires participants (or helper nodes) to run crypto |
| **B. Full P2P** | Strongest decentralization | Hardest ops: NAT, discovery, session sync |
| **C. Coordinator as party + relay** | Fewer moving parts | Must prove CO still blind if it sees shares |

**Recommended default for this repo:** **A** — coordinator **blind relay** for MPC messages; **participants** (or designated “share holders”) run `ParticipantEngine` (Phase 1). Aligns with existing ZK “CO verifies policies without learning identity” story.

**Deliverable:** One-page diagram: message types, who decrypts, what CO stores (session metadata only vs any shares).

</details>

<details>
<summary><strong>0.2 Trusted dealer vs OT (preprocessing / Beaver triples)</strong></summary>

**Question:** Where do Beaver triples (or other preprocessing) come from?

| Option | Pros | Cons |
|--------|------|------|
| **Trusted dealer (offline)** | Fast to prototype | Extra trust anchor; must document clearly |
| **OT-based / MPC-in-the-head** | Stronger alignment with “no trusted third party” | **Multi-month** engineering (Phase 5) |

**Recommended default:** **Dealer or session-setup phase** for **Phase 2–3 prototypes**, with explicit **assumptions** in Phase 4; **OT-based triple generation** explicitly **out of scope** until Phase 5.

**Deliverable:** Assumption table: honest dealer vs semi-honest participants vs malicious.

</details>

<details>
<summary><strong>0.3 Max / min scope</strong></summary>

**Question:** Are max/min **in scope** for the first privacy-preserving release?

| Option | Implication |
|--------|----------------|
| **Defer max/min** | Ship **sum/average** + coordinator-blind relay first; **document** max/min as future |
| **Include max/min** | Requires **comparison** on secret-shared values (boolean/garbled/expensive arithmetic) — **Phase 3+** complexity |

**Recommended default:** **Defer** for v1 of privacy-preserving path; keep current `SecureMPCEngine` behavior **documented** under “legacy / research” paths until a dedicated milestone.

**Deliverable:** Feature matrix in Phase 4 doc: which functions are private under which mode.

</details>

**Phase 0 exit checklist**

- [x] 0.1 Topology chosen — Option A (coordinator = blind relay); see `docs/phases-0-and-1.md §0.1`
- [x] 0.2 Preprocessing model chosen — trusted dealer for core Phase 2–3 path; OT-based Beaver generation is Phase 5 track (**implemented** in `mpc/ot*.go`, see `phase5-future-work.md`); see `docs/phases-0-and-1.md §0.2`
- [x] 0.3 Max/min scope decided — deferred; sum/average only for v1; see `docs/phases-0-and-1.md §0.3`
- [x] Stakeholder / author sign-off — recorded in [`phases-0-and-1.md`](./phases-0-and-1.md) (Phase 0 sign-off table)

---

## Phase 1 — Foundation: interfaces and coordinator redesign

**Depends on:** Phase 0 complete.

<details>
<summary><strong>1.1 Threat model sketch (pre-doc)</strong></summary>

Before coding, align on: semi-honest vs malicious participants, honest-but-curious coordinator, and whether the **issuer** is trusted for what. This is **draft** input to Phase 4.

**Complete:** See [`phases-0-and-1.md`](./phases-0-and-1.md) §1.1 and authoritative `docs/threat-model-mpc.md`.

</details>

<details>
<summary><strong>1.2 Coordinator responsibility split</strong></summary>

**Goal:** Coordinator handles **session lifecycle, admission, routing**; **no** long-term storage of secrets that allow unilateral input reconstruction.

**Tasks:**

- List current coordinator state that holds MPC inputs or full share sets.
- Define **minimal** persisted state (session params, pseudonym keys for routing, **no** plaintext inputs).
- Define **message types** for relayed MPC rounds (may extend `internal/protocol/messages`).

**Complete:** [`phases-0-and-1.md`](./phases-0-and-1.md) §1.2; relay types in `internal/protocol/messages/relay.go`.

</details>

<details>
<summary><strong>1.3 Transport & encryption story</strong></summary>

**Goal:** TLS (or equivalent) between participants and coordinator; optional E2E layers for **participant-to-participant** payloads if CO is untrusted.

**Tasks:**

- Document channel assumptions (already partially in architecture doc).
- **Out of scope for Phase 1 minimum:** full P2P NAT traversal — can assume participants reachable via CO relay.

**Complete:** [`phases-0-and-1.md`](./phases-0-and-1.md) §1.3; gap documented in `threat-model-mpc.md` §5.6.

</details>

<details>
<summary><strong>1.4 ParticipantEngine — typed contract (most important)</strong></summary>

**Goal:** Every protocol in Phases 2–3 implements one **participant-side** interface; the coordinator **never** implements “full MPC” in secret.

**Why typed I/O:** Raw `[]byte` for inputs/outputs pushes encoding rules to every caller and **does not** freeze a contract. Inputs and outputs must be **field elements** (or explicit structs) in the MPC prime field; encoding is centralized (see `architecture.md` §7 Field and Encoding). The implementation may use `MPCFieldElement` as `[32]byte`, a `big.Int` wrapper, or the project’s internal `field25519` helpers — but the **API** must not be opaque bytes.

**Wire versioning (all new relay/MPC messages, Phases 1–3):** Every new message type carries **`Version uint8`**. Breaking wire/layout changes increment the version. **v0 research prototype:** backward compatibility is **not** guaranteed; the version bit still prevents silent half-protocol mismatches during development.

---

**SessionParams** (minimum; extend in a design PR if needed):

```go
// SessionParams is agreed before the first MPC round and bound into transcripts.
type SessionParams struct {
    Version          uint8         // wire protocol version (see above)
    Function         MPCFunction   // sum | average | …
    ParticipantCount int
    InputRange       RangePolicy   // valid input domain; ties to ARCHITECTURE §7.3
    RoundDeadline    time.Duration // per-round watchdog for abort (see Phase 2.0)
}

// RangePolicy: B = maximum absolute input value (see architecture.md §7.3).
// Enforcement is NOT only on B — it uses ParticipantCount n and Function:
//   - Sum/average: require n * B < (p-1)/2
//   - Product: require B^n < (p-1)/2 (non-modular outputs)
// Phase 2 range checks must call the same inequalities as §7.3 (shared helpers in mpc package, not ad hoc copies).
type RangePolicy struct {
    MaxAbsValue *big.Int // B; nil = invalid unless session defines B elsewhere (avoid in public API)
}
```

**Result type** (not raw bytes):

```go
// MPCResult is the decoded function output in the MPC field.
type MPCResult struct {
    Function MPCFunction
    Value    MPCFieldElement // extend to slices later if multi-output functions appear
}

// MPCFieldElement is one element in the MPC prime field (canonical 32-byte encoding per §7).
type MPCFieldElement [32]byte
```

**Input type:**

```go
// MPCInput is a single participant’s input as a field element (encoding rules live in mpc package / §7).
type MPCInput struct {
    Value MPCFieldElement
}
```

**Outbound** (required for relay routing):

```go
// Outbound is one message the participant asks the transport to send via the coordinator.
// Payload is logical plaintext; the transport layer encrypts/signs as required before relay.
type Outbound struct {
    To      [48]byte // recipient pseudonym; all-zero = broadcast to all admitted participants
    Round   int      // protocol round index (for logging, timeout, ordering)
    Payload []byte   // encrypted by transport before relay; not raw secrets on the wire
}
```

**ParticipantEngine** (illustrative — freeze types before Phase 2 code):

```go
type ParticipantEngine interface {
    InitSession(sessionID []byte, selfPID [48]byte, params SessionParams) error
    OnInput(in MPCInput) error
    HandleMessage(from [48]byte, msg []byte) ([]Outbound, error)
    NextMessages() ([]Outbound, error)
    Result() (MPCResult, bool) // ok=false if not yet finalized
    Reset()
}
```

**`Result()` semantics:** `ok=true` only after `HandleMessage` (or equivalent) has processed the **final** round message for the protocol — i.e. the engine has a well-defined terminal state. **Do not** poll `Result()` in a tight loop expecting early success; **do not** treat `ok=true` before the last round completes.

**Rules:**

- `MPCEngine` on the **coordinator** may become **thin** (routing + optional public output handling) or **removed** for secrets; **do not** bolt `ParticipantEngine` onto the existing `MPCEngine` without a design note.
- **Deliverable:** Interface + sequence diagrams for **sum** + **average** (round count, who sends `Outbound` to whom vs broadcast), with **`Result()`** only after the final inbound message.

</details>

<details>
<summary><strong>1.5 Cryptographic setup ordering (before online MPC)</strong></summary>

**Rule:** Steps **must** complete in this order; document in Phase 4 threat model.

1. **Admission phase** — ZK proofs; coordinator verifies and admits participants (existing flow).
2. **Key publication** — Coordinator publishes the **admitted participant list** and each participant’s **session public key** (for encrypting preprocessing material and optional E2E payloads). No triples before every admitted party has a key listed.
3. **Triple / preprocessing distribution** — Dealer (or batch job) encrypts Beaver triples **to participant public keys** and delivers; participants **only** decrypt locally.
4. **Session ready** — Coordinator signals **all** participants that preprocessing is complete (or N-of-N ACK).
5. **Online phase** — Input sharing and MPC rounds begin (`ParticipantEngine`).

**Dependency:** Phase 3.1 **depends** on 1.5 steps 2–3 completing before any online multiplication round that consumes triples.

</details>

**Phase 1 exit checklist**

- [x] `ParticipantEngine` + **`Outbound`**, **`SessionParams`**, **`MPCInput` / `MPCResult`** — typed, no raw-byte I/O; `internal/protocol/participant/engine.go`
- [x] **`RangePolicy`** with `MaxAbsValue *big.Int`; `Participants [][48]byte` on `SessionParams`
- [x] **`Result()`** semantics documented: terminal-state only; contract in engine.go godoc
- [x] **Wire `Version uint8`** in `SessionParams`, `MPCRelayMessage`, `SessionReadyNotification`
- [x] **Setup ordering** (1.5) diagrammed in `docs/diagrams/relay-topology.md`
- [x] Coordinator role documented as **router** — `RelayRouter` has no MPC logic; see `coordinator/relay.go`
- [x] Relay message shapes: `MPCRelayMessage`, `MPCRelayPollRequest/Response`, `SessionReadyNotification` in `messages/relay.go`
- [x] **§1.1–1.3 closure** — [`phases-0-and-1.md`](./phases-0-and-1.md) (threat sketch, CO vs legacy split, transport gap)

---

## Phase 2 — Sum / average with coordinator-blind relay

**Depends on:** Phase 1 complete (interface + routing).

**Goal:** End-to-end validation: **encrypted or share-wise relay**, **participant-side** linear combination, coordinator **only** forwards messages and learns **public outputs** (e.g. final aggregate) if the protocol allows.

<details>
<summary><strong>2.0 Abort protocol (dropout / timeout)</strong></summary>

**Problem:** If participant 3 of 5 broadcasts `d_i` but never sends a required unicast to participant 2, participant 2 blocks. **Timeouts** must be coordinated so the session does not hang or leak partial results.

**Specification (v1 default):**

| Aspect | Rule |
|--------|------|
| **Who detects timeout** | Coordinator tracks **round deadlines** (`SessionParams.RoundDeadline` per round or per session). Participants may also abort locally if their engine stalls. |
| **Coordinator action** | On timeout: broadcast **`SessionAbort`** (struct below) to **all** admitted participants for that session. |
| **Participant action** | On `SessionAbort` or local timeout: **clear** `ParticipantEngine` session state; **no** partial result is released as valid output. |
| **Partial results** | **No** release; treat session as failed.

**Wire type (minimum — freeze before Phase 2 exit):**

```go
// SessionAbort is broadcast by the coordinator when a round deadline is missed or policy is violated.
type SessionAbort struct {
    Version   uint8
    SessionID []byte
    Round     int
    Reason    string       // human-readable, for logging
    Missing   [][48]byte   // pseudonyms of participants who did not complete the round
}
```

**Deliverable:** `SessionAbort` implemented + integration test: one participant stops sending after round 1 → coordinator emits `SessionAbort` → others assert clean state + `Result()` never returns `ok=true`.

</details>

<details>
<summary><strong>2.1 Linear MPC on participants</strong></summary>

- Implement **sum** (and **average** as sum × public `1/n`) using **additive** or **Shamir** shares consistent with Phase 0.
- Ensure **no single party** (especially CO) holds a **full reconstruct set** for **per-user** secrets unless explicitly allowed in the threat model.

</details>

<details>
<summary><strong>2.2 Integration tests (including negative / privacy)</strong></summary>

**Positive:**

- Integration tests with **≥3** participants: **relay-only** coordinator.
- End-to-end **sum** and **average** match expected values with **known** test inputs.

**Negative — coordinator must not learn any participant’s input (concrete, once Phase 0 = relay is fixed):**

1. Run with **known** inputs \(x_1,\ldots,x_n\).
2. **Instrument** the coordinator’s message-handling path: log every **decoded scalar / field element / ciphertext** the coordinator processes (per message type), consistent with what the CO actually sees.
3. **Assert:** no logged value **equals** any \(x_i\) (unless the protocol intentionally sends that value in the clear — for relay sum, typically **no** participant input should appear verbatim).
4. **Second assertion:** Collect the **set of all values the coordinator is allowed to see** (e.g. partial aggregates, broadcast masks, **public** outputs). Assert that **knowing only that set** is **insufficient** to recover individual \(x_i\) under the **documented** sharing scheme (e.g. for additive shares: CO only sees \(a_i\) such that \(\sum a_i\) is fixed but each \(a_i\) is uniform; CO cannot solve for \(x_i\) without missing shares). Formalize the minimal algebraic statement in Phase 4.2.

**Note:** “Coordinator never receives enough shares” is a **possible** implementation check, but the **relay** model’s test is **stronger** when expressed as (3)+(4) above: it matches “what CO actually learns” rather than only counting messages.

</details>

<details>
<summary><strong>2.3 Benchmarks & docs</strong></summary>

- Extend benchmarks only after correctness tests pass.
- Update `docs/architecture.md` §Layer 5 to match **new** relay model (or link to Phase 4 threat model).

**Complete:** `test/benchmark/relay_benchmark_test.go` — `BenchmarkRelayRouterForward` (hot-path `Forward`). ARCHITECTURE Layer 5 updated (see Phase 4).

</details>

**Phase 2 exit checklist**

- [x] Sum + average E2E with **blind relay** topology — `TestRelaySum3Participants`, `TestRelaySum5Participants`, `TestRelayAverage3Participants`
- [x] **2.0** `SessionAbort` wire type in `participant/types.go`; abort broadcast in `RelayRouter.Abort`; `TestRelayAbortSignal` passes
- [x] **2.2** Negative test: `TestRelayCoordinatorDoesNotSeeInputs` — coordinator-observed payload count is logged at runtime (not a fixed constant); none equals any encoded raw input
- [x] **Range checks** use §7.3 bounds via `RangePolicy` + `SessionParams` (`n`, `Function`) — `ValidateInputRange` in `mpc/field_export.go`; called in `SumParticipantEngine.OnInput` and `ProductParticipantEngine.OnInput`; `TestRangeCheckEnforcement` passes
- [x] Tests green — 6/6 relay tests pass
- [x] Architecture doc (`architecture.md`) Layer 5 updated to relay model — component table, sum/avg + product protocols, privacy properties, legacy engine note
- [x] **2.3** Relay performance baseline — `test/benchmark/relay_benchmark_test.go` (`BenchmarkRelayRouterForward`)

---

## Phase 3 — Non-linear: Beaver triples & multiplication path

**Depends on:** Phase 2 stable.

**Goal:** **Product** (and fixed-point division if needed) **on shares**, without reverting to plaintext reconstruction on the coordinator.

<details>
<summary><strong>3.1 Preprocessing wiring & Beaver audit (concrete)</strong></summary>

- Implement triple consumption consistent with **Phase 0.2** (dealer vs future OT) and **Phase 1.5** (keys before triples).
- **Audit target:** `SecureMPCEngine.multiplyShares` uses masked differences \(d_i = x_i - a_i\), \(e_i = y_i - b_i\). **Public** values \(d = \sum d_i\), \(e = \sum e_i\) are **intentionally revealed** in standard Beaver multiplication — **not** secret inputs.

**Coordinator must not:**

- Run the **reconstruction** of \(d\) or \(e\) from shares **on the server** if participants are supposed to broadcast `d_i`/`e_i` themselves. The coordinator **relays** broadcast messages; participants reconstruct \(d\) and \(e\) **locally** from received broadcasts.
- **Verify in code review:** the coordinator’s path for the multiplication round contains **no summation over `d_i` (or `e_i`) values** to reconstruct global `d`/`e` unless the threat model explicitly allows the CO to learn `d`/`e` (they are public anyway — the point is **CO must not replace** participant-side aggregation or keep a **secret** share path that participants did not intend).

**Deliverable:** Checklist item in PR: “CO does not compute `sum(d_i)` / `sum(e_i)` in the relay layer; only forwards messages.”

</details>

<details>
<summary><strong>3.2 Max/min (only if Phase 0.3 says yes)</strong></summary>

- If in scope: plan **comparison** protocols; **do not** block Phase 2 on this.

</details>

**Phase 3 exit checklist**

- [x] Product path private under **documented** assumptions — `ProductParticipantEngine` + Beaver triples; `TestRelayProductCoordinatorBlindness` passes (runtime payload count in test log; none matches raw input); semi-honest guarantee documented in `docs/threat-model-mpc.md` §4.2
- [x] Dealer triple validity — `TestBeaverTripleValidity` (n=2..5): Σc_j = (Σa_j)·(Σb_j) ✓
- [x] Product correctness — `TestRelayProduct2/3/4Participants` all pass (6=2×3, 24=2×3×4, 30=1×2×3×5)
- [x] Coordinator relay router never computes `sum(d_i)` / `sum(e_i)` server-side — only forwards 64-byte broadcast payloads; verified in `relay.go`
- [x] Max/min: Decision 0.3 — deferred; not in scope for v1 (legacy `SecureMPCEngine` paths documented under "not guaranteed" in threat model §5.4)

---

## Phase 4 — Documentation & guarantees (not optional)

**Depends on:** Phases 0–2 at minimum (Phase 3 can be “in progress”).

<details>
<summary><strong>4.1 Architecture doc sync</strong></summary>

- Update `docs/architecture.md` Layer 5 and flow diagrams to **relay** model.
- Remove or qualify any statement that implies “CO never sees shares” **unless** the protocol guarantees it.

</details>

<details>
<summary><strong>4.2 Threat model document (required deliverable)</strong></summary>

**Minimum sections:**

1. **Parties:** Issuer, Coordinator, Participants, optional Dealer.
2. **Honest vs corrupted:** Which parties can the adversary control?
3. **Cryptographic assumptions:** DDH / BLS / pairing assumptions + MPC assumptions.
4. **What is guaranteed:** Unlinkability (existing) + **input privacy** (new) + **output** distribution.
5. **What is *not* guaranteed:** E.g. placeholder engine, insecure env flags, legacy paths — **including explicitly:**
   - **MAC-based share authentication** under **`UMPC_MALICIOUS_MPC` / `UMPC_MALICIOUS_MPC_KEY`:** The coordinator loads the MAC key from the environment (`configureMACKey` in `protocol_flow.go`). Linear MACs `MAC(x) = x·α` provide **no** security against a **malicious coordinator** that knows `α`, because it can forge tags for arbitrary shares. This path **does** model authentication **against malicious participants** when the coordinator is **honest** and the key is **not** known to corrupted participants — state that assumption clearly.
   - **Input privacy** is **not** guaranteed by the current centralized engine path until relay + Phase 2 tests pass.

**Deliverable file suggestion:** `docs/threat-model-mpc.md` (or merge into `architecture.md` §6 with a clear “MPC addendum”).

</details>

<details>
<summary><strong>4.3 Operator / reviewer checklist</strong></summary>

- Table: which `UMPC_*` env vars enable **insecure** behavior.
- “Safe configuration” for demos vs research.

</details>

**Phase 4 exit checklist**

- [x] Threat model doc merged — `docs/threat-model-mpc.md`; covers Phases 0–3; parties, adversary model, assumptions, guarantees, non-guarantees, feature matrix, env-var classification
- [x] architecture.md consistent — Layer 5 rewritten to relay model; flow diagram updated; cross-reference to `threat-model-mpc.md` added
- [x] **§4.3 Operator / reviewer** — env-var table and safe configuration in `threat-model-mpc.md` §7 (+ feature matrix §6)
- [x] Reviewer-facing one-pager — [`reviewer-one-pager-mpc.md`](./reviewer-one-pager-mpc.md) (export to PDF locally if required for submission)

---

## Phase 5 — Future work (do not block core)

**Scoped in:** [`phase5-future-work.md`](./phase5-future-work.md) (tracks, labels, explicit non-goals).

Explicitly **out of band** for the first privacy-preserving milestone:

| Track | Notes |
|--------|--------|
| **OT-based Beaver triple generation** | **Steps 1–4 implemented** in `internal/protocol/mpc/ot*.go` (see `phase5-future-work.md`); production hardening + malicious security still future |
| **Malicious security** | Full UC / composable proofs; audit-heavy |
| **Full P2P** | Discovery, NAT, reliability |
| **Post-quantum MPC** | Align with `architecture.md` §10 “future work” |

**Rule:** Issues in this track must be **labeled** `future-mpc` and must **not** block Phase 2 merge criteria.

---

## Master tracking checklist

Copy to an issue when you start execution.

| Phase | Status | Owner | Notes |
|-------|--------|-------|-------|
| 0 — Decisions | ✓ complete | | `docs/phases-0-and-1.md` — sign-off 2026-03-20 |
| 1 — Interfaces + CO redesign | ✓ complete | | `internal/protocol/participant/`; `coordinator/relay.go`; `docs/diagrams/relay-topology.md`; `docs/phases-0-and-1.md` |
| 2 — Sum/avg relay | ✓ complete | | `SumParticipantEngine` (sum+avg); 6 tests green; privacy test passes; `SessionAbort` broadcast wired |
| 3 — Product / triples | ✓ complete | | `ProductParticipantEngine` + Beaver triples; 7 tests green; CO blindness verified; dealer triple validity checked |
| 4 — Threat model + docs | ✓ complete | | `threat-model-mpc.md`; `architecture.md`; `reviewer-one-pager-mpc.md` |
| 5 — Future (OT / malicious) | ✓ Steps 1–4 done | Steps 1–4: DDH-ROT, n-party triples, interactive state machines, channel+TCP+TLS transports, IKNP OT extension (`mpc/ot*.go`); 29 tests green. Remaining: session-bound cert issuance, malicious security (separate track). |

---

## Appendix A — Review alignment (what must hold before execution)

| Topic | Status / requirement |
|-------|----------------------|
| Dependency chain | Correct — follow order at top of doc |
| Current state / centralization caveat | Correct — drives Phase 1 |
| Current state / MAC key caveat | Correct — `UMPC_MALICIOUS_MPC_KEY` on coordinator; Phase 4.2 §5 must state “not guaranteed vs malicious CO” |
| Phase 0 decisions | Defaults OK — relay, dealer, defer max/min |
| Phase 5 | Out-of-band; label `future-mpc` |
| `ParticipantEngine` | Must use **typed** `MPCInput` / `MPCResult` / `MPCFieldElement`, **`Outbound`**, **`SessionParams`** — **frozen before Phase 2 code** |
| `RangePolicy` | **`MaxAbsValue` B** + §7.3 inequalities with `n` and `Function` (sum/avg vs product) |
| `SessionAbort` | Typed in §2.0; required before Phase 2 exit |
| Phase 2.2 negative tests | Concrete: instrument CO, assert no \(x_i\) in CO view; assert partial views insufficient (see §2.2) |
| Phase 3.1 Beaver | CO must not run `sum(d_i)`/`sum(e_i)` aggregation server-side; relay only (see §3.1) |
| Abort / ordering / versioning | §2.0, §1.5, wire `Version` in §1.4 |

---

## Execution schedule (suggested)

**Status (2026-03-20):** Phases **0–4** are **complete** in repository (code + tests + docs). Phase **5** is **scoped** in [`phase5-future-work.md`](./phase5-future-work.md): **OT / Gilboa / TLS / IKNP** tracks for Beaver triples are **implemented** (see master table Phase 5 row); remaining Phase 5 work includes **malicious security**, **full P2P**, **PQ MPC**, **session-bound certs**, and **E2E relay encryption** — not blockers for the core relay milestone.

Historical schedule (for future projects or forks):

| When | Actions |
|------|---------|
| **Week 1** | Phase 0 decisions + doc refinements (`RangePolicy`, `SessionAbort`, `Result()`). |
| **Week 2** | Phase 1.4 interface freeze (types + `ParticipantEngine` stub). |
| **Week 3+** | Phase 1.5 diagram, Phase 2 relay + tests, Phase 3 product, Phase 4 threat model + reviewer one-pager. |

**Maintenance:** Re-run `go test ./test/integration -run 'Relay|Beaver|Range' -timeout 0` after relay changes (`-timeout 0` = no global limit; tests run to completion).
