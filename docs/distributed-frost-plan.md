# Distributed FROST Implementation Plan

**Goal:** Make the paper claim true. Signers must hold their own key shares and
run FROST Round 1 and Round 2 locally. The coordinator only aggregates — it never
uses secret key material after distributing it.

**Model:** Trusted-dealer key generation (coordinator runs `TrustedDealerKeyGen`)
is kept as a documented limitation. What changes is that key shares are
**distributed to and used by individual signers**, not kept and executed by the
coordinator. This is the smallest change that makes the system honest.

**Previous (removed) flow:**
```
Signer → (pid + ZK) → Coordinator → admits → Coordinator did ALL of FROST alone
```

**Implemented flow:**
```
Signer → (pid + ZK) → Coordinator → admits
Coordinator → distributes key share to each signer
Signer → Round 1: generate nonce locally → send (D_i, E_i) to Coordinator
Coordinator → collect t commitments → broadcast commitment list
Signer → Round 2: compute z_i locally → send to Coordinator
Coordinator → aggregate z_i values → result
```

**After each phase:** run `go build ./...` to confirm the build is clean before
moving on. Run the test suite (`go test tsig/test/unit/... -tags no_zk_snark`)
after phases that touch existing code.

---

## Status (2026-03)

**Phases 1–9 are implemented:** trusted-dealer `PrepareFROSTKeys`, HTTP **`/frost/key-share`**, **`/frost/commitment`**, **`/frost/commitment-list`**, **`/frost/partial-sig`**, **`cmd/signer -command participate`**, **`FinalizeDistributedFROSTSigning`**, integration tests. **Legacy** coordinator-only FROST (`executeFROST`) and **`submit-input`** are **removed**; `MessageTypeInputSubmission` returns **`ErrInputSubmissionDeprecated`**.

Normative description of the resulting model: **`architecture.md` §10.3**, **`project-working.md` §8**. **Phases 10+** below are optional (benchmarks / further polish).

The **“Phase N”** sections that follow record the original rollout plan (kept for traceability).

---

## Phase 1 — New Message Types

**File:** `internal/protocol/messages/types.go`

Add 5 new `MessageType` constants after `MessageTypeSessionReady`:

```go
MessageTypeKeyShareResponse      // coordinator → signer: their FROST key share
MessageTypeFROSTRound1Start      // coordinator → signer: begin Round 1
MessageTypeFROSTCommitment       // signer → coordinator: (D_i, E_i)
MessageTypeFROSTCommitmentList   // coordinator → signer: full list of commitments
MessageTypeFROSTPartialSig       // signer → coordinator: z_i
```

Add 5 new struct types to the same file:

```go
// KeyShareResponse carries a signer's FROST key share after admission.
// Sent by the coordinator once threshold participants are admitted.
type KeyShareResponse struct {
    SessionID      []byte
    Index          uint16        // signer's index in the t-of-n group
    SecretShare    []byte        // serialized scalar s_i — KEEP PRIVATE
    GroupPublicKey []byte        // serialized group PK (public)
    VSSCommitments [][]byte      // VSS commitments C_j = a_j·G (public)
    MessageToSign  []byte        // the message all signers will sign
}

// FROSTRound1Start signals signers to begin Round 1 (generate nonce + send commitment).
type FROSTRound1Start struct {
    SessionID     []byte
    MessageToSign []byte
}

// FROSTCommitment is sent by a signer to submit their Round 1 nonce commitment.
type FROSTCommitment struct {
    SessionID []byte
    Index     uint16
    Hiding    []byte  // D_i = d_i·G, serialized
    Binding   []byte  // E_i = e_i·G, serialized
}

// FROSTCommitmentList is sent by the coordinator once all t commitments are collected.
type FROSTCommitmentList struct {
    SessionID   []byte
    Commitments []FROSTCommitment  // full list, sorted by Index
}

// FROSTPartialSig is sent by a signer to submit their Round 2 partial signature.
type FROSTPartialSig struct {
    SessionID []byte
    Index     uint16
    ZI        []byte  // z_i scalar, serialized
}
```

**Verify:** `go build tsig/internal/protocol/messages/...` — clean.

---

## Phase 2 — Serialization for New Types

**File:** `internal/protocol/messages/serialization.go`

Add serialize/deserialize pairs for each new type. Follow the existing pattern
used for `PseudonymSubmission` and `ResultDistribution`:

- `SerializeKeyShareResponse(r *KeyShareResponse) ([]byte, error)`
- `DeserializeKeyShareResponse(data []byte) (*KeyShareResponse, error)`
- `SerializeFROSTCommitment(c *FROSTCommitment) ([]byte, error)`
- `DeserializeFROSTCommitment(data []byte) (*FROSTCommitment, error)`
- `SerializeFROSTCommitmentList(l *FROSTCommitmentList) ([]byte, error)`
- `DeserializeFROSTCommitmentList(data []byte) (*FROSTCommitmentList, error)`
- `SerializeFROSTPartialSig(s *FROSTPartialSig) ([]byte, error)`
- `DeserializeFROSTPartialSig(data []byte) (*FROSTPartialSig, error)`

Use `encoding/json` with base64 for byte slices (same pattern as existing code).

Add serialization unit tests in `test/unit/messages_serialization_test.go`:
- Round-trip test for each new type
- Verify binary fields survive base64 encode/decode

**Verify:** `go test tsig/test/unit -run TestSerialize -tags no_zk_snark` — all pass.

---

## Phase 3 — Coordinator Session FROST State

**File:** `internal/protocol/coordinator/types.go`

Add new `SessionStatus` values:

```go
SessionStatusFROSTKeyDist   // distributing key shares to signers
SessionStatusFROSTRound1    // collecting Round 1 commitments
SessionStatusFROSTRound2    // collecting Round 2 partial signatures
// SessionStatusCompleted already exists — reuse for aggregation done
```

Add FROST fields to the `Session` struct:

```go
// --- FROST distributed signing state ---

// FROSTGroupPK is the group public key from TrustedDealerKeyGen.
// Public; safe to share.
FROSTGroupPK []byte

// FROSTKeyShares maps pseudonym key → serialized KeyShare for that signer.
// Set after TrustedDealerKeyGen; cleared after all shares are distributed.
FROSTKeyShares map[string][]byte

// FROSTMessageToSign is the message being signed this round (= SessionID).
FROSTMessageToSign []byte

// FROSTCommitments maps signer Index → received FROSTCommitment.
// Populated during Round 1.
FROSTCommitments map[uint16]*messages.FROSTCommitment

// FROSTPartialSigs maps signer Index → received FROSTPartialSig.
// Populated during Round 2.
FROSTPartialSigs map[uint16]*messages.FROSTPartialSig

// FROSTMu protects all FROST round state above.
FROSTMu sync.Mutex
```

**Note:** Remove `FROSTInputs`, `FROSTInputMu`, `FROSTExecuted` from `Session` —
these were part of the old coordinator-centric model and are no longer needed.
Check for usages first with grep, update any references.

**Verify:** `go build tsig/internal/protocol/coordinator/...` — clean.

---

## Phase 4 — Coordinator: Key Generation and Distribution

**File:** `internal/protocol/coordinator/protocol_flow.go`

Replace `executeFROST` with two functions:

**`prepareFROSTKeys(s *Session, threshold int) error`**

Called when `admittedCount >= threshold`. Runs trusted-dealer keygen and stores
shares in `s.FROSTKeyShares`, keyed by each admitted participant's pseudonym
string key (same key as `s.Participants`). Sets `s.Status = SessionStatusFROSTKeyDist`.

```
gpk, shares, err := frost.TrustedDealerKeyGen(t, n, rand.Reader)
for j, pid_key := range admittedPseudonymKeys:
    s.FROSTKeyShares[pid_key] = serialize(shares[j])
s.FROSTGroupPK = serialize(gpk)
s.FROSTMessageToSign = s.SessionID
s.Status = SessionStatusFROSTKeyDist
```

**File:** `internal/protocol/coordinator/message_handlers.go`

Add handler **`HandleKeyShareRequest`** (new HTTP endpoint `POST /frost/key-share`):

- Input: `{session_id, pseudonym_bytes[48]}` (signer identifies itself by pseudonym)
- Coordinator looks up `s.FROSTKeyShares[pseudonymKey]`
- Returns `KeyShareResponse{Index, SecretShare, GroupPublicKey, VSSCommitments, MessageToSign}`
- After returning, delete the entry from `s.FROSTKeyShares` (each share handed out once)
- When `len(s.FROSTKeyShares) == 0`: all shares distributed → set `s.Status = SessionStatusFROSTRound1`

**Register** the new endpoint in `RegisterAllHandlers`.

**Verify:**
- `go build tsig/internal/protocol/coordinator/...` — clean
- Write a quick unit test: create a session, call `prepareFROSTKeys`, verify `FROSTKeyShares`
  has one entry per admitted participant and each entry deserializes to a valid `frost.KeyShare`

---

## Phase 5 — Coordinator: Round 1 Commitment Collection

**File:** `internal/protocol/coordinator/message_handlers.go`

Add handler **`HandleFROSTCommitment`** (new HTTP endpoint `POST /frost/commitment`):

- Input: deserialized `FROSTCommitment{SessionID, Index, Hiding, Binding}`
- Validate: session exists, `Status == SessionStatusFROSTRound1`, Index not already seen
- Store: `s.FROSTCommitments[msg.Index] = &msg`
- When `len(s.FROSTCommitments) == threshold`:
  - Sort commitments by Index (required by RFC 9591 §4.3)
  - Build `FROSTCommitmentList`
  - Store in session for signers to poll
  - Set `s.Status = SessionStatusFROSTRound2`

Add handler **`HandleFROSTCommitmentListPoll`** (GET `/frost/commitment-list`):

- Input: `{session_id}`
- Returns the stored `FROSTCommitmentList` once `Status == SessionStatusFROSTRound2`
- Returns `{"status": "waiting"}` while still in `FROSTRound1`

**Register** both new endpoints in `RegisterAllHandlers`.

**Verify:** `go build tsig/internal/protocol/coordinator/...` — clean.

---

## Phase 6 — Coordinator: Round 2 Partial Sig Collection + Aggregation

**File:** `internal/protocol/coordinator/message_handlers.go`

Add handler **`HandleFROSTPartialSig`** (new HTTP endpoint `POST /frost/partial-sig`):

- Input: deserialized `FROSTPartialSig{SessionID, Index, ZI}`
- Validate: session exists, `Status == SessionStatusFROSTRound2`, Index not already seen
- Store: `s.FROSTPartialSigs[msg.Index] = &msg`
- When `len(s.FROSTPartialSigs) == threshold`:
  - Deserialize all commitments and partial sigs back into `[]frost.NonceCommitment`
    and `[]frost.PartialSignature`
  - Call `frost.Aggregate(msg, commitments, partials, gpk, pubKeys)`
  - Call `frost.Verify(msg, sig, gpk)` as sanity check
  - Store JSON result `{R, Z, GPK, threshold, admitted}` in `s.LastResult`
  - Set `s.Status = SessionStatusCompleted`

**Register** the new endpoint in `RegisterAllHandlers`.

**Verify:**
- `go build tsig/internal/protocol/coordinator/...` — clean
- Run existing coordinator unit tests: `go test tsig/test/unit -tags no_zk_snark` — all pass

---

## Phase 7 — Signer: FROST Participation Flow — **done**

**File:** `cmd/signer/main.go`

**Implemented:** subcommand **`participate`** runs the full FROST flow after admission (**`submit-input`** removed).

**Step 1 — Fetch key share** (`fetchKeyShare`):
```
POST /frost/key-share  {session_id, pseudonym_bytes}
→ KeyShareResponse{index, secret_share, group_pk, vss_commitments, message}
Deserialize secret_share → frost.KeyShare
Deserialize group_pk    → frost.GroupPublicKey
```

**Step 2 — Round 1: generate nonce and send commitment** (`frostRound1`):
```
nonce, commitment := frost.Commit(keyShare.Index, keyShare, rand.Reader)
POST /frost/commitment  {session_id, index, D_i, E_i}
Store nonce locally (in memory, needed for Round 2)
```

**Step 3 — Poll for commitment list** (`pollCommitmentList`):
```
GET /frost/commitment-list  {session_id}
Retry with 1s sleep until status != "waiting"
→ FROSTCommitmentList{commitments[]}
Deserialize all NonceCommitments
```

**Step 4 — Round 2: compute and send partial signature** (`frostRound2`):
```
partialSig := frost.Sign(message, keyShare, groupPK, nonce, commitments)
POST /frost/partial-sig  {session_id, index, z_i}
```

**Step 5 — Query result** (existing `get-result` — no change needed):
```
GET /message  {type: ResultQuery}
```

**Verify:**
- `go build tsig/cmd/signer/...` — clean
- Manual smoke test: start coordinator, issue credential, run `signer join`, then
  `signer participate`, verify result is returned by `signer get-result`

---

## Phase 8 — Integration Test: Full Distributed FROST Flow — **done**

**File:** `test/integration/frost_e2e_test.go`

**Implemented:** **`TestFROSTDistributedE2E`**, **`TestFROSTDistributedRejectsWrongPartialSig`**, **`TestProcessInputSubmissionDeprecated`**, etc.

Original checklist (for traceability):

Write **`TestFROSTDistributedE2E`**:

```
1. Start an in-process coordinator (NewProtocolFlow)
2. Issue t credentials (one per signer)
3. Each signer: derive pseudonym, generate ZK bundle, call ProcessPseudonymSubmission
4. Once t signers admitted: coordinator should be in FROSTKeyDist state
5. Each signer: call HandleKeyShareRequest with their pseudonym → receive key share
6. Each signer: frost.Commit → send FROSTCommitment
7. Coordinator transitions to FROSTRound2; signers poll commitment list
8. Each signer: frost.Sign → send FROSTPartialSig
9. Coordinator aggregates; query result
10. frost.Verify(result.sig, gpk) == true
```

Test for t ∈ {2, 5} to keep test time reasonable.

Also add **`TestFROSTDistributedRejectsWrongPartialSig`**:
- One signer submits a corrupted `z_i` (flip a bit)
- Aggregation should fail or verification should return false

**Verify:** `go test tsig/test/integration -run TestFROSTDistributed -tags no_zk_snark -v` — pass.

---

## Phase 9 — Remove / Update Old Coordinator-Centric Code — **done**

**`internal/protocol/coordinator/protocol_flow.go`:** `executeFROST` **removed**; `PrepareFROSTKeys` retained.

**`ProcessInputSubmission`:** returns **`ErrInputSubmissionDeprecated`** (HTTP still accepts `MessageTypeInputSubmission` for compatibility).

**`cmd/signer/main.go`:** **`submit-input`** exits with a message to use **`participate`**.

**Verify:** Full test suite clean:
```bash
go test tsig/test/unit/... tsig/test/integration/... -count=1 -tags no_zk_snark
```

---

## Phase 10 — Benchmark: E2E Admission → Distributed FROST — **done**

**File:** `test/benchmark/frost_benchmark_test.go` (`BenchmarkEndToEndDistributed`)

Original spec:

```
Setup (outside b.N):
  - Issue t credentials
  - Generate issuer key pair

Per b.N iteration:
  - Fresh session ID
  - t signers: derive pseudonym, ZK proofs, admit
  - t signers: fetch key share
  - t signers: Round 1 (Commit + send commitment)
  - Poll commitment list
  - t signers: Round 2 (Sign + send partial sig)
  - Aggregate
  - Verify

Sub-benchmarks: t ∈ {2, 5, 10, 20}
```

This is the benchmark that was previously missing — it covers the complete
admission → distributed FROST path in one measurement.

**Verify:**
```bash
go test -bench=BenchmarkEndToEndDistributed -benchtime=3s ./test/benchmark/...
```

---

## Phase 11 — Update Documentation — **done**

**Updated:** `architecture.md` §10.3, §9.4, §12; `project-working.md` §8–§9, §13, §15; `audit-checklist.md` Areas 4–6; `research-roadmap-and-benchmarks.md` §1, §3; `README.md` doc index; this file (status + checklists).

---

## Completion Checklist

```
Phase 1  [x] New message types added and build clean
Phase 2  [x] Serialization added, round-trip unit tests pass
Phase 3  [x] Session FROST state fields added, build clean
Phase 4  [x] prepareFROSTKeys + key-share HTTP working
Phase 5  [x] FROST commitment + commitment-list working
Phase 6  [x] FROST partial-sig + aggregation working
Phase 7  [x] Signer participate flow working
Phase 8  [x] TestFROSTDistributedE2E passes for t=2 and t=5
Phase 9  [x] Old coordinator-centric code removed
Phase 10 [x] BenchmarkEndToEndDistributed in frost_benchmark_test.go
Phase 11 [x] Docs aligned (this pass)
```

---

## What this does NOT change (keep as-is)

- PS credential issuance and ZK proof bundle — unchanged
- Admission verification (`VerifyAdmissionRequest`) — unchanged
- FROST cryptographic primitives (`internal/protocol/frost/`) — unchanged
- Non-revocation Groth16 extension — unchanged
- TLS transport — unchanged
- `TrustedDealerKeyGen` still used — documented limitation, acceptable for paper

---

*Once Phase 8 passes: the artifact matches the intended flow — unlinkable admission at the pseudonym layer (see `architecture.md`), FROST with signer-side Round 1/2 and coordinator aggregation, and no long-term retention of key shares on the coordinator after distribution. Key generation remains **trusted-dealer** (`architecture.md` §6.3): the coordinator sees all secrets at generation time; the paper should not claim a DKG-style model without saying so.*
