// Package participant defines the participant-side types and interface for the
// UMPC relay MPC protocol (Phases 2–3).
//
// Design contract (frozen before Phase 2 implementation):
//
//   - All MPC inputs and outputs are typed field elements ([MPCFieldElement]),
//     not raw []byte. Encoding rules live in the mpc package and docs/architecture.md §7.
//   - [SessionParams] is agreed between coordinator and participants before the
//     first MPC round and bound into protocol transcripts.
//   - [Outbound] carries relay routing metadata; the transport layer is
//     responsible for encrypting payloads before forwarding.
//   - [SessionAbort] is the coordinator-broadcast abort signal; participants
//     must clear engine state on receipt without releasing partial results.
//
// Dependency: this package imports only the mpc package (for MPCFunction) and
// standard library packages. It must not import coordinator or messages packages.
package participant

import (
	"math/big"
	"time"

	"umpc/internal/protocol/mpc"
)

// MPCFieldElement is one element in the MPC prime field.
// Canonical little-endian 32-byte encoding, consistent with field25519
// (p = 2^255 − 19) as used throughout the mpc package.
// See docs/architecture.md §7 "Field and Encoding" for the full encoding spec.
type MPCFieldElement [32]byte

// MPCInput is a single participant's secret input for an MPC session,
// represented as a field element.
//
// Encoding rules (field25519 helpers in mpc package):
//   - Integer inputs: use mpc.EncodeFieldElementInt64 before placing in Value.
//   - Range constraint: |input| ≤ RangePolicy.MaxAbsValue (checked by Phase 2
//     range-check helpers; see SessionParams.InputRange and docs/architecture.md §7.3).
type MPCInput struct {
	Value MPCFieldElement
}

// MPCResult is the decoded output of the MPC computation for this session.
// Value is in the MPC prime field; callers must apply mpc.DecodeFieldElementInt64
// (or the equivalent) to recover the integer result.
type MPCResult struct {
	Function mpc.MPCFunction
	Value    MPCFieldElement
}

// RangePolicy describes the valid input domain for an MPC session.
//
// B = MaxAbsValue is the maximum absolute input value. The bound is enforced
// differently per function (see docs/architecture.md §7.3):
//
//	Sum / average : n * B  < (p−1)/2   where n = SessionParams.ParticipantCount
//	Product       : B^n   < (p−1)/2
//
// Phase 2 range-check code must use shared helpers from the mpc package that
// implement exactly these inequalities — do not add ad hoc copies.
type RangePolicy struct {
	// MaxAbsValue is B. Must not be nil; a nil value is invalid and will cause
	// range checks to fail.
	MaxAbsValue *big.Int
}

// SessionParams is the per-session parameter set agreed before the first MPC
// round. It is bound into challenge transcripts and verified by all parties.
//
// All fields must be set before calling ParticipantEngine.InitSession.
type SessionParams struct {
	// Version is the wire protocol version for relay/MPC messages in this session.
	// v0 = research prototype; backward compatibility is NOT guaranteed at v0.
	// Increment on any breaking wire or layout change.
	Version uint8

	// Function is the MPC function to compute.
	Function mpc.MPCFunction

	// ParticipantCount is the number of admitted participants for this session.
	// Used together with InputRange to enforce field-overflow bounds (§7.3).
	ParticipantCount int

	// InputRange describes the valid input domain for this session.
	// See RangePolicy and docs/architecture.md §7.3.
	InputRange RangePolicy

	// RoundDeadline is the per-round timeout. The coordinator tracks this via
	// SessionAbort; the engine may also abort locally if it stalls.
	// Zero means no enforced deadline (not recommended for production sessions).
	RoundDeadline time.Duration

	// Participants is the complete admitted participant list, in the order
	// published by the coordinator at session-ready time (Phase 1.5 step 2).
	// len(Participants) must equal ParticipantCount.
	// Each entry is a 48-byte compressed G1 pseudonym.
	Participants [][48]byte
}

// Outbound is one message the participant engine asks the coordinator to relay.
//
// # SECURITY WARNING — Transport encryption not yet implemented
//
// Payload contains raw field-element share bytes. These shares must be encrypted
// and authenticated before they reach the coordinator relay, otherwise the
// coordinator can see every participant's individual input shares and derive
// plaintext inputs.
//
// The required transport-layer encryption (Phase 1.3) is NOT yet implemented.
// Until it is, using SumParticipantEngine or ProductParticipantEngine in any
// setting where the coordinator is untrusted provides NO input privacy.
//
// The coordinator must forward Payload verbatim to the recipient(s) identified
// by To. Once transport encryption is added, Payload will be an authenticated
// ciphertext opaque to the relay.
type Outbound struct {
	// To is the 48-byte compressed G1 pseudonym of the intended recipient.
	// An all-zero value means broadcast to all admitted participants for this
	// session (excluding the sender).
	To [48]byte

	// Round is the MPC protocol round index this message belongs to.
	// Used by the coordinator for logging, round-deadline tracking, and
	// ordering enforcement.
	Round int

	// Payload is the message body. MUST be encrypted by the transport layer
	// before being forwarded. Currently sent in plaintext (Phase 1.3 pending).
	Payload []byte
}

// SessionAbort is broadcast by the coordinator when a round deadline is missed
// or a session policy is violated.
//
// On receipt, a ParticipantEngine MUST:
//  1. Call Reset() to clear all in-progress session state.
//  2. Never return ok=true from Result() for this session.
//
// The coordinator emits at most one SessionAbort per session.
type SessionAbort struct {
	// Version matches SessionParams.Version for the aborted session.
	Version uint8

	// SessionID identifies the aborted session.
	SessionID []byte

	// Round is the round index at which the abort was triggered.
	Round int

	// Reason is a human-readable explanation for logging purposes only.
	// Must not be used for protocol logic.
	Reason string

	// Missing lists the pseudonyms of participants who failed to complete
	// the round (empty when the abort is policy-driven rather than dropout).
	Missing [][48]byte
}
