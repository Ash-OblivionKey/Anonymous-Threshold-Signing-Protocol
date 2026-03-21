package mpc

// Phase 5 Step 2 — Interactive Gilboa 2-party multiplication state machines.
//
// This file refactors the fused gilboaMulInMemory logic from ot_triple.go into
// two independent party state machines — GilboaSender (Party A, holds x) and
// GilboaReceiver (Party B, holds y) — that communicate via typed round messages.
//
// # Protocol (3 messages)
//
//   Round 1 (A→B): A samples 255 ROT sender states, sends {A_i} (G1 points).
//   Round 2 (B→A): B samples 255 ROT receiver states using choice bits y_i,
//                  sends {B_i} (G1 points).
//   Round 3 (A→B): A finalizes each ROT to get (K0_i, K1_i), samples r_i,
//                  sends encrypted pairs {(e0_i, e1_i)}.
//   Finalize (B):  B decrypts each OT and accumulates receiverShare.
//
// # Network readiness
//
// The round messages (GilboaRound1, GilboaRound2, GilboaRound3) are self-contained
// byte-array structs. They contain no unexported state and can be serialised
// (JSON or binary) and transmitted over any authenticated channel.
//
// The current caller (gilboaMulInMemory) runs the 4 steps in the same goroutine
// for in-memory simulation. To split across hosts, replace gilboaMulInMemory
// with a networked exchange of the three round messages.
//
// # Security
//
// Identical to ot_triple.go Step 1: semi-honest, DDH over BLS12-381 G1.
// The round messages reveal no information beyond what a semi-honest party
// would learn: Party A learns nothing about y; Party B learns only m_{y_i,i}
// (not both m0 and m1 per OT).

import (
	"fmt"
	"math/big"
)

// numGilboaBits is the number of ROTs per multiplication, equal to the number
// of significant bits in a field25519 element (p < 2^255 ⟹ 255 bits suffice).
const numGilboaBits = 255

// ─────────────────────────── Wire messages ───────────────────────────────────

// GilboaRound1 is Party A's opening message (A → B).
// It carries one ROT sender-public value per bit of the field element.
//
// Wire size: 255 × 48 bytes = 12 240 bytes.
type GilboaRound1 struct {
	RotMsgs [numGilboaBits]rotSenderRound1
}

// GilboaRound2 is Party B's response (B → A).
// It carries one ROT receiver-response per bit (incorporating B's choice bits).
//
// Wire size: 255 × 48 bytes = 12 240 bytes.
type GilboaRound2 struct {
	RotMsgs [numGilboaBits]rotReceiverRound2
}

// GilboaRound3 is Party A's final message (A → B).
// E0[i] and E1[i] are XOR-encrypted field elements for OT slot i.
// Party B decrypts exactly one of the two using the ROT key it holds.
//
// Wire size: 255 × 64 bytes = 16 320 bytes.
type GilboaRound3 struct {
	E0 [numGilboaBits][FieldElementSize]byte // OT message 0 (r_i) encrypted
	E1 [numGilboaBits][FieldElementSize]byte // OT message 1 (r_i + x·2^i) encrypted
}

// ─────────────────────────── Party A — Sender ────────────────────────────────

// GilboaSender is Party A's state machine for one 2-party Gilboa multiplication.
// Party A holds the multiplicand x.
//
// Lifecycle: NewGilboaSender → Round3 → done.
// (Round1 is implicit in the constructor; GilboaRound1 is returned there.)
type GilboaSender struct {
	x         *big.Int
	rotStates [numGilboaBits]*rotSenderState
	pow2      [numGilboaBits]*big.Int // 2^i mod p for i=0..254
}

// NewGilboaSender initialises Party A with multiplicand x ∈ F_p and returns
// the sender state together with its first-round message (to be sent to B).
func NewGilboaSender(x *big.Int) (*GilboaSender, GilboaRound1, error) {
	s := &GilboaSender{x: new(big.Int).Set(x)}

	// Precompute powers of 2 mod p.
	s.pow2[0] = big.NewInt(1)
	for i := 1; i < numGilboaBits; i++ {
		s.pow2[i] = fieldAdd(s.pow2[i-1], s.pow2[i-1])
	}

	var r1 GilboaRound1
	for i := 0; i < numGilboaBits; i++ {
		st, msg, err := newROTSender()
		if err != nil {
			return nil, GilboaRound1{}, fmt.Errorf("GilboaSender bit %d: %w", i, err)
		}
		s.rotStates[i] = st
		r1.RotMsgs[i] = msg
	}
	return s, r1, nil
}

// Round3 finalises each ROT using B's responses, samples the random masks r_i,
// builds the ciphertext pairs, and returns the round-3 message along with A's
// additive share (= −Σr_i mod p).
//
// Must be called exactly once after NewGilboaSender.
func (s *GilboaSender) Round3(r2 GilboaRound2) (GilboaRound3, *big.Int, error) {
	var r3 GilboaRound3
	senderShare := big.NewInt(0)

	for i := 0; i < numGilboaBits; i++ {
		k0, k1, err := s.rotStates[i].finalizeSender(r2.RotMsgs[i])
		if err != nil {
			return GilboaRound3{}, nil, fmt.Errorf("GilboaSender.Round3 bit %d finalize: %w", i, err)
		}

		// Sample r_i ← F_p.
		ri, err := randomFieldElement()
		if err != nil {
			return GilboaRound3{}, nil, fmt.Errorf("GilboaSender.Round3 bit %d sample r: %w", i, err)
		}

		// m0 = r_i,  m1 = r_i + x·2^i mod p
		m0Bytes := fieldElementToBytes(ri)
		m1 := fieldAdd(ri, fieldMul(s.x, s.pow2[i]))
		m1Bytes := fieldElementToBytes(m1)

		// Encrypt: e0 = m0 XOR k0,  e1 = m1 XOR k1
		copy(r3.E0[i][:], rotXOR(m0Bytes, k0))
		copy(r3.E1[i][:], rotXOR(m1Bytes, k1))

		// Accumulate sender share: −r_i
		senderShare = fieldAdd(senderShare, fieldSub(big.NewInt(0), ri))
	}

	return r3, senderShare, nil
}

// ─────────────────────────── Party B — Receiver ──────────────────────────────

// GilboaReceiver is Party B's state machine for one 2-party Gilboa multiplication.
// Party B holds the multiplier y.
//
// Lifecycle: NewGilboaReceiver → Finalize → done.
// (Round2 is implicit in the constructor; GilboaRound2 is returned there.)
type GilboaReceiver struct {
	rotStates  [numGilboaBits]*rotReceiverState
	choiceBits [numGilboaBits]byte // y_i for i=0..254
}

// NewGilboaReceiver initialises Party B with multiplier y ∈ F_p, processes
// A's first-round message, and returns the receiver state with its round-2
// response (to be sent back to A).
func NewGilboaReceiver(y *big.Int, r1 GilboaRound1) (*GilboaReceiver, GilboaRound2, error) {
	r := &GilboaReceiver{}
	for i := 0; i < numGilboaBits; i++ {
		r.choiceBits[i] = byte(y.Bit(i)) // i-th bit of y (LSB first)
	}

	var r2 GilboaRound2
	for i := 0; i < numGilboaBits; i++ {
		st, msg, err := newROTReceiver(r.choiceBits[i], r1.RotMsgs[i])
		if err != nil {
			return nil, GilboaRound2{}, fmt.Errorf("GilboaReceiver bit %d: %w", i, err)
		}
		r.rotStates[i] = st
		r2.RotMsgs[i] = msg
	}
	return r, r2, nil
}

// Finalize processes A's round-3 ciphertexts and returns B's additive share
// (= Σm_{y_i,i} = Σr_i + x·y mod p).
//
// Must be called exactly once after NewGilboaReceiver.
func (r *GilboaReceiver) Finalize(r3 GilboaRound3) (*big.Int, error) {
	receiverShare := big.NewInt(0)

	for i := 0; i < numGilboaBits; i++ {
		kChoice, err := r.rotStates[i].finalizeReceiver()
		if err != nil {
			return nil, fmt.Errorf("GilboaReceiver.Finalize bit %d: %w", i, err)
		}

		// Select the ciphertext matching this bit's choice.
		var eChoice [FieldElementSize]byte
		if r.choiceBits[i] == 0 {
			eChoice = r3.E0[i]
		} else {
			eChoice = r3.E1[i]
		}

		// Decrypt: m_{y_i} = e_{y_i} XOR kChoice
		plaintext := rotXOR(eChoice[:], kChoice)
		val, err := fieldElementFromBytes(plaintext)
		if err != nil {
			return nil, fmt.Errorf("GilboaReceiver.Finalize bit %d: decoded value out of field range: %w", i, err)
		}

		receiverShare = fieldAdd(receiverShare, val)
	}

	return receiverShare, nil
}

// ─────────────────── Goroutine-separated execution (Step 3a) ─────────────────

// gilboaMulInMemory runs the Gilboa protocol with Party A and Party B in
// separate goroutines, exchanging round messages via in-process channels.
//
// This replaces the earlier single-goroutine (fused) simulation: the two
// parties now block on each other's sends just as they would over a real
// network, providing true goroutine separation without requiring an actual
// TCP connection.
//
// Returns (senderShare, receiverShare) where senderShare + receiverShare = x·y mod p.
//
// To run across real hosts, call RunGilboaSender / RunGilboaReceiver (ot_run.go)
// directly with NewGilboaTCPSenderConn / NewGilboaTCPReceiverConn over a TLS
// connection — this function does not need to change.
func gilboaMulInMemory(x, y *big.Int) (*big.Int, *big.Int, error) {
	return gilboaMulConcurrent(x, y)
}
