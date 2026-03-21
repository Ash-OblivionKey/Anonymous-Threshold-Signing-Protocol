package mpc

// Phase 5 Step 1 — 2-party DDH-based Random Oblivious Transfer over BLS12-381 G1.
//
// # Protocol (Naor-Pinkas 2001 / "Simplest OT" style)
//
// Sender S holds nothing initially; Receiver R holds choice bit c ∈ {0,1}.
//
//   Round 1 (S → R): S samples a ←$ Z_r, sends A = a·G.
//   Round 2 (R → S): R samples b ←$ Z_r.
//                    If c=0: sends B = b·G.
//                    If c=1: sends B = b·G + A.
//   Finalize S:
//     K0 = H("OT0" ‖ (a·B).Compressed)   — key for choice 0
//     K1 = H("OT1" ‖ (a·(B−A)).Compressed) — key for choice 1
//   Finalize R:
//     K_c = H("OTc" ‖ (b·A).Compressed)
//
// Correctness:
//   c=0: b·A = ab·G = a·B  → K_c = K0  ✓
//   c=1: b·A = ab·G, B−A = b·G, a·(B−A) = ab·G  → K_c = K1  ✓
//
// Security: semi-honest, DDH over BLS12-381 G1.
//
// # Usage in this package
//
// This file is used only by [gilboaMulInMemory] in ot_triple.go.
// It is NOT an interactive network protocol; the two parties' functions run
// in the same process to simulate the protocol for research prototype purposes.
// A real deployment must run each party on a separate host with an authenticated
// channel between them.
//
// See phase5-future-work.md §OT-based Beaver triple generation.

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/ecc/bls12381"
)

// rotDST0 / rotDST1 are domain separation tags for the two ROT output keys.
// Including the choice bit in the DST prevents accidental key reuse.
var (
	rotDST0 = []byte("UMPC-ROT-K0-v0")
	rotDST1 = []byte("UMPC-ROT-K1-v0")
)

// rotSenderState holds the sender's private values after round 1.
type rotSenderState struct {
	a *bls12381.Scalar // private random scalar
	A *bls12381.G1     // A = a·G (public, sent to receiver)
}

// rotReceiverState holds the receiver's private values after round 2.
type rotReceiverState struct {
	b      *bls12381.Scalar
	choice byte         // 0 or 1
	A      *bls12381.G1 // sender's A, needed to finalize
}

// rotSenderRound1 is the sender's first-round message (sent to the receiver).
type rotSenderRound1 struct {
	A [48]byte // compressed G1 point (48 bytes)
}

// rotReceiverRound2 is the receiver's response to the sender.
type rotReceiverRound2 struct {
	B [48]byte // compressed G1 point (48 bytes)
}

// newROTSender initialises a fresh sender state and returns the round-1 message.
func newROTSender() (*rotSenderState, rotSenderRound1, error) {
	a := &bls12381.Scalar{}
	// Use 64 bytes (512 bits) to keep scalar bias below 2^{-253}.
	var buf [64]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, rotSenderRound1{}, fmt.Errorf("ROT sender: random scalar: %w", err)
	}
	a.SetBytes(buf[:])

	A := &bls12381.G1{}
	A.ScalarMult(a, bls12381.G1Generator())

	msg := rotSenderRound1{}
	copy(msg.A[:], A.BytesCompressed())
	return &rotSenderState{a: a, A: A}, msg, nil
}

// newROTReceiver processes the sender's round-1 message and returns the
// receiver's state and its round-2 response.
func newROTReceiver(choice byte, senderMsg rotSenderRound1) (*rotReceiverState, rotReceiverRound2, error) {
	if choice > 1 {
		return nil, rotReceiverRound2{}, errors.New("ROT receiver: choice must be 0 or 1")
	}

	A := &bls12381.G1{}
	if err := A.SetBytes(senderMsg.A[:]); err != nil {
		return nil, rotReceiverRound2{}, fmt.Errorf("ROT receiver: parse sender G1 point: %w", err)
	}

	b := &bls12381.Scalar{}
	// Use 64 bytes (512 bits) to keep scalar bias below 2^{-253}.
	var buf [64]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, rotReceiverRound2{}, fmt.Errorf("ROT receiver: random scalar: %w", err)
	}
	b.SetBytes(buf[:])

	// bG = b·G
	bG := &bls12381.G1{}
	bG.ScalarMult(b, bls12381.G1Generator())

	// B = b·G (choice=0) or b·G + A (choice=1)
	B := &bls12381.G1{}
	if choice == 0 {
		if err := B.SetBytes(bG.BytesCompressed()); err != nil {
			return nil, rotReceiverRound2{}, fmt.Errorf("ROT receiver: copy bG: %w", err)
		}
	} else {
		B.Add(bG, A)
	}

	msg := rotReceiverRound2{}
	copy(msg.B[:], B.BytesCompressed())
	return &rotReceiverState{b: b, choice: choice, A: A}, msg, nil
}

// finalizeSender processes the receiver's round-2 message and returns (K0, K1).
//
// The sender must use K0 to encrypt the message intended for choice=0 and K1 for choice=1.
func (s *rotSenderState) finalizeSender(receiverMsg rotReceiverRound2) (k0, k1 [32]byte, err error) {
	B := &bls12381.G1{}
	if err = B.SetBytes(receiverMsg.B[:]); err != nil {
		return k0, k1, fmt.Errorf("ROT sender finalize: parse receiver G1 point: %w", err)
	}

	// K0 = H(DST0 ‖ (a·B).Compressed)
	aB := &bls12381.G1{}
	aB.ScalarMult(s.a, B)
	k0 = sha256.Sum256(append(rotDST0, aB.BytesCompressed()...))

	// K1 = H(DST1 ‖ (a·(B−A)).Compressed)
	// Compute B − A = B + (−A).
	negA := &bls12381.G1{}
	if err = negA.SetBytes(s.A.BytesCompressed()); err != nil {
		return k0, k1, fmt.Errorf("ROT sender finalize: copy A for negation: %w", err)
	}
	negA.Neg()
	BminusA := &bls12381.G1{}
	BminusA.Add(B, negA)
	aBminusA := &bls12381.G1{}
	aBminusA.ScalarMult(s.a, BminusA)
	k1 = sha256.Sum256(append(rotDST1, aBminusA.BytesCompressed()...))

	return k0, k1, nil
}

// finalizeReceiver returns K_{choice} = H(DST_c ‖ (b·A).Compressed).
func (r *rotReceiverState) finalizeReceiver() ([32]byte, error) {
	bA := &bls12381.G1{}
	bA.ScalarMult(r.b, r.A)

	dst := rotDST0
	if r.choice == 1 {
		dst = rotDST1
	}
	return sha256.Sum256(append(dst, bA.BytesCompressed()...)), nil
}

// rotXOR XORs a 32-byte slice with a [32]byte key, returning the 32-byte result.
// Used to encrypt/decrypt field elements in Gilboa multiplication.
func rotXOR(data []byte, key [32]byte) []byte {
	if len(data) != 32 {
		panic("rotXOR: data must be exactly 32 bytes")
	}
	out := make([]byte, 32)
	for i := range out {
		out[i] = data[i] ^ key[i]
	}
	return out
}
