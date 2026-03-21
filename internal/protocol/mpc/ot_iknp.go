package mpc

// Phase 5 Step 4 — IKNP OT Extension (Ishai-Kilian-Nissim-Petrank 2003).
//
// This file reduces the number of expensive DDH group operations in each
// Gilboa multiplication from 255×2 = 510 to 128×2 = 256, by running only
// k=128 "base" DDH-ROTs and extending to m=255 OTs using cheap PRG calls.
//
// # Protocol summary
//
// Roles:     GilboaSender (A, holds x) = IKNP extended-OT Sender = BASE OT Receiver.
//            GilboaReceiver (B, holds y) = IKNP extended-OT Receiver = BASE OT Sender.
//
// Round 1 (B→A): B sends k=128 base-OT-sender round-1 messages (G1 points).
// Round 2 (A→B): A sends k=128 base-OT-receiver round-2 messages with Δ bits.
//                B finalises base OTs → (K0_i, K1_i) pairs.
//                A finalises base OTs → K_{Δ_i, i} keys.
// Round 3 (B→A): B sends k correction vectors C^i = T^i ⊕ r ⊕ PRG(K1_i),
//                where T^i = PRG(K0_i) and r = m-bit choice vector (y bits).
// Round 4 (A→B): A reconstructs Q (Q^i = PRG(K_{Δ_i,i}) ⊕ Δ_i·C^i),
//                derives extended-OT keys by row-hashing Q,
//                and sends Gilboa ciphertexts (same format as GilboaRound3).
// Finalize (B):  B decrypts one ciphertext per bit using H(choice||j||rowT_j).
//
// # Correctness sketch (Q = T ⊕ r⊗Δ)
//
//   Δ_i=0: A receives K0_i, Q^i = PRG(K0_i) = T^i.
//   Δ_i=1: A receives K1_i, Q^i = PRG(K1_i) ⊕ C^i = T^i ⊕ r.
//   Row j: rowQ_j = rowT_j ⊕ (r_j · Δ).
//   K0_j = H(0,j,rowQ_j);  K1_j = H(1,j,rowQ_j ⊕ Δ).
//   B's key: K_{r_j,j} = H(r_j, j, rowT_j).
//   When r_j=0: rowQ_j = rowT_j    → K0_j = H(0,j,rowT_j) = B's key. ✓
//   When r_j=1: rowQ_j ⊕ Δ = rowT_j → K1_j = H(1,j,rowT_j) = B's key. ✓
//
// # Wire sizes
//
//   Round 1: 128 × 48 bytes = 6 144 bytes
//   Round 2: 128 × 48 bytes = 6 144 bytes
//   Round 3: 128 × 32 bytes = 4 096 bytes (correction)
//   Round 4: 255 × 64 bytes = 16 320 bytes (ciphertexts)
//   Total: 32 704 bytes  (vs 40 800 bytes for the 255-ROT Gilboa)
//
// # Performance
//
//   DDH group ops: 128×2 = 256  (vs 255×2 = 510 without IKNP — ~2× speedup)
//   PRG calls:     2×128 + 255 ≈ 511 SHA-256 evaluations (negligible)
//
// See phase5-future-work.md §OT Step 4 — IKNP OT Extension.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
)

// ─────────────────────────── IKNP constants ──────────────────────────────────

const (
	iknpK        = 128                // security parameter: number of base OTs
	iknpM        = numGilboaBits      // 255 extended OTs (one per Gilboa bit)
	iknpColBytes = 32                 // bytes per column: 256 bits (255 used, 1 padding)
	iknpRowBytes = iknpK / 8          // bytes per row: 128 bits → 16 bytes
)

// ─────────────────────────── Domain separation ───────────────────────────────

var (
	iknpPRGDST = []byte("UMPC-IKNP-PRG-v0") // PRG expansion DST
	iknpKeyDST = []byte("UMPC-IKNP-key-v0") // OT key derivation DST
)

// ─────────────────────────── Wire messages ───────────────────────────────────

// IKNPBaseRound1 is B's opening message: k base-OT sender round-1 messages (B→A).
// Wire size: 128 × 48 bytes = 6 144 bytes.
type IKNPBaseRound1 struct {
	RotMsgs [iknpK]rotSenderRound1
}

// IKNPBaseRound2 is A's response: k base-OT receiver round-2 messages (A→B).
// Wire size: 128 × 48 bytes = 6 144 bytes.
type IKNPBaseRound2 struct {
	RotMsgs [iknpK]rotReceiverRound2
}

// IKNPCorrectionMsg carries B's k correction vectors (B→A).
// C[i] = PRG(K0_i) ⊕ r ⊕ PRG(K1_i), where K0/K1 are the base-OT key pair for slot i.
// Wire size: 128 × 32 bytes = 4 096 bytes.
type IKNPCorrectionMsg struct {
	C [iknpK][iknpColBytes]byte
}

// IKNPCiphertexts carries A's encrypted Gilboa messages (A→B).
// Identical in structure to GilboaRound3.
// Wire size: 255 × 64 bytes = 16 320 bytes.
type IKNPCiphertexts struct {
	E0 [iknpM][FieldElementSize]byte
	E1 [iknpM][FieldElementSize]byte
}

// ─────────────────────────── Helper functions ────────────────────────────────

// iknpPRGExpand expands a 32-byte seed to iknpColBytes bytes using SHA-256.
// For iknpColBytes=32, a single SHA-256 call suffices.
func iknpPRGExpand(seed [32]byte) [iknpColBytes]byte {
	h := sha256.New()
	h.Write(iknpPRGDST)
	h.Write(seed[:])
	var out [iknpColBytes]byte
	copy(out[:], h.Sum(nil))
	return out
}

// iknpXORBytes XORs src into dst in-place (both iknpColBytes wide).
func iknpXORBytes(dst, src *[iknpColBytes]byte) {
	for b := 0; b < iknpColBytes; b++ {
		dst[b] ^= src[b]
	}
}

// iknpExtractRow extracts row j from a column-major bit matrix.
// cols stores k=128 columns, each iknpColBytes bytes (256 bits, LSB-first).
// Returns the j-th row as a k-bit value packed into iknpRowBytes bytes (LSB-first).
func iknpExtractRow(cols *[iknpK][iknpColBytes]byte, j int) [iknpRowBytes]byte {
	var row [iknpRowBytes]byte
	byteIdx := j / 8
	bitIdx := uint(j % 8)
	for i := 0; i < iknpK; i++ {
		bit := (cols[i][byteIdx] >> bitIdx) & 1
		row[i/8] |= bit << uint(i%8)
	}
	return row
}

// iknpHashKey derives one 32-byte OT key from (choice, slot index j, k-bit row).
// Includes a domain-separation tag and encodes j as 2-byte big-endian.
func iknpHashKey(choice int, j int, row [iknpRowBytes]byte) [32]byte {
	// Layout: DST (16 bytes) || j (2 bytes big-endian) || choice (1 byte) || row (16 bytes).
	var buf [16 + 2 + 1 + iknpRowBytes]byte
	copy(buf[:16], iknpKeyDST)
	binary.BigEndian.PutUint16(buf[16:18], uint16(j))
	buf[18] = byte(choice)
	copy(buf[19:], row[:])
	return sha256.Sum256(buf[:])
}

// ─────────────────────────── Party A — IKNP Sender ───────────────────────────

// IKNPGilboaSender is Party A's state for one IKNP-backed Gilboa multiplication.
// A acts as BASE OT RECEIVER with random correlation vector Δ.
//
// Lifecycle: NewIKNPGilboaSender → IKNPRound2(Round1) → IKNPRound4(Correction) → done.
type IKNPGilboaSender struct {
	x          *big.Int
	delta      [iknpK]byte                // Δ: k correlation bits (0 or 1)
	baseStates [iknpK]*rotReceiverState   // k base-OT receiver states
	pow2       [iknpM]*big.Int            // 2^i mod p for i=0..254
}

// NewIKNPGilboaSender initialises Party A with multiplicand x and samples Δ.
func NewIKNPGilboaSender(x *big.Int) (*IKNPGilboaSender, error) {
	s := &IKNPGilboaSender{x: new(big.Int).Set(x)}

	// Sample k random correlation bits Δ.
	var deltaBytes [iknpK / 8]byte
	if _, err := rand.Read(deltaBytes[:]); err != nil {
		return nil, fmt.Errorf("NewIKNPGilboaSender: sample Δ: %w", err)
	}
	for i := 0; i < iknpK; i++ {
		s.delta[i] = (deltaBytes[i/8] >> uint(i%8)) & 1
	}

	// Precompute 2^i mod p.
	s.pow2[0] = big.NewInt(1)
	for i := 1; i < iknpM; i++ {
		s.pow2[i] = fieldAdd(s.pow2[i-1], s.pow2[i-1])
	}
	return s, nil
}

// IKNPRound2 processes B's round-1 base-OT messages and returns A's round-2
// responses, acting as base-OT receiver with choice bits Δ.
func (s *IKNPGilboaSender) IKNPRound2(r1 IKNPBaseRound1) (IKNPBaseRound2, error) {
	var r2 IKNPBaseRound2
	for i := 0; i < iknpK; i++ {
		st, msg, err := newROTReceiver(s.delta[i], r1.RotMsgs[i])
		if err != nil {
			return IKNPBaseRound2{}, fmt.Errorf("IKNPRound2 base OT %d: %w", i, err)
		}
		s.baseStates[i] = st
		r2.RotMsgs[i] = msg
	}
	return r2, nil
}

// IKNPRound4 finalises the base OTs, reconstructs the Q matrix from the
// correction message, derives extended-OT keys, and builds Gilboa ciphertexts.
// Returns the ciphertexts and A's additive share (= −Σr_j mod p).
func (s *IKNPGilboaSender) IKNPRound4(corr IKNPCorrectionMsg) (IKNPCiphertexts, *big.Int, error) {
	// Step 1: finalise k base OTs → received keys K_{Δ_i, i}.
	var receivedKeys [iknpK][32]byte
	for i := 0; i < iknpK; i++ {
		k, err := s.baseStates[i].finalizeReceiver()
		if err != nil {
			return IKNPCiphertexts{}, nil, fmt.Errorf("IKNPRound4 base OT %d finalise: %w", i, err)
		}
		receivedKeys[i] = k
	}

	// Step 2: reconstruct Q columns.
	//   Q^i = PRG(K_{Δ_i,i}) ⊕ (Δ_i · C^i)
	//   When Δ_i=0: Q^i = T^i.   When Δ_i=1: Q^i = T^i ⊕ r.
	var Q [iknpK][iknpColBytes]byte
	for i := 0; i < iknpK; i++ {
		Q[i] = iknpPRGExpand(receivedKeys[i])
		if s.delta[i] == 1 {
			iknpXORBytes(&Q[i], &corr.C[i])
		}
	}

	// Step 3: pack Δ as a k-bit row (for K1 derivation: rowQ ⊕ Δ).
	var deltaRow [iknpRowBytes]byte
	for i := 0; i < iknpK; i++ {
		deltaRow[i/8] |= s.delta[i] << uint(i%8)
	}

	// Step 4: derive extended-OT keys and build Gilboa ciphertexts.
	var ct IKNPCiphertexts
	senderShare := big.NewInt(0)

	for j := 0; j < iknpM; j++ {
		rowQ := iknpExtractRow(&Q, j)

		var rowQxorDelta [iknpRowBytes]byte
		for b := 0; b < iknpRowBytes; b++ {
			rowQxorDelta[b] = rowQ[b] ^ deltaRow[b]
		}

		k0 := iknpHashKey(0, j, rowQ)
		k1 := iknpHashKey(1, j, rowQxorDelta)

		// Sample r_j ← F_p, encrypt m0 = r_j and m1 = r_j + x·2^j.
		rj, err := randomFieldElement()
		if err != nil {
			return IKNPCiphertexts{}, nil, fmt.Errorf("IKNPRound4 sample r[%d]: %w", j, err)
		}

		m0Bytes := fieldElementToBytes(rj)
		m1 := fieldAdd(rj, fieldMul(s.x, s.pow2[j]))
		m1Bytes := fieldElementToBytes(m1)

		copy(ct.E0[j][:], rotXOR(m0Bytes, k0))
		copy(ct.E1[j][:], rotXOR(m1Bytes, k1))

		senderShare = fieldAdd(senderShare, fieldSub(big.NewInt(0), rj))
	}

	return ct, senderShare, nil
}

// ─────────────────────────── Party B — IKNP Receiver ─────────────────────────

// IKNPGilboaReceiver is Party B's state for one IKNP-backed Gilboa multiplication.
// B acts as BASE OT SENDER, emitting round-1 messages before knowing A's Δ.
//
// Lifecycle: NewIKNPGilboaReceiver (→ Round1) → IKNPRound3(Round2) → IKNPFinalize(Ciphertexts).
type IKNPGilboaReceiver struct {
	choiceBits [iknpM]byte                // y_i for i=0..254 (Gilboa choice bits)
	T          [iknpK][iknpColBytes]byte  // T matrix columns (PRG(K0_i) per base OT)
	baseStates [iknpK]*rotSenderState     // k base-OT sender states
}

// NewIKNPGilboaReceiver initialises Party B with multiplier y, sets up k base-OT
// sender states, and returns the first round message.
func NewIKNPGilboaReceiver(y *big.Int) (*IKNPGilboaReceiver, IKNPBaseRound1, error) {
	r := &IKNPGilboaReceiver{}
	for i := 0; i < iknpM; i++ {
		r.choiceBits[i] = byte(y.Bit(i))
	}

	var r1 IKNPBaseRound1
	for i := 0; i < iknpK; i++ {
		st, msg, err := newROTSender()
		if err != nil {
			return nil, IKNPBaseRound1{}, fmt.Errorf("NewIKNPGilboaReceiver base OT %d: %w", i, err)
		}
		r.baseStates[i] = st
		r1.RotMsgs[i] = msg
	}
	return r, r1, nil
}

// IKNPRound3 finalises the k base OTs, computes the T matrix (T^i = PRG(K0_i)),
// and returns the correction message C^i = T^i ⊕ r ⊕ PRG(K1_i).
func (r *IKNPGilboaReceiver) IKNPRound3(r2 IKNPBaseRound2) (IKNPCorrectionMsg, error) {
	// Pack m-bit choice vector r into iknpColBytes bytes (LSB-first).
	var rBytes [iknpColBytes]byte
	for j := 0; j < iknpM; j++ {
		rBytes[j/8] |= r.choiceBits[j] << uint(j%8)
	}

	var corr IKNPCorrectionMsg
	for i := 0; i < iknpK; i++ {
		k0, k1, err := r.baseStates[i].finalizeSender(r2.RotMsgs[i])
		if err != nil {
			return IKNPCorrectionMsg{}, fmt.Errorf("IKNPRound3 base OT %d finalise: %w", i, err)
		}

		// T^i = PRG(K0_i) — preserved for IKNPFinalize.
		r.T[i] = iknpPRGExpand(k0)

		// C^i = T^i ⊕ r ⊕ PRG(K1_i) — computed in corr.C[i] (copy of T^i), T^i preserved.
		prg1 := iknpPRGExpand(k1)
		corr.C[i] = r.T[i] // value copy: T^i not mutated
		iknpXORBytes(&corr.C[i], &rBytes)
		iknpXORBytes(&corr.C[i], &prg1)
	}
	return corr, nil
}

// IKNPFinalize decrypts A's ciphertexts using B's extended-OT keys and returns
// B's additive share (= Σm_{y_j,j} = Σr_j + x·y mod p).
func (r *IKNPGilboaReceiver) IKNPFinalize(ct IKNPCiphertexts) (*big.Int, error) {
	receiverShare := big.NewInt(0)

	for j := 0; j < iknpM; j++ {
		// B's key: K_{r_j,j} = H(r_j, j, rowT_j).
		rowT := iknpExtractRow(&r.T, j)
		kChoice := iknpHashKey(int(r.choiceBits[j]), j, rowT)

		// Select and decrypt the matching ciphertext.
		var eChoice [FieldElementSize]byte
		if r.choiceBits[j] == 0 {
			eChoice = ct.E0[j]
		} else {
			eChoice = ct.E1[j]
		}

		plaintext := rotXOR(eChoice[:], kChoice)
		val, err := fieldElementFromBytes(plaintext)
		if err != nil {
			return nil, fmt.Errorf("IKNPFinalize bit %d: decoded value out of field range: %w", j, err)
		}
		receiverShare = fieldAdd(receiverShare, val)
	}
	return receiverShare, nil
}

// ─────────────────────── In-process concurrent simulation ────────────────────

// gilboaMulIKNP runs the IKNP-backed Gilboa protocol with Party A and Party B
// in separate goroutines, exchanging the four round messages via channels.
//
// Returns (senderShare, receiverShare) where senderShare + receiverShare = x·y mod p.
func gilboaMulIKNP(x, y *big.Int) (*big.Int, *big.Int, error) {
	br1Ch := make(chan IKNPBaseRound1, 1)
	br2Ch := make(chan IKNPBaseRound2, 1)
	corrCh := make(chan IKNPCorrectionMsg, 1)
	ctCh := make(chan IKNPCiphertexts, 1)

	type shareResult struct {
		share *big.Int
		err   error
	}
	sCh := make(chan shareResult, 1)
	rCh := make(chan shareResult, 1)

	// Party A (sender): base OT receiver, then sends ciphertexts.
	go func() {
		sender, err := NewIKNPGilboaSender(x)
		if err != nil {
			sCh <- shareResult{nil, fmt.Errorf("gilboaMulIKNP sender init: %w", err)}
			return
		}
		br2, err := sender.IKNPRound2(<-br1Ch)
		if err != nil {
			sCh <- shareResult{nil, fmt.Errorf("gilboaMulIKNP sender round2: %w", err)}
			return
		}
		br2Ch <- br2
		ct, sShare, err := sender.IKNPRound4(<-corrCh)
		if err != nil {
			sCh <- shareResult{nil, fmt.Errorf("gilboaMulIKNP sender round4: %w", err)}
			return
		}
		ctCh <- ct
		sCh <- shareResult{sShare, nil}
	}()

	// Party B (receiver): base OT sender, then finalises.
	go func() {
		receiver, br1, err := NewIKNPGilboaReceiver(y)
		if err != nil {
			rCh <- shareResult{nil, fmt.Errorf("gilboaMulIKNP receiver init: %w", err)}
			return
		}
		br1Ch <- br1
		corr, err := receiver.IKNPRound3(<-br2Ch)
		if err != nil {
			rCh <- shareResult{nil, fmt.Errorf("gilboaMulIKNP receiver round3: %w", err)}
			return
		}
		corrCh <- corr
		rShare, err := receiver.IKNPFinalize(<-ctCh)
		if err != nil {
			rCh <- shareResult{nil, fmt.Errorf("gilboaMulIKNP receiver finalize: %w", err)}
			return
		}
		rCh <- shareResult{rShare, nil}
	}()

	sr := <-sCh
	rr := <-rCh
	if sr.err != nil {
		return nil, nil, sr.err
	}
	if rr.err != nil {
		return nil, nil, rr.err
	}
	return sr.share, rr.share, nil
}

// ─────────────────────────── n-party IKNP triple generation ──────────────────

// GenerateAdditiveBeaverSharesIKNP generates one Beaver triple (a, b, c = a*b)
// split into n additive shares, using IKNP-backed Gilboa for all cross-terms.
//
// This is a drop-in for GenerateAdditiveBeaverSharesOT that uses ~2× fewer
// expensive DDH group operations (128 vs 255 per pair).
func GenerateAdditiveBeaverSharesIKNP(n int) ([]AdditiveBeaverShare, error) {
	if n < 2 {
		return nil, fmt.Errorf("GenerateAdditiveBeaverSharesIKNP: need at least 2 participants, got %d", n)
	}

	aShares := make([]*big.Int, n)
	bShares := make([]*big.Int, n)
	for i := 0; i < n; i++ {
		a, err := randomFieldElement()
		if err != nil {
			return nil, fmt.Errorf("GenerateAdditiveBeaverSharesIKNP: sample a[%d]: %w", i, err)
		}
		b, err := randomFieldElement()
		if err != nil {
			return nil, fmt.Errorf("GenerateAdditiveBeaverSharesIKNP: sample b[%d]: %w", i, err)
		}
		aShares[i], bShares[i] = a, b
	}

	cShares := make([]*big.Int, n)
	for i := 0; i < n; i++ {
		cShares[i] = fieldMul(aShares[i], bShares[i])
	}

	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			leftIJ, rightIJ, err := gilboaMulIKNP(aShares[i], bShares[j])
			if err != nil {
				return nil, fmt.Errorf("GenerateAdditiveBeaverSharesIKNP: IKNP Gilboa(%d,%d): %w", i, j, err)
			}
			leftJI, rightJI, err := gilboaMulIKNP(aShares[j], bShares[i])
			if err != nil {
				return nil, fmt.Errorf("GenerateAdditiveBeaverSharesIKNP: IKNP Gilboa(%d,%d): %w", j, i, err)
			}
			cShares[i] = fieldAdd(fieldAdd(cShares[i], leftIJ), rightJI)
			cShares[j] = fieldAdd(fieldAdd(cShares[j], rightIJ), leftJI)
		}
	}

	result := make([]AdditiveBeaverShare, n)
	for i := 0; i < n; i++ {
		copy(result[i].A[:], fieldElementToBytes(aShares[i]))
		copy(result[i].B[:], fieldElementToBytes(bShares[i]))
		copy(result[i].C[:], fieldElementToBytes(cShares[i]))
	}
	return result, nil
}
