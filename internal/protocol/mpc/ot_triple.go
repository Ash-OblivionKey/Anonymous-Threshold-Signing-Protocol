package mpc

// Phase 5 Step 1 — OT-based Beaver triple generation.
//
// This file implements [GenerateAdditiveBeaverSharesOT], a drop-in replacement
// for [GenerateAdditiveBeaverShares] (the trusted-dealer version in field_export.go)
// that does NOT require a trusted third party.
//
// # Protocol
//
// The protocol removes the trusted-dealer assumption by having the n participants
// themselves generate the triple (a, b, c = a*b) using pairwise 2-party
// multiplication via Gilboa's OT-based protocol.
//
// ## 2-party Gilboa multiplication
//
// See ot_gilboa.go for the interactive state-machine implementation
// (GilboaSender / GilboaReceiver). gilboaMulInMemory (defined there) is
// the in-memory simulation used below.
//
// ## n-party triple generation
//
// Each participant i independently samples a_i, b_i ←$ F_p.
// The shared values are a = Σa_i, b = Σb_i.
// We need c = Σc_i = a·b = (Σa_i)·(Σb_i) = Σ_i a_i·b_i + Σ_{i≠j} a_i·b_j.
//
// Cross-terms for pair (i, j) with i < j:
//   - Gilboa(a_i, b_j): sender=i, receiver=j → (leftIJ, rightIJ), sum = a_i·b_j
//   - Gilboa(a_j, b_i): sender=j, receiver=i → (leftJI, rightJI), sum = a_j·b_i
//
// Each participant k's c share:
//   c_k = a_k·b_k
//         + Σ_{j>k} leftIJ    (as sender for a_k·b_j)
//         + Σ_{j>k} rightJI   (as receiver for a_j·b_k)
//         + Σ_{j<k} rightIJ   (as receiver for a_i·b_k, i.e. i=j, j=k)
//         + Σ_{j<k} leftJI    (as sender for a_k·b_j, i.e. i=j, j=k)
//
// Correctness verified by: Σc_k = Σ_k a_k·b_k + Σ_{i<j}(a_i·b_j + a_j·b_i) = a·b.
//
// # RESEARCH PROTOTYPE NOTE
//
// gilboaMulInMemory (defined in ot_gilboa.go) runs both parties in the same
// goroutine (trusted simulation). This is correct for verifying the triple
// generation logic but does NOT provide privacy between parties in a
// single-process execution.
//
// For a real deployment: each party runs on a separate host and exchanges the
// typed round messages (GilboaRound1/2/3) over an authenticated channel.
//
// See phase5-future-work.md.

import (
	"fmt"
	"math/big"
)

// GenerateAdditiveBeaverSharesOT generates one Beaver triple (a, b, c = a*b) and
// splits it into n additive shares using pairwise OT-based multiplication.
//
// This is the Phase 5 replacement for [GenerateAdditiveBeaverShares] (trusted dealer).
// The result format is identical: n AdditiveBeaverShares, one per participant.
//
// Security model: semi-honest; the in-memory simulation does not provide
// computational privacy (see file header note). In a real deployment, the
// Gilboa sub-protocol must run over separate hosts.
func GenerateAdditiveBeaverSharesOT(n int) ([]AdditiveBeaverShare, error) {
	if n < 2 {
		return nil, fmt.Errorf("GenerateAdditiveBeaverSharesOT: need at least 2 participants, got %d", n)
	}

	// Each participant i samples a_i, b_i ← F_p.
	aShares := make([]*big.Int, n)
	bShares := make([]*big.Int, n)
	for i := 0; i < n; i++ {
		a, err := randomFieldElement()
		if err != nil {
			return nil, fmt.Errorf("GenerateAdditiveBeaverSharesOT: sample a[%d]: %w", i, err)
		}
		b, err := randomFieldElement()
		if err != nil {
			return nil, fmt.Errorf("GenerateAdditiveBeaverSharesOT: sample b[%d]: %w", i, err)
		}
		aShares[i], bShares[i] = a, b
	}

	// cShares[i] starts with the local term a_i * b_i.
	cShares := make([]*big.Int, n)
	for i := 0; i < n; i++ {
		cShares[i] = fieldMul(aShares[i], bShares[i])
	}

	// For each ordered pair (i, j) with i < j, run two Gilboa executions
	// to cover all cross-terms a_i*b_j and a_j*b_i.
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			// Gilboa(a_i, b_j): party i=sender, party j=receiver.
			leftIJ, rightIJ, err := gilboaMulInMemory(aShares[i], bShares[j])
			if err != nil {
				return nil, fmt.Errorf("GenerateAdditiveBeaverSharesOT: Gilboa(%d,%d): %w", i, j, err)
			}

			// Gilboa(a_j, b_i): party j=sender, party i=receiver.
			leftJI, rightJI, err := gilboaMulInMemory(aShares[j], bShares[i])
			if err != nil {
				return nil, fmt.Errorf("GenerateAdditiveBeaverSharesOT: Gilboa(%d,%d): %w", j, i, err)
			}

			// Distribute cross-term shares.
			// c_i += leftIJ (i sent a_i, got share of a_i*b_j)
			cShares[i] = fieldAdd(cShares[i], leftIJ)
			// c_i += rightJI (i received for a_j*b_i)
			cShares[i] = fieldAdd(cShares[i], rightJI)
			// c_j += rightIJ (j received for a_i*b_j)
			cShares[j] = fieldAdd(cShares[j], rightIJ)
			// c_j += leftJI (j sent a_j, got share of a_j*b_i)
			cShares[j] = fieldAdd(cShares[j], leftJI)
		}
	}

	// Pack result into AdditiveBeaverShare slice.
	result := make([]AdditiveBeaverShare, n)
	for i := 0; i < n; i++ {
		copy(result[i].A[:], fieldElementToBytes(aShares[i]))
		copy(result[i].B[:], fieldElementToBytes(bShares[i]))
		copy(result[i].C[:], fieldElementToBytes(cShares[i]))
	}
	return result, nil
}

