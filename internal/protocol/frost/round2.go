package frost

import (
	"fmt"
	"sort"
)

// Sign executes Round 2 of FROST for the participant identified by
// keyShare.Index (RFC 9591 §5.2).
//
// msg is the message being signed.
// commitmentList contains the Round 1 outputs from ALL t participating signers
// (including this participant's own commitment).
//
// The nonce is zeroed after use; callers MUST NOT reuse it.
func Sign(
	msg []byte,
	keyShare *KeyShare,
	groupPK *GroupPublicKey,
	nonce *Nonce,
	commitmentList []NonceCommitment,
) (*PartialSignature, error) {
	if keyShare == nil || groupPK == nil || nonce == nil {
		return nil, fmt.Errorf("frost: nil argument to Sign")
	}
	if len(msg) == 0 {
		return nil, fmt.Errorf("frost: message cannot be empty")
	}
	if len(commitmentList) == 0 {
		return nil, fmt.Errorf("frost: empty commitment list")
	}

	// Commitment list MUST be sorted by index (RFC 9591 §4.3).
	sorted := sortedCommitments(commitmentList)

	// Compute binding factors ρ_j for all participants (RFC 9591 §4.4).
	bindingFactors, err := computeBindingFactors(sorted, msg, groupPK.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("frost: compute binding factors: %w", err)
	}

	// Retrieve this participant's binding factor ρ_i.
	rhoI, err := bindingFactorForParticipant(bindingFactors, keyShare.Index)
	if err != nil {
		return nil, err
	}

	// Group commitment R = Σ_j (D_j + ρ_j·E_j) (RFC 9591 §4.5).
	R, err := computeGroupCommitment(sorted, bindingFactors)
	if err != nil {
		return nil, fmt.Errorf("frost: compute group commitment: %w", err)
	}

	// Fiat–Shamir challenge c = H2(R || PK || msg) (RFC 9591 §4.6).
	challenge, err := computeChallenge(R, groupPK.PublicKey, msg)
	if err != nil {
		return nil, fmt.Errorf("frost: compute challenge: %w", err)
	}

	// Lagrange coefficient λ_i for this participant (RFC 9591 §4.2).
	participants := participantIndices(sorted)
	lambdaI, err := lagrangeCoefficient(keyShare.Index, participants)
	if err != nil {
		return nil, fmt.Errorf("frost: lagrange coefficient: %w", err)
	}

	// z_i = d_i + e_i·ρ_i + λ_i·s_i·c  (RFC 9591 §5.2)
	zi := g.NewScalar()
	tmp := g.NewScalar()

	tmp.Mul(nonce.Binding, rhoI)   // e_i · ρ_i
	zi.Add(nonce.Hiding, tmp)      // d_i + e_i·ρ_i

	tmp.Mul(lambdaI, keyShare.Secret) // λ_i · s_i
	tmp.Mul(tmp, challenge)           // λ_i · s_i · c
	zi.Add(zi, tmp)                   // d_i + e_i·ρ_i + λ_i·s_i·c

	// Replace nonce scalars with freshly allocated zero scalars (RFC 9591 §5.2).
	//
	// Limitation: the circl group.Scalar interface does not expose the backing
	// bytes, so the old scalar values cannot be explicitly overwritten — only
	// the Go interface pointers are replaced.  The original memory remains
	// readable until GC collects it.  generateNonce zeroes its intermediate
	// byte slices; this is the strongest guarantee available without unsafe.
	nonce.Hiding = g.NewScalar()
	nonce.Binding = g.NewScalar()

	return &PartialSignature{Index: keyShare.Index, ZI: zi}, nil
}

// sortedCommitments returns a copy of the list sorted ascending by Index.
func sortedCommitments(list []NonceCommitment) []NonceCommitment {
	sorted := make([]NonceCommitment, len(list))
	copy(sorted, list)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Index < sorted[j].Index
	})
	return sorted
}

// participantIndices extracts the Index field from each commitment entry.
func participantIndices(list []NonceCommitment) []uint16 {
	indices := make([]uint16, len(list))
	for i, c := range list {
		indices[i] = c.Index
	}
	return indices
}
