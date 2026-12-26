package frost

import (
	"errors"
	"fmt"

	"github.com/cloudflare/circl/group"
)

// Aggregate combines t partial signatures into a final FROST threshold
// signature and validates each partial before combining (RFC 9591 §5.3).
//
// pubKeys contains the verification share PK_i for each signing participant.
// Partial signature validation is performed per RFC 9591 §5.3; if any
// partial fails, Aggregate returns an error and no signature is produced.
func Aggregate(
	msg []byte,
	commitmentList []NonceCommitment,
	partialSigs []PartialSignature,
	groupPK *GroupPublicKey,
	pubKeys []SignerPublicKey,
) (*Signature, error) {
	if len(commitmentList) == 0 {
		return nil, fmt.Errorf("frost: empty commitment list")
	}
	if len(partialSigs) == 0 {
		return nil, fmt.Errorf("frost: empty partial signature list")
	}
	if groupPK == nil {
		return nil, fmt.Errorf("frost: nil group public key")
	}
	if len(partialSigs) != len(commitmentList) {
		return nil, fmt.Errorf("frost: partial signature count %d does not match commitment list length %d",
			len(partialSigs), len(commitmentList))
	}

	sorted := sortedCommitments(commitmentList)

	bindingFactors, err := computeBindingFactors(sorted, msg, groupPK.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("frost: compute binding factors: %w", err)
	}

	R, err := computeGroupCommitment(sorted, bindingFactors)
	if err != nil {
		return nil, fmt.Errorf("frost: compute group commitment: %w", err)
	}

	challenge, err := computeChallenge(R, groupPK.PublicKey, msg)
	if err != nil {
		return nil, fmt.Errorf("frost: compute challenge: %w", err)
	}

	participants := participantIndices(sorted)

	seenPartial := make(map[uint16]struct{}, len(partialSigs))
	for _, sig := range partialSigs {
		if _, dup := seenPartial[sig.Index]; dup {
			return nil, fmt.Errorf("frost: duplicate partial signature index %d", sig.Index)
		}
		seenPartial[sig.Index] = struct{}{}
	}

	// Index public keys by participant identifier for O(1) lookup.
	pkIndex := make(map[uint16]group.Element, len(pubKeys))
	for _, pk := range pubKeys {
		pkIndex[pk.Index] = pk.PublicKey
	}

	// Verify each partial signature and accumulate z = Σ z_i.
	z := g.NewScalar()
	tmp := g.NewScalar()

	for _, sig := range partialSigs {
		pk, ok := pkIndex[sig.Index]
		if !ok {
			return nil, fmt.Errorf("frost: no public key for participant %d", sig.Index)
		}

		comm, err := commitmentForParticipant(sorted, sig.Index)
		if err != nil {
			return nil, err
		}

		rho, err := bindingFactorForParticipant(bindingFactors, sig.Index)
		if err != nil {
			return nil, err
		}

		lambdaI, err := lagrangeCoefficient(sig.Index, participants)
		if err != nil {
			return nil, fmt.Errorf("frost: lagrange for participant %d: %w", sig.Index, err)
		}

		// Verify: z_i·G == (D_i + ρ_i·E_i) + (λ_i·c)·PK_i
		//
		// LHS = z_i·G
		lhs := g.NewElement().MulGen(sig.ZI)

		// R_i = D_i + ρ_i·E_i  (this participant's commitment contribution)
		ri := g.NewElement().Mul(comm.Binding, rho)
		ri.Add(comm.Hiding, ri)

		// (λ_i·c)·PK_i
		tmp.Mul(lambdaI, challenge)
		pkScaled := g.NewElement().Mul(pk, tmp)

		// RHS = R_i + (λ_i·c)·PK_i
		rhs := g.NewElement().Add(ri, pkScaled)

		if !lhs.IsEqual(rhs) {
			return nil, fmt.Errorf("frost: partial signature invalid for participant %d", sig.Index)
		}

		// Accumulate: z += z_i
		tmp.Set(z)
		z.Add(tmp, sig.ZI)
	}

	return &Signature{R: R, Z: z}, nil
}

// Verify checks a FROST signature (R, z) against a message and group public
// key using the standard Schnorr equation (RFC 9591 §5.4):
//
//	z·G == R + c·PK   where c = H2(R || PK || msg)
func Verify(msg []byte, sig *Signature, groupPK *GroupPublicKey) (bool, error) {
	if sig == nil || groupPK == nil {
		return false, errors.New("frost: nil argument to Verify")
	}

	challenge, err := computeChallenge(sig.R, groupPK.PublicKey, msg)
	if err != nil {
		return false, fmt.Errorf("frost: compute challenge: %w", err)
	}

	// z·G
	lhs := g.NewElement().MulGen(sig.Z)

	// R + c·PK
	cPK := g.NewElement().Mul(groupPK.PublicKey, challenge)
	rhs := g.NewElement().Add(sig.R, cPK)

	return lhs.IsEqual(rhs), nil
}

// commitmentForParticipant returns the commitment entry for the given index.
func commitmentForParticipant(sorted []NonceCommitment, index uint16) (*NonceCommitment, error) {
	for i := range sorted {
		if sorted[i].Index == index {
			return &sorted[i], nil
		}
	}
	return nil, fmt.Errorf("frost: no commitment for participant %d", index)
}
