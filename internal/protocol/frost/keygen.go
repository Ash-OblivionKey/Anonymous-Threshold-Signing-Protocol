package frost

import (
	"fmt"
	"io"

	"github.com/cloudflare/circl/group"
)

// TrustedDealerKeyGen generates key material for n participants with threshold
// t using a trusted dealer (RFC 9591 Appendix C.1).
//
// The dealer samples a random secret and a degree-(t−1) polynomial, computes
// one secret share per participant via Shamir's secret sharing, and returns
// the group public key alongside individual key shares.
//
// The dealer MUST securely deliver share[i-1] to participant i and then
// discard all secret material.
func TrustedDealerKeyGen(threshold, participants uint16, rand io.Reader) (*GroupPublicKey, []*KeyShare, error) {
	if threshold == 0 || participants == 0 {
		return nil, nil, fmt.Errorf("frost: threshold and participants must be positive")
	}
	if threshold > participants {
		return nil, nil, fmt.Errorf("frost: threshold %d exceeds participant count %d", threshold, participants)
	}

	// Sample random polynomial coefficients a_0, a_1, …, a_{t−1}.
	// a_0 is the group secret key; the rest are random blinding coefficients.
	// f(x) = a_0 + a_1·x + a_2·x² + … + a_{t−1}·x^{t−1}
	coefficients := make([]group.Scalar, threshold)
	for i := range coefficients {
		coefficients[i] = g.RandomScalar(rand)
	}

	// VSS commitments C_j = a_j·G let participants verify their own share.
	vssCommitments := make([]group.Element, threshold)
	for j, coeff := range coefficients {
		vssCommitments[j] = g.NewElement().MulGen(coeff)
	}

	// Compute one share per participant: (i, f(i)) for i = 1…n.
	shares := make([]*KeyShare, participants)
	for i := uint16(1); i <= participants; i++ {
		xi := g.NewScalar().SetUint64(uint64(i))
		si := evaluatePolynomial(coefficients, xi)
		pki := g.NewElement().MulGen(si)
		shares[i-1] = &KeyShare{
			Index:     i,
			Secret:    si,
			PublicKey: pki,
		}
	}

	// Group public key PK = a_0·G = C_0.
	gpk := &GroupPublicKey{
		PublicKey:      g.NewElement().Set(vssCommitments[0]),
		VSSCommitments: vssCommitments,
	}
	return gpk, shares, nil
}

// VerifyKeyShare checks that a key share is consistent with the VSS
// commitments (RFC 9591 Appendix C.1, optional but recommended).
//
// A participant SHOULD call this after receiving their share from the dealer.
func VerifyKeyShare(ks *KeyShare, gpk *GroupPublicKey) bool {
	if ks == nil || gpk == nil || len(gpk.VSSCommitments) == 0 {
		return false
	}
	spk, err := SignerPublicKeyForIndex(gpk, ks.Index)
	if err != nil {
		return false
	}
	return ks.PublicKey.IsEqual(spk.PublicKey)
}

// SignerPublicKeyForIndex returns the verification key PK_i = Σ_j C_j·i^j from VSS commitments (RFC 9591).
func SignerPublicKeyForIndex(gpk *GroupPublicKey, index uint16) (SignerPublicKey, error) {
	if gpk == nil || len(gpk.VSSCommitments) == 0 {
		return SignerPublicKey{}, fmt.Errorf("frost: invalid group public key")
	}
	xi := g.NewScalar().SetUint64(uint64(index))
	xPow := g.NewScalar().SetUint64(1)
	expected := g.Identity()
	term := g.NewElement()
	acc := g.NewElement()
	nextPow := g.NewScalar()
	for _, Cj := range gpk.VSSCommitments {
		term.Mul(Cj, xPow)
		acc.Add(expected, term)
		expected.Set(acc)
		nextPow.Mul(xPow, xi)
		xPow.Set(nextPow)
	}
	return SignerPublicKey{Index: index, PublicKey: expected}, nil
}

// PublicKeySharesFromKeyShares extracts the public-only view of key shares,
// which can be passed to Aggregate without exposing secret material.
func PublicKeySharesFromKeyShares(shares []*KeyShare) []SignerPublicKey {
	out := make([]SignerPublicKey, len(shares))
	for i, s := range shares {
		out[i] = SignerPublicKey{Index: s.Index, PublicKey: s.PublicKey}
	}
	return out
}

// evaluatePolynomial computes f(x) = a_0 + a_1·x + … + a_{t−1}·x^{t−1}
// using Horner's method to minimise scalar multiplications.
func evaluatePolynomial(coefficients []group.Scalar, x group.Scalar) group.Scalar {
	// Horner: f(x) = a_0 + x·(a_1 + x·(a_2 + … + x·a_{t−1}))
	result := g.NewScalar().Set(coefficients[len(coefficients)-1])
	tmp := g.NewScalar()
	for i := len(coefficients) - 2; i >= 0; i-- {
		tmp.Mul(result, x)        // result · x
		result.Add(tmp, coefficients[i]) // + a_i
	}
	return result
}
