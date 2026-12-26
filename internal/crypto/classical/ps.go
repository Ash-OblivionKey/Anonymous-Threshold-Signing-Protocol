// Package classical provides classical (pre-quantum) cryptographic primitives
// for TSIG, including BLS12-381 elliptic curve operations,
// Pointcheval-Sanders (PS) signatures, and related cryptographic functions.
package classical

import (
	"crypto/subtle"
	"errors"

	"github.com/cloudflare/circl/ecc/bls12381"
)

// PSSignature represents a Pointcheval-Sanders signature (PS16).
//
// For a message m signed under key (x, y):
//
//	sigma1 = h  (random non-identity G1 element)
//	sigma2 = (x + y*m) * h
//
// Verification: e(sigma1, X + m*Y) == e(sigma2, G2)
// where (X, Y) = (x*G2, y*G2) is the public key.
type PSSignature struct {
	Sigma1 *bls12381.G1
	Sigma2 *bls12381.G1
}

// PSKeyPair represents a PS signature key pair.
//
// Private key: (x, y) -- two random scalars.
// Public key: (X, Y) = (x*G2, y*G2) -- two G2 points.
type PSKeyPair struct {
	PrivateX *bls12381.Scalar
	PrivateY *bls12381.Scalar
	PublicX  *bls12381.G2
	PublicY  *bls12381.G2
}

// PSKeyPair2 represents a 2-attribute PS signature key pair.
//
// Private key: (x, y1, y2) -- three random scalars.
// Public key in G2: (X, Y1, Y2) = (x*G2, y1*G2, y2*G2).
// Auxiliary projection in G1: Y1G1 = y1*G1, used by the issuer in blind signing.
type PSKeyPair2 struct {
	PrivateX  *bls12381.Scalar
	PrivateY1 *bls12381.Scalar
	PrivateY2 *bls12381.Scalar
	PublicX   *bls12381.G2
	PublicY1  *bls12381.G2
	PublicY2  *bls12381.G2
	PublicY1G1 *bls12381.G1
}

// PSKeyPair2Public is the public verification subset of PSKeyPair2.
type PSKeyPair2Public struct {
	PublicX  *bls12381.G2
	PublicY1 *bls12381.G2
	PublicY2 *bls12381.G2
}

// GeneratePSKeyPair generates a new PS signature key pair.
func GeneratePSKeyPair() (*PSKeyPair, error) {
	x, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	y, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}

	g2Gen := G2Generator()
	X := G2ScalarMult(x, g2Gen)
	Y := G2ScalarMult(y, g2Gen)

	return &PSKeyPair{
		PrivateX: x,
		PrivateY: y,
		PublicX:  X,
		PublicY:  Y,
	}, nil
}

// GeneratePSKeyPair2 generates a new PS 2-attribute key pair.
func GeneratePSKeyPair2() (*PSKeyPair2, error) {
	x, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	y1, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	y2, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}

	g2Gen := G2Generator()
	g1Gen := G1Generator()
	return &PSKeyPair2{
		PrivateX:  x,
		PrivateY1: y1,
		PrivateY2: y2,
		PublicX:   G2ScalarMult(x, g2Gen),
		PublicY1:  G2ScalarMult(y1, g2Gen),
		PublicY2:  G2ScalarMult(y2, g2Gen),
		PublicY1G1: ScalarMult(y1, g1Gen),
	}, nil
}

// Public returns the public verification key for the 2-attribute scheme.
func (kp *PSKeyPair2) Public() *PSKeyPair2Public {
	if kp == nil {
		return nil
	}
	return &PSKeyPair2Public{
		PublicX:  kp.PublicX,
		PublicY1: kp.PublicY1,
		PublicY2: kp.PublicY2,
	}
}

// PSSign signs a message m (scalar) using the PS signature scheme.
//
// sigma1 = h  (random G1 element)
// sigma2 = (x + y*m) * h
func PSSign(kp *PSKeyPair, m *bls12381.Scalar) (*PSSignature, error) {
	if kp == nil || m == nil {
		return nil, errors.New("key pair and message cannot be nil")
	}

	// Generate random non-identity G1 element h = r·G₁.
	// GenerateRandomScalar guarantees r ≠ 0, so h ≠ identity for any prime-order
	// group generator.  The explicit identity check below is a defense-in-depth
	// guard against future refactors that might change the scalar generator.
	r, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	g1Gen := bls12381.G1Generator()
	h := ScalarMult(r, g1Gen)
	if G1IsIdentity(h) {
		return nil, errors.New("PSSign: generated identity sigma1; this should never happen")
	}

	// Compute x + y*m
	ym := &bls12381.Scalar{}
	ym.Mul(kp.PrivateY, m)
	xPlusYM := &bls12381.Scalar{}
	xPlusYM.Add(kp.PrivateX, ym)

	// sigma2 = (x + y*m) * h
	sigma2 := ScalarMult(xPlusYM, h)

	return &PSSignature{
		Sigma1: h,
		Sigma2: sigma2,
	}, nil
}

// PSSign2 signs two attributes (m1, m2) using a 2-attribute PS key.
//
// sigma1 = h
// sigma2 = (x + y1*m1 + y2*m2) * h
func PSSign2(kp *PSKeyPair2, m1, m2 *bls12381.Scalar) (*PSSignature, error) {
	if kp == nil || m1 == nil || m2 == nil {
		return nil, errors.New("key pair and messages cannot be nil")
	}

	r, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	h := ScalarMult(r, G1Generator())
	if G1IsIdentity(h) {
		return nil, errors.New("PSSign2: generated identity sigma1; this should never happen")
	}

	y1m1 := &bls12381.Scalar{}
	y1m1.Mul(kp.PrivateY1, m1)
	y2m2 := &bls12381.Scalar{}
	y2m2.Mul(kp.PrivateY2, m2)
	sum := &bls12381.Scalar{}
	sum.Add(kp.PrivateX, y1m1)
	sum.Add(sum, y2m2)

	return &PSSignature{
		Sigma1: h,
		Sigma2: ScalarMult(sum, h),
	}, nil
}

// PSVerify verifies a PS signature on message m.
//
// Check: e(sigma1, X + m*Y) == e(sigma2, G2)
//
// This works because:
//
//	e(h, (x + m*y)*G2) = e((x + m*y)*h, G2) = e(sigma2, G2)
func PSVerify(sig *PSSignature, kp *PSKeyPair, m *bls12381.Scalar) bool {
	if sig == nil || kp == nil || m == nil {
		return false
	}
	if sig.Sigma1 == nil || sig.Sigma2 == nil {
		return false
	}

	// X + m*Y
	mY := G2ScalarMult(m, kp.PublicY)
	XplusMY := G2Add(kp.PublicX, mY)

	// e(sigma1, X + m*Y)
	lhs := Pairing(sig.Sigma1, XplusMY)

	// e(sigma2, G2)
	g2Gen := G2Generator()
	rhs := Pairing(sig.Sigma2, g2Gen)

	lhsBytes, err1 := lhs.MarshalBinary()
	rhsBytes, err2 := rhs.MarshalBinary()
	if err1 != nil || err2 != nil || len(lhsBytes) != len(rhsBytes) {
		return false
	}
	// Use constant-time comparison to prevent timing-based forgery attacks on
	// the pairing equality check.
	return subtle.ConstantTimeCompare(lhsBytes, rhsBytes) == 1
}

// PSVerify2 verifies a 2-attribute PS signature on (m1, m2).
//
// Check: e(sigma1, X + m1*Y1 + m2*Y2) == e(sigma2, G2)
func PSVerify2(sig *PSSignature, kp *PSKeyPair2, m1, m2 *bls12381.Scalar) bool {
	if sig == nil || kp == nil || m1 == nil || m2 == nil {
		return false
	}
	if sig.Sigma1 == nil || sig.Sigma2 == nil {
		return false
	}

	m1Y1 := G2ScalarMult(m1, kp.PublicY1)
	m2Y2 := G2ScalarMult(m2, kp.PublicY2)
	rhsBase := G2Add(kp.PublicX, m1Y1)
	rhsBase = G2Add(rhsBase, m2Y2)

	lhs := Pairing(sig.Sigma1, rhsBase)
	rhs := Pairing(sig.Sigma2, G2Generator())
	lhsBytes, err1 := lhs.MarshalBinary()
	rhsBytes, err2 := rhs.MarshalBinary()
	if err1 != nil || err2 != nil || len(lhsBytes) != len(rhsBytes) {
		return false
	}
	return subtle.ConstantTimeCompare(lhsBytes, rhsBytes) == 1
}

// PSBlindSign2 creates an issuer-side blind 2-attribute PS signature.
//
// Input K must be K = k*G1 from the signer. The issuer does not learn k.
// This non-interactive helper uses sigma1 = G1 generator and computes:
// sigma2 = x*G1 + y1*K + y2*m2*G1.
// The holder can later randomize (sigma1, sigma2) with RandomizePSSignature.
func PSBlindSign2(kp *PSKeyPair2, K *bls12381.G1, m2 *bls12381.Scalar) (*PSSignature, error) {
	if kp == nil || K == nil || m2 == nil {
		return nil, errors.New("key pair, K and m2 cannot be nil")
	}
	if kp.PublicY1G1 == nil {
		return nil, errors.New("missing PublicY1G1 projection")
	}

	sigma1 := G1Generator()
	xh := ScalarMult(kp.PrivateX, sigma1)
	y1K := ScalarMult(kp.PrivateY1, K)
	y2m2 := &bls12381.Scalar{}
	y2m2.Mul(kp.PrivateY2, m2)
	y2m2h := ScalarMult(y2m2, sigma1)
	sigma2 := G1Add(G1Add(xh, y1K), y2m2h)

	return &PSSignature{Sigma1: sigma1, Sigma2: sigma2}, nil
}

// PSVerifyBlind2 verifies a blind-issued 2-attribute PS signature using k and m2.
func PSVerifyBlind2(sig *PSSignature, kp *PSKeyPair2, k, m2 *bls12381.Scalar) bool {
	return PSVerify2(sig, kp, k, m2)
}

// RandomizePSSignature randomizes a PS signature without changing validity.
//
// sigma' = (t*sigma1, t*sigma2) for random non-zero t.
//
// Verification is preserved by bilinearity:
//
//	e(t*sigma1, X + m*Y) = t * e(sigma1, X + m*Y) = t * e(sigma2, G2) = e(t*sigma2, G2)
//
// Unlike the Boneh-Boyen scheme, the randomization factor t does NOT need
// to be disclosed to the verifier. This is the key property enabling
// unlinkability: the same credential produces a fresh-looking signature
// for each session.
func RandomizePSSignature(sig *PSSignature) (*PSSignature, error) {
	if sig == nil {
		return nil, errors.New("signature cannot be nil")
	}

	t, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}

	return &PSSignature{
		Sigma1: ScalarMult(t, sig.Sigma1),
		Sigma2: ScalarMult(t, sig.Sigma2),
	}, nil
}
