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

// PSSign signs a message m (scalar) using the PS signature scheme.
//
// sigma1 = h  (random G1 element)
// sigma2 = (x + y*m) * h
func PSSign(kp *PSKeyPair, m *bls12381.Scalar) (*PSSignature, error) {
	if kp == nil || m == nil {
		return nil, errors.New("key pair and message cannot be nil")
	}

	// Generate random non-identity G1 element h
	r, err := GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	g1Gen := bls12381.G1Generator()
	h := ScalarMult(r, g1Gen)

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
