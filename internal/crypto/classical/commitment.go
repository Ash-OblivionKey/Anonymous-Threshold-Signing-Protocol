package classical

import (
	"crypto/subtle"
	"errors"

	"github.com/cloudflare/circl/ecc/bls12381"
)

// pedersenHDST is the RFC 9380-style domain separation tag used to hash the
// independent generator H for Pedersen commitments.  Both the message and the
// DST follow the format used in common/dst.go so all parties derive the same H.
var pedersenHDST = []byte("UMPC_BLS12381_XMD:SHA-256_PEDERSEN_H_")

// PedersenCommitment holds the two independent generators for a Pedersen
// commitment scheme over BLS12-381 G1:
//
//	Com(m, r) = m·G + r·H
//
// G is the standard BLS12-381 G1 generator; H is derived deterministically via
// hash-to-curve so that no party knows log_G(H), preserving the hiding property.
type PedersenCommitment struct {
	G *bls12381.G1 // standard BLS12-381 G1 generator
	H *bls12381.G1 // independent generator: HashToG1("UMPC_PEDERSEN_H_GENERATOR", pedersenHDST)
}

// NewPedersenCommitment constructs the commitment scheme by deriving H via
// RFC 9380 hash-to-curve so that log_G(H) is unknown to all parties.
func NewPedersenCommitment() (*PedersenCommitment, error) {
	// G is the standard generator
	G := G1Generator()

	// H is derived deterministically so all participants share the same generator.
	// The DST follows the RFC 9380 format; label bytes are fixed for compatibility (see common/dst.go).
	H, err := HashToG1([]byte("UMPC_PEDERSEN_H_GENERATOR"), pedersenHDST)
	if err != nil {
		return nil, err
	}

	return &PedersenCommitment{
		G: G,
		H: H,
	}, nil
}

// Commit creates a Pedersen commitment to message m with randomness r
// Com(m, r) = m·G + r·H
func (pc *PedersenCommitment) Commit(m *bls12381.Scalar, r *bls12381.Scalar) (*bls12381.G1, error) {
	if m == nil || r == nil {
		return nil, errors.New("message and randomness cannot be nil")
	}

	// Compute m·G
	mG := ScalarMult(m, pc.G)

	// Compute r·H
	rH := ScalarMult(r, pc.H)

	// Compute m·G + r·H
	result := G1Add(mG, rH)

	return result, nil
}

// CommitWithRandomness creates a commitment with random randomness
func (pc *PedersenCommitment) CommitWithRandomness(m *bls12381.Scalar) (*bls12381.G1, *bls12381.Scalar, error) {
	r, err := GenerateRandomScalar()
	if err != nil {
		return nil, nil, err
	}

	commitment, err := pc.Commit(m, r)
	if err != nil {
		return nil, nil, err
	}

	return commitment, r, nil
}

// Verify verifies that commitment C is a valid commitment to m with randomness r
func (pc *PedersenCommitment) Verify(C *bls12381.G1, m *bls12381.Scalar, r *bls12381.Scalar) bool {
	expected, err := pc.Commit(m, r)
	if err != nil {
		return false
	}

	// Check if C == expected
	// In practice, we'd compare points, but for now we compare serialized forms
	cBytes, _ := G1ToBytes(C)
	expBytes, _ := G1ToBytes(expected)

	if len(cBytes) != len(expBytes) {
		return false
	}

	// Constant-time comparison prevents timing side-channels on the equality check.
	return subtle.ConstantTimeCompare(cBytes, expBytes) == 1
}

// GenerateRandomness generates a random scalar for commitment randomness
func GenerateRandomness() (*bls12381.Scalar, error) {
	return GenerateRandomScalar()
}
