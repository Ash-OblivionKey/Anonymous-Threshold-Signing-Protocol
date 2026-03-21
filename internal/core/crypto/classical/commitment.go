package classical

import (
	"errors"

	"github.com/cloudflare/circl/ecc/bls12381"
)

var pedersenHDST = []byte("UMPC_PEDERSEN_H")

// PedersenCommitment represents a Pedersen commitment on G1
type PedersenCommitment struct {
	G *bls12381.G1 // Generator G
	H *bls12381.G1 // Generator H (random point)
}

// NewPedersenCommitment creates a new Pedersen commitment scheme
// Com(m, r) = m·G + r·H
func NewPedersenCommitment() (*PedersenCommitment, error) {
	// G is the standard generator
	G := G1Generator()

	// H is derived deterministically from a fixed DST so all participants share the same generator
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

	for i := range cBytes {
		if cBytes[i] != expBytes[i] {
			return false
		}
	}

	return true
}

// GenerateRandomness generates a random scalar for commitment randomness
func GenerateRandomness() (*bls12381.Scalar, error) {
	return GenerateRandomScalar()
}
