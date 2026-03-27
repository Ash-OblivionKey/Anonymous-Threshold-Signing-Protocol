package classical

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/ecc/bls12381"
)

// Scalar represents a BLS12-381 scalar (32 bytes)
type Scalar = bls12381.Scalar

// G1 represents a point on the BLS12-381 G1 curve
type G1 = bls12381.G1

// G2 represents a point on the BLS12-381 G2 curve
type G2 = bls12381.G2

// GT represents an element in the GT group (pairing target)
type GT = bls12381.Gt

// GenerateRandomScalar generates a uniformly random scalar in the BLS12-381 scalar
// field. Uses 64 random bytes (512 bits) before reducing mod r so that the
// statistical bias is at most 2^{-253} (BLS12-381 r ≈ 2^{254.84}).
// Using only 32 bytes gives a ~12% over-representation of low values; 64 bytes
// makes the bias negligible.
func GenerateRandomScalar() (*Scalar, error) {
	s := &Scalar{}
	var buf [64]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	s.SetBytes(buf[:])
	return s, nil
}

// ScalarFromBytes parses a 32-byte big-endian scalar.
//
// circl's SetBytes reduces the input modulo the BLS12-381 scalar field order r.
// Callers that need strict canonical inputs (value must be < r) should validate
// via MarshalBinary round-trip after calling this function.  In TSIG, all
// 32-byte scalars are produced by GenerateRandomScalar (uniform < r) or by
// ScalarToBytes, so silent reduction is safe.
func ScalarFromBytes(b []byte) (*Scalar, error) {
	if len(b) != 32 {
		return nil, errors.New("scalar must be 32 bytes")
	}
	s := &Scalar{}
	s.SetBytes(b)
	return s, nil
}

// ScalarToBytes converts a scalar to a 32-byte big-endian representation.
func ScalarToBytes(s *Scalar) ([32]byte, error) {
	if s == nil {
		return [32]byte{}, errors.New("ScalarToBytes: scalar is nil")
	}
	b, err := s.MarshalBinary()
	if err != nil {
		return [32]byte{}, fmt.Errorf("ScalarToBytes: MarshalBinary: %w", err)
	}
	if len(b) != 32 {
		return [32]byte{}, fmt.Errorf("ScalarToBytes: unexpected serialized length %d", len(b))
	}
	var buf [32]byte
	copy(buf[:], b)
	return buf, nil
}

// G1Generator returns the generator of G1
func G1Generator() *G1 {
	g := bls12381.G1Generator()
	return g
}

// G1FromBytes deserializes a G1 point from bytes (compressed or uncompressed)
func G1FromBytes(b []byte) (*G1, error) {
	g := &G1{}
	if err := g.SetBytes(b); err != nil {
		return nil, err
	}
	return g, nil
}

// G1IsIdentity reports whether p is the identity of G1 (including nil).
func G1IsIdentity(p *G1) bool {
	if p == nil {
		return true
	}
	return p.IsIdentity()
}

// G1ToBytes serializes a G1 point to its 48-byte compressed (ZCash) form.
//
// Returns an error for a nil pointer rather than panicking; all other inputs
// (including the identity point) are serialised normally by circl.
func G1ToBytes(g *G1) ([]byte, error) {
	if g == nil {
		return nil, errors.New("G1ToBytes: point is nil")
	}
	return g.BytesCompressed(), nil
}

// G2FromBytes deserializes a G2 point from bytes (compressed or uncompressed)
func G2FromBytes(b []byte) (*G2, error) {
	g := &G2{}
	if err := g.SetBytes(b); err != nil {
		return nil, err
	}
	return g, nil
}

// G2ToBytes serializes a G2 point to its 96-byte compressed form.
// Returns an error for a nil pointer.
func G2ToBytes(g *G2) ([]byte, error) {
	if g == nil {
		return nil, errors.New("G2ToBytes: point is nil")
	}
	return g.BytesCompressed(), nil
}

// ScalarMult computes k * P where k is a scalar and P is a G1 point
func ScalarMult(k *Scalar, P *G1) *G1 {
	result := &G1{}
	result.ScalarMult(k, P)
	return result
}

// G1Add computes P + Q for two G1 points
func G1Add(P, Q *G1) *G1 {
	result := &G1{}
	result.Add(P, Q)
	return result
}

// G1Sub computes P - Q for two G1 points (subtraction)
// Uses negation: P - Q = P + (-Q)
func G1Sub(P, Q *G1) *G1 {
	negQ := *Q  // copy by value to avoid mutating the caller's Q
	negQ.Neg()  // negate in place: negQ = -Q
	result := &G1{}
	result.Add(P, &negQ) // P + (-Q) = P - Q
	return result
}

// Pairing computes the bilinear pairing e(P, Q) where P is in G1 and Q is in G2
func Pairing(P *G1, Q *G2) *GT {
	result := bls12381.Pair(P, Q)
	return result
}

// G2Generator returns the generator of G2
func G2Generator() *G2 {
	g := bls12381.G2Generator()
	return g
}

// G2ScalarMult computes k * P where k is a scalar and P is a G2 point
func G2ScalarMult(k *Scalar, P *G2) *G2 {
	result := &G2{}
	result.ScalarMult(k, P)
	return result
}

// G2Add computes P + Q for two G2 points
func G2Add(P, Q *G2) *G2 {
	result := &G2{}
	result.Add(P, Q)
	return result
}

// GTToBytes serializes a GT element to bytes (576 bytes)
func GTToBytes(gt *GT) ([]byte, error) {
	if gt == nil {
		return nil, errors.New("GT element cannot be nil")
	}
	return gt.MarshalBinary()
}

// GTFromBytes deserializes a GT element from bytes (576 bytes)
func GTFromBytes(b []byte) (*GT, error) {
	if len(b) != 576 {
		return nil, errors.New("GT element must be 576 bytes")
	}
	gt := &GT{}
	if err := gt.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return gt, nil
}

// GTExp computes x^n where x is a GT element and n is a scalar (exponentiation in GT group)
func GTExp(x *GT, n *Scalar) *GT {
	result := &GT{}
	result.Exp(x, n)
	return result
}

// GTMul computes x * y for two GT elements (multiplication in GT group)
func GTMul(x, y *GT) *GT {
	result := &GT{}
	result.Mul(x, y)
	return result
}

