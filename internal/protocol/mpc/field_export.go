package mpc

import (
	"crypto/rand"
	"errors"
	"math/big"
)

// FieldPrime returns a copy of the MPC prime field modulus p = 2^255 − 19.
// Callers must not modify the returned value; use new(big.Int).Set(FieldPrime()) for mutation.
func FieldPrime() *big.Int {
	return new(big.Int).Set(fieldPrime)
}

// FieldElementFromBytes parses a 32-byte canonical field element and returns
// its big.Int representation. Returns an error if the input is not 32 bytes
// or if the value is ≥ p.
func FieldElementFromBytes(b []byte) (*big.Int, error) {
	return fieldElementFromBytes(b)
}

// FieldElementToBytes encodes a big.Int field element as a canonical 32-byte
// big-endian slice. The value must satisfy 0 ≤ v < p.
func FieldElementToBytes(v *big.Int) []byte {
	return fieldElementToBytes(v)
}

// FieldAdd computes (a + b) mod p and returns the result as a 32-byte field
// element. Both inputs must be valid 32-byte canonical field elements.
func FieldAdd(a, b []byte) ([]byte, error) {
	av, err := fieldElementFromBytes(a)
	if err != nil {
		return nil, errors.New("FieldAdd: invalid first operand: " + err.Error())
	}
	bv, err := fieldElementFromBytes(b)
	if err != nil {
		return nil, errors.New("FieldAdd: invalid second operand: " + err.Error())
	}
	return fieldElementToBytes(fieldAdd(av, bv)), nil
}

// FieldSub computes (a − b) mod p and returns the result as a 32-byte field
// element. Both inputs must be valid 32-byte canonical field elements.
func FieldSub(a, b []byte) ([]byte, error) {
	av, err := fieldElementFromBytes(a)
	if err != nil {
		return nil, errors.New("FieldSub: invalid first operand: " + err.Error())
	}
	bv, err := fieldElementFromBytes(b)
	if err != nil {
		return nil, errors.New("FieldSub: invalid second operand: " + err.Error())
	}
	return fieldElementToBytes(fieldSub(av, bv)), nil
}

// RandomFieldElement generates a uniformly random element in [0, p−1] and
// returns it as a 32-byte canonical field element.
func RandomFieldElement() ([]byte, error) {
	v, err := randomFieldElement()
	if err != nil {
		return nil, err
	}
	return fieldElementToBytes(v), nil
}

// FieldInv computes the modular inverse of a mod p.
// Returns an error if a is zero.
func FieldInv(a []byte) ([]byte, error) {
	av, err := fieldElementFromBytes(a)
	if err != nil {
		return nil, err
	}
	inv, err := fieldInv(av)
	if err != nil {
		return nil, err
	}
	return fieldElementToBytes(inv), nil
}

// FieldMul computes (a * b) mod p.
func FieldMul(a, b []byte) ([]byte, error) {
	av, err := fieldElementFromBytes(a)
	if err != nil {
		return nil, errors.New("FieldMul: invalid first operand: " + err.Error())
	}
	bv, err := fieldElementFromBytes(b)
	if err != nil {
		return nil, errors.New("FieldMul: invalid second operand: " + err.Error())
	}
	return fieldElementToBytes(fieldMul(av, bv)), nil
}

// RandomFieldElementBytes is a convenience wrapper that returns a random field
// element as exactly FieldElementSize (32) bytes.
func RandomFieldElementBytes() ([FieldElementSize]byte, error) {
	b, err := RandomFieldElement()
	if err != nil {
		return [FieldElementSize]byte{}, err
	}
	var out [FieldElementSize]byte
	copy(out[:], b)
	return out, nil
}

// ZeroFieldElement returns the additive identity (0) as a 32-byte field element.
func ZeroFieldElement() []byte {
	return fieldElementToBytes(big.NewInt(0))
}

// FieldElementIsZero reports whether the 32-byte field element represents zero.
func FieldElementIsZero(a []byte) bool {
	if len(a) != FieldElementSize {
		return false
	}
	for _, b := range a {
		if b != 0 {
			return false
		}
	}
	return true
}

// AdditiveBeaverShare is one participant's additive share of a Beaver triple
// (a, b, c) where c = a * b in the MPC prime field.
// Each field A, B, C holds a FieldElementSize-byte canonical field element
// representing the participant's additive share of the respective triple element.
type AdditiveBeaverShare struct {
	A [FieldElementSize]byte
	B [FieldElementSize]byte
	C [FieldElementSize]byte
}

// GenerateAdditiveBeaverShares generates one Beaver triple (a, b, c = a*b) and
// splits each element into n additive shares. Returns n AdditiveBeaverShares,
// one per participant. Caller is the trusted dealer; each share must be
// distributed only to the corresponding participant (see Phase 0.2 / 1.5).
func GenerateAdditiveBeaverShares(n int) ([]AdditiveBeaverShare, error) {
	if n < 2 {
		return nil, errors.New("GenerateAdditiveBeaverShares: need at least 2 participants")
	}
	aRaw, err := randomFieldElement()
	if err != nil {
		return nil, err
	}
	bRaw, err := randomFieldElement()
	if err != nil {
		return nil, err
	}
	cRaw := fieldMul(aRaw, bRaw)

	aShares, err := SplitAdditiveShares(fieldElementToBytes(aRaw), n)
	if err != nil {
		return nil, err
	}
	bShares, err := SplitAdditiveShares(fieldElementToBytes(bRaw), n)
	if err != nil {
		return nil, err
	}
	cShares, err := SplitAdditiveShares(fieldElementToBytes(cRaw), n)
	if err != nil {
		return nil, err
	}

	result := make([]AdditiveBeaverShare, n)
	for i := 0; i < n; i++ {
		copy(result[i].A[:], aShares[i])
		copy(result[i].B[:], bShares[i])
		copy(result[i].C[:], cShares[i])
	}
	return result, nil
}

// ValidateInputRange checks that the session's range policy is sound and the
// specific input value satisfies it. Implements docs/architecture.md §7.3 bounds:
//
//	Sum / average : n * B < (p−1)/2
//	Product       : B^n   < (p−1)/2
//
// Both checks must pass; an error is returned otherwise. maxAbsValue may be nil
// to skip the overflow checks (not recommended).
func ValidateInputRange(inputEncoded []byte, n int, maxAbsValue *big.Int, fn MPCFunction) error {
	if len(inputEncoded) != FieldElementSize {
		return errors.New("ValidateInputRange: input must be 32 bytes")
	}
	elem, err := fieldElementFromBytes(inputEncoded)
	if err != nil {
		return errors.New("ValidateInputRange: " + err.Error())
	}

	// Decode as signed value.
	var signedVal *big.Int
	if elem.Cmp(fieldPrimeMinusOneDiv2) <= 0 {
		signedVal = new(big.Int).Set(elem)
	} else {
		signedVal = new(big.Int).Sub(elem, fieldPrime)
	}
	absVal := new(big.Int).Abs(signedVal)

	if maxAbsValue != nil {
		// Check |v| ≤ B.
		if absVal.Cmp(maxAbsValue) > 0 {
			return errors.New("ValidateInputRange: input value exceeds MaxAbsValue B")
		}

		halfP := new(big.Int).Set(fieldPrimeMinusOneDiv2)
		nBig := big.NewInt(int64(n))

		switch fn {
		case MPCFunctionSum, MPCFunctionAverage:
			nB := new(big.Int).Mul(nBig, maxAbsValue)
			if nB.Cmp(halfP) >= 0 {
				return errors.New("ValidateInputRange: n * B >= (p-1)/2; reduce B or participant count")
			}
		case MPCFunctionProduct:
			Bn := new(big.Int).Exp(maxAbsValue, nBig, nil)
			if Bn.Cmp(halfP) >= 0 {
				return errors.New("ValidateInputRange: B^n >= (p-1)/2; reduce B or participant count")
			}
		}
	}
	return nil
}

// SplitAdditiveShares splits a field element x into n additive shares over the
// MPC prime field such that the sum of all shares equals x.
//
// The first n−1 shares are chosen uniformly at random; the last share is
// derived as x − Σ(random shares) mod p.
//
// This is the Phase 2 share-generation function for participant input sharing.
// The returned slice has exactly n elements, each FieldElementSize bytes long.
func SplitAdditiveShares(x []byte, n int) ([][]byte, error) {
	if n < 2 {
		return nil, errors.New("SplitAdditiveShares: need at least 2 shares")
	}
	xv, err := fieldElementFromBytes(x)
	if err != nil {
		return nil, errors.New("SplitAdditiveShares: invalid input: " + err.Error())
	}

	shares := make([][]byte, n)
	sum := big.NewInt(0)

	for i := 0; i < n-1; i++ {
		rBytes := make([]byte, FieldElementSize)
		var rv *big.Int
		for {
			if _, readErr := rand.Read(rBytes); readErr != nil {
				return nil, readErr
			}
			rv = new(big.Int).SetBytes(rBytes)
			if rv.Cmp(fieldPrime) < 0 {
				break
			}
		}
		shares[i] = fieldElementToBytes(rv)
		sum = fieldAdd(sum, rv)
	}

	// Last share = x - sum of randoms mod p.
	last := fieldSub(xv, sum)
	shares[n-1] = fieldElementToBytes(last)
	return shares, nil
}
