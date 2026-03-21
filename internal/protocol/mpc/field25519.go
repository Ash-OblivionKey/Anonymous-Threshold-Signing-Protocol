package mpc

import (
	"crypto/rand"
	"errors"
	"math/big"
)

const FieldElementSize = 32

var fieldPrime = func() *big.Int {
	// p = 2^255 - 19
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	p.Sub(p, big.NewInt(19))
	return p
}()

var fieldPrimeMinusOneDiv2 = func() *big.Int {
	p := new(big.Int).Sub(new(big.Int).Set(fieldPrime), big.NewInt(1))
	p.Rsh(p, 1)
	return p
}()

func fieldElementFromBytes(input []byte) (*big.Int, error) {
	if len(input) != FieldElementSize {
		return nil, errors.New("invalid field element length")
	}
	value := new(big.Int).SetBytes(input)
	if value.Cmp(fieldPrime) >= 0 {
		return nil, errors.New("field element out of range")
	}
	return value, nil
}

func fieldElementToBytes(value *big.Int) []byte {
	out := make([]byte, FieldElementSize)
	if value == nil {
		return out
	}
	bytes := value.Bytes()
	copy(out[FieldElementSize-len(bytes):], bytes)
	return out
}

func randomFieldElement() (*big.Int, error) {
	buf := make([]byte, FieldElementSize)
	for {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		value := new(big.Int).SetBytes(buf)
		if value.Cmp(fieldPrime) < 0 {
			return value, nil
		}
	}
}

func fieldAdd(a, b *big.Int) *big.Int {
	sum := new(big.Int).Add(a, b)
	sum.Mod(sum, fieldPrime)
	return sum
}

func fieldSub(a, b *big.Int) *big.Int {
	diff := new(big.Int).Sub(a, b)
	diff.Mod(diff, fieldPrime)
	// big.Int.Mod always returns 0 ≤ result < modulus for positive modulus;
	// no additional negative-sign correction is needed.
	return diff
}

func fieldMul(a, b *big.Int) *big.Int {
	prod := new(big.Int).Mul(a, b)
	prod.Mod(prod, fieldPrime)
	return prod
}

func fieldInv(a *big.Int) (*big.Int, error) {
	if a.Sign() == 0 {
		return nil, errors.New("cannot invert zero")
	}
	inv := new(big.Int).ModInverse(a, fieldPrime)
	if inv == nil {
		return nil, errors.New("inverse does not exist")
	}
	return inv, nil
}

func validateFieldElements(encoded []byte) error {
	if len(encoded) == 0 {
		return errors.New("input cannot be empty")
	}
	if len(encoded)%FieldElementSize != 0 {
		return errors.New("input length must be a multiple of field element size")
	}
	for offset := 0; offset < len(encoded); offset += FieldElementSize {
		if _, err := fieldElementFromBytes(encoded[offset : offset+FieldElementSize]); err != nil {
			return err
		}
	}
	return nil
}

// EncodeFieldElementInt64 encodes a signed int64 into a canonical field element.
func EncodeFieldElementInt64(value int64) ([]byte, error) {
	var elem *big.Int
	if value >= 0 {
		elem = big.NewInt(value)
	} else {
		abs := big.NewInt(-value)
		elem = new(big.Int).Sub(fieldPrime, abs)
	}
	if elem.Cmp(fieldPrime) >= 0 {
		return nil, errors.New("value out of field range")
	}
	return fieldElementToBytes(elem), nil
}

// DecodeFieldElementInt64 decodes a canonical field element into a signed int64.
func DecodeFieldElementInt64(encoded []byte) (int64, error) {
	elem, err := fieldElementFromBytes(encoded)
	if err != nil {
		return 0, err
	}
	if elem.Cmp(fieldPrimeMinusOneDiv2) <= 0 {
		if !elem.IsInt64() {
			return 0, errors.New("decoded value exceeds int64 range")
		}
		return elem.Int64(), nil
	}
	neg := new(big.Int).Sub(elem, fieldPrime)
	if !neg.IsInt64() {
		return 0, errors.New("decoded value exceeds int64 range")
	}
	return neg.Int64(), nil
}

// EncodeFieldElementsInt64 encodes a slice of int64 values into field elements.
func EncodeFieldElementsInt64(values []int64) ([]byte, error) {
	if len(values) == 0 {
		return nil, errors.New("input cannot be empty")
	}
	encoded := make([]byte, 0, len(values)*FieldElementSize)
	for _, value := range values {
		elem, err := EncodeFieldElementInt64(value)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, elem...)
	}
	return encoded, nil
}

// DecodeFieldElementsInt64 decodes a slice of canonical field elements into int64 values.
func DecodeFieldElementsInt64(encoded []byte) ([]int64, error) {
	if err := validateFieldElements(encoded); err != nil {
		return nil, err
	}
	count := len(encoded) / FieldElementSize
	values := make([]int64, 0, count)
	for offset := 0; offset < len(encoded); offset += FieldElementSize {
		value, err := DecodeFieldElementInt64(encoded[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}

// EncodeFieldElementsFromBytes encodes each byte as a separate field element.
func EncodeFieldElementsFromBytes(values []byte) ([]byte, error) {
	if len(values) == 0 {
		return nil, errors.New("input cannot be empty")
	}
	encoded := make([]byte, 0, len(values)*FieldElementSize)
	for _, value := range values {
		elem, err := EncodeFieldElementInt64(int64(value))
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, elem...)
	}
	return encoded, nil
}

// DecodeFieldElementsToBytes decodes field elements into bytes (0-255).
func DecodeFieldElementsToBytes(encoded []byte) ([]byte, error) {
	values, err := DecodeFieldElementsInt64(encoded)
	if err != nil {
		return nil, err
	}
	decoded := make([]byte, 0, len(values))
	for _, value := range values {
		if value < 0 || value > 255 {
			return nil, errors.New("field element does not fit in byte")
		}
		decoded = append(decoded, byte(value))
	}
	return decoded, nil
}

func GenerateMACKey() ([]byte, error) {
	key, err := randomFieldElement()
	if err != nil {
		return nil, err
	}
	return fieldElementToBytes(key), nil
}

func ComputeShareMAC(share []byte, macKey []byte) ([]byte, error) {
	if err := validateFieldElements(share); err != nil {
		return nil, err
	}
	keyElem, err := fieldElementFromBytes(macKey)
	if err != nil {
		return nil, err
	}
	result := make([]byte, len(share))
	for offset := 0; offset < len(share); offset += FieldElementSize {
		elem, err := fieldElementFromBytes(share[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		tag := fieldMul(elem, keyElem)
		copy(result[offset:offset+FieldElementSize], fieldElementToBytes(tag))
	}
	return result, nil
}

func VerifyShareMAC(share []byte, mac []byte, macKey []byte) error {
	if len(share) != len(mac) {
		return errors.New("share and MAC length mismatch")
	}
	expected, err := ComputeShareMAC(share, macKey)
	if err != nil {
		return err
	}
	for i := range expected {
		if expected[i] != mac[i] {
			return errors.New("share MAC mismatch")
		}
	}
	return nil
}

func addFieldElementsInPlace(dst, addend []byte) error {
	if len(dst) != len(addend) {
		return errors.New("field element length mismatch")
	}
	if len(dst)%FieldElementSize != 0 {
		return errors.New("input length must be a multiple of field element size")
	}
	for offset := 0; offset < len(dst); offset += FieldElementSize {
		a, err := fieldElementFromBytes(dst[offset : offset+FieldElementSize])
		if err != nil {
			return err
		}
		b, err := fieldElementFromBytes(addend[offset : offset+FieldElementSize])
		if err != nil {
			return err
		}
		sum := fieldAdd(a, b)
		copy(dst[offset:offset+FieldElementSize], fieldElementToBytes(sum))
	}
	return nil
}

func multiplyFieldElementsInPlace(dst, factor []byte) error {
	if len(dst) != len(factor) {
		return errors.New("field element length mismatch")
	}
	if len(dst)%FieldElementSize != 0 {
		return errors.New("input length must be a multiple of field element size")
	}
	for offset := 0; offset < len(dst); offset += FieldElementSize {
		a, err := fieldElementFromBytes(dst[offset : offset+FieldElementSize])
		if err != nil {
			return err
		}
		b, err := fieldElementFromBytes(factor[offset : offset+FieldElementSize])
		if err != nil {
			return err
		}
		prod := fieldMul(a, b)
		copy(dst[offset:offset+FieldElementSize], fieldElementToBytes(prod))
	}
	return nil
}

func scaleFieldElements(elements []byte, scalar *big.Int) ([]byte, error) {
	if len(elements)%FieldElementSize != 0 {
		return nil, errors.New("input length must be a multiple of field element size")
	}
	if scalar == nil {
		return nil, errors.New("scalar cannot be nil")
	}
	result := make([]byte, len(elements))
	for offset := 0; offset < len(elements); offset += FieldElementSize {
		elem, err := fieldElementFromBytes(elements[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		prod := fieldMul(elem, scalar)
		copy(result[offset:offset+FieldElementSize], fieldElementToBytes(prod))
	}
	return result, nil
}
