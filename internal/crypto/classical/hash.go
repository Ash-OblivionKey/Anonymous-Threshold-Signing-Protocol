package classical

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/ecc/bls12381"
)

// xmdSHA256 implements expand_message_xmd with SHA-256 as defined in RFC 9380 §5.3.1.
//
// Algorithm:
//
//	DST_prime  = DST || I2OSP(len(DST), 1)
//	Z_pad      = I2OSP(0, b_in_bytes)           b_in_bytes = 64 (SHA-256 block size)
//	msg_prime  = Z_pad || msg || I2OSP(len_in_bytes, 2) || I2OSP(0, 1) || DST_prime
//	b_0        = H(msg_prime)
//	b_1        = H(b_0 || I2OSP(1, 1) || DST_prime)
//	b_i        = H(strxor(b_0, b_{i-1}) || I2OSP(i, 1) || DST_prime)  for i >= 2
//	return     first len_in_bytes bytes of b_1 || b_2 || ...
//
// RFC 9380 §5.3.3 requires len(DST) ≤ 255.  This function returns an error for
// longer tags rather than silently truncating the encoded length to one byte.
func xmdSHA256(input []byte, dst []byte, lenInBytes int) ([]byte, error) {
	// RFC 9380 §5.3.3: DST must be at most 255 bytes.
	// A longer DST would cause byte(len(dst)) to silently truncate, producing
	// a different (insecure) hash output with no indication of the problem.
	if len(dst) > 255 {
		return nil, fmt.Errorf("xmdSHA256: DST must be ≤ 255 bytes, got %d", len(dst))
	}

	const bOut = 32 // SHA-256 output length (b_out in RFC 9380)
	const blockSize = 64 // SHA-256 input block size; used for Z_pad length

	// DST_prime = DST || I2OSP(len(DST), 1)
	dstPrime := make([]byte, len(dst)+1)
	copy(dstPrime, dst)
	dstPrime[len(dst)] = byte(len(dst))

	// ell = ceil(len_in_bytes / b_out)
	ell := (lenInBytes + bOut - 1) / bOut

	h := sha256.New()

	// b_0 = H(Z_pad || msg || I2OSP(len_in_bytes, 2) || I2OSP(0, 1) || DST_prime)
	h.Write(make([]byte, blockSize))                         // Z_pad: blockSize zero bytes
	h.Write(input)
	h.Write([]byte{byte(lenInBytes >> 8), byte(lenInBytes)}) // I2OSP(len_in_bytes, 2)
	h.Write([]byte{0x00})                                     // I2OSP(0, 1)
	h.Write(dstPrime)
	b0 := h.Sum(nil)
	h.Reset()

	// b_1 = H(b_0 || I2OSP(1, 1) || DST_prime)
	h.Write(b0)
	h.Write([]byte{0x01})
	h.Write(dstPrime)
	b1 := h.Sum(nil)
	h.Reset()

	result := make([]byte, ell*bOut)
	copy(result[:bOut], b1)
	prev := b1

	// b_i = H(strxor(b_0, b_{i-1}) || I2OSP(i, 1) || DST_prime)  for i >= 2
	for i := 2; i <= ell; i++ {
		xorBuf := make([]byte, bOut)
		for j := range bOut {
			xorBuf[j] = b0[j] ^ prev[j]
		}
		h.Write(xorBuf)
		h.Write([]byte{byte(i)})
		h.Write(dstPrime)
		bi := h.Sum(nil)
		h.Reset()
		copy(result[(i-1)*bOut:i*bOut], bi)
		prev = bi
	}

	return result[:lenInBytes], nil
}

// HashToScalar hashes arbitrary input to a BLS12-381 scalar using XMD:SHA-256
// (RFC 9380 §5) with the supplied domain separation tag.
//
// # Bias note
//
// BLS12-381 scalar field order r ≈ 2^{254.84}.  A naïve 32-byte (256-bit) hash
// reduced mod r has a statistical bias of roughly 2^{256-254.84} ≈ 2^{1.16}
// (about 3.4 % over-representation of small values), which is unacceptable for
// Fiat–Shamir challenges.
//
// We therefore expand to L = 48 bytes (384 bits) before calling SetBytes.  The
// residual bias is 2^{384-254.84} ≈ 2^{-129.16}, well below 2^{-128} security.
// This matches the L value recommended in RFC 9380 §8.8 for BLS12-381.
func HashToScalar(input []byte, dst []byte) (*bls12381.Scalar, error) {
	// Expand to 48 bytes so that reduction mod r has at most 2^{-128} bias.
	expanded, err := xmdSHA256(input, dst, 48)
	if err != nil {
		return nil, fmt.Errorf("HashToScalar: expand: %w", err)
	}

	scalar := &bls12381.Scalar{}
	scalar.SetBytes(expanded) // reduces mod r; bias ≈ 2^{-129}
	return scalar, nil
}

// HashToG1 hashes arbitrary input to a point on BLS12-381 G1 using the
// SSWU map with cofactor clearing as specified in RFC 9380 §8.8.
// The dst parameter is the domain separation tag; it must be ≤ 255 bytes.
func HashToG1(input []byte, dst []byte) (*bls12381.G1, error) {
	if len(dst) > 255 {
		return nil, errors.New("HashToG1: DST must be ≤ 255 bytes")
	}
	// circl implements the full RFC 9380 hash-to-curve suite for BLS12-381 G1.
	var p bls12381.G1
	p.Hash(input, dst)
	return &p, nil
}

// HashToBytes returns the SHA-256 digest of input.
func HashToBytes(input []byte) [32]byte {
	return sha256.Sum256(input)
}
