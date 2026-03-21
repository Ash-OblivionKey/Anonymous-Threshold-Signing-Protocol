package classical

import (
	"crypto/sha256"
	"github.com/cloudflare/circl/ecc/bls12381"
)

// xmdSHA256 implements XMD:SHA-256 expander (RFC 9380 Section 5.3.1).
//
// expand_message_xmd(msg, DST, len_in_bytes):
//
//	DST_prime  = DST || I2OSP(len(DST), 1)
//	Z_pad      = I2OSP(0, b_in_bytes)          b_in_bytes = 64 for SHA-256
//	msg_prime  = Z_pad || msg || I2OSP(len_in_bytes, 2) || I2OSP(0, 1) || DST_prime
//	b_0        = H(msg_prime)
//	b_1        = H(b_0 || I2OSP(1, 1) || DST_prime)
//	b_i        = H(strxor(b_0, b_{i-1}) || I2OSP(i, 1) || DST_prime)  for i >= 2
//	return     first len_in_bytes bytes of b_1 || b_2 || ...
func xmdSHA256(input []byte, dst []byte, lenInBytes int) []byte {
	const bIn = 32 // SHA-256 output size (b_out), used as block unit for b_i
	const blockSize = 64 // SHA-256 input block size; Z_pad length per RFC 9380

	// DST_prime = DST || I2OSP(len(DST), 1)
	dstPrime := make([]byte, len(dst)+1)
	copy(dstPrime, dst)
	dstPrime[len(dst)] = byte(len(dst))

	// ell = ceil(len_in_bytes / b_out)
	ell := (lenInBytes + bIn - 1) / bIn

	h := sha256.New()

	// b_0 = H(Z_pad || msg || I2OSP(len_in_bytes, 2) || I2OSP(0, 1) || DST_prime)
	h.Write(make([]byte, blockSize)) // Z_pad: blockSize zero bytes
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

	result := make([]byte, ell*bIn)
	copy(result[:bIn], b1)
	prev := b1

	// b_i = H(strxor(b_0, b_{i-1}) || I2OSP(i, 1) || DST_prime)  for i >= 2
	for i := 2; i <= ell; i++ {
		xorBuf := make([]byte, bIn)
		for j := 0; j < bIn; j++ {
			xorBuf[j] = b0[j] ^ prev[j]
		}
		h.Write(xorBuf)
		h.Write([]byte{byte(i)})
		h.Write(dstPrime)
		bi := h.Sum(nil)
		h.Reset()
		copy(result[(i-1)*bIn:i*bIn], bi)
		prev = bi
	}

	return result[:lenInBytes]
}

// HashToScalar hashes input to a BLS12-381 scalar using XMD:SHA-256 expander (RFC 9380)
// This implements hash-to-scalar using XMD expander with domain separation tag
func HashToScalar(input []byte, dst []byte) (*bls12381.Scalar, error) {
	// Use XMD:SHA-256 to expand input to 32 bytes
	scalarBytes := xmdSHA256(input, dst, 32)

	// Convert to scalar
	scalar := &bls12381.Scalar{}
	scalar.SetBytes(scalarBytes)

	return scalar, nil
}

func HashToG1(input []byte, dst []byte) (*bls12381.G1, error) {
	// Use circl’s RFC 9380 hash-to-curve for BLS12-381 G1 (SSWU + cofactor clearing)
	var p bls12381.G1
	p.Hash(input, dst)
	return &p, nil
}

// HashToBytes computes SHA-256 hash of input
func HashToBytes(input []byte) [32]byte {
	h := sha256.Sum256(input)
	return h
}
