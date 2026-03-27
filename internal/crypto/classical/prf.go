// Package classical — PRF helpers.
//
// The pseudorandom function used for pseudonym key derivation is HMAC-SHA256,
// which is a standard PRF under the assumption that SHA-256 is a random oracle.
// The key is the participant's 32-byte secret k_i; the input is sid ‖ DST.
package classical

import (
	"crypto/hmac"
	"crypto/sha256"
)

// HMACSHA256 returns HMAC-SHA256(key, data) as a fixed 32-byte array.
// It is a thin wrapper around the standard library's crypto/hmac package.
func HMACSHA256(key []byte, data []byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	var result [32]byte
	copy(result[:], mac.Sum(nil))
	return result
}

// PRF computes the pseudorandom function used for pseudonym key derivation:
//
//	PRF(k_i, input) = HMAC-SHA256(k_i, input)
//
// The recommended call convention is PRF(k_i, sid ‖ DST) where DST is a
// domain-separation constant (e.g. DST_TSIG_KDF).  The HMAC construction
// ensures PRF security as long as SHA-256 is a pseudorandom function, which
// is assumed throughout TSIG.
func PRF(key []byte, input []byte) [32]byte {
	return HMACSHA256(key, input)
}

