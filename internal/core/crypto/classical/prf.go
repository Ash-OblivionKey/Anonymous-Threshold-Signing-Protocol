package classical

import (
	"crypto/hmac"
	"crypto/sha256"
)

// HMACSHA256 computes HMAC-SHA256(key, data)
func HMACSHA256(key []byte, data []byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	var result [32]byte
	copy(result[:], mac.Sum(nil))
	return result
}

// PRF computes the pseudorandom function for pseudonym derivation
// PRF(k_i, sid || DST) = HMAC-SHA256(k_i, sid || DST)
func PRF(key []byte, input []byte) [32]byte {
	return HMACSHA256(key, input)
}

