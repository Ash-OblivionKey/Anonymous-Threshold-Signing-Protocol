//go:build no_zk_snark
// +build no_zk_snark

// Package zkproof provides stub implementations when ZK-SNARK support is disabled.
// This allows faster builds by excluding the heavy gnark/gnark-crypto dependencies.
package zkproof

import (
	"errors"
)

// proveNonRevocationClassical is a stub that returns an error when ZK-SNARK support is disabled.
func proveNonRevocationClassical(keyCommitment []byte, salt [32]byte, root [32]byte, siblings [][32]byte) ([]byte, error) {
	return nil, errors.New("ZK-SNARK support not compiled in: rebuild without -tags no_zk_snark to enable non-revocation proofs")
}

// verifyNonRevocationClassical is a stub that returns an error when ZK-SNARK support is disabled.
func verifyNonRevocationClassical(proofBytes []byte, keyCommitment []byte, salt [32]byte, root [32]byte) (bool, error) {
	return false, errors.New("ZK-SNARK support not compiled in: rebuild without -tags no_zk_snark to enable non-revocation proof verification")
}
