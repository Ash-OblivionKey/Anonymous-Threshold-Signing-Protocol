// Package zkproof — Fiat-Shamir challenge generation for Sigma protocols.
//
// This file provides the challenge-generation helpers used by the proof
// generators in credential.go, derivation.go, and uniqueness.go.  All helpers
// produce a BLS12-381 scalar via HashToScalar (expand_message_xmd with SHA-256,
// 48-byte output, bias ≤ 2^{-129}).
//
// # Challenge binding
//
// The challenge input always includes the session ID and all announcement
// commitments so that the proof is bound to exactly one session and one set
// of prover-chosen randomness.  A verifier that omits any of these inputs
// from the hash can be tricked into accepting a replayed proof.
//
// # Functions
//
//   GenerateChallenge
//     Input: commitment (G1), announcement bytes, aux bytes, DST.
//     Exported for unit tests and external tooling; not called by the
//     proof generators in this package (they use private helpers).
//
//   GenerateChallengeWithKeyCommitment
//     Input: pseudonym, commitment(pid), commitment(key), K, sessionID, DST.
//     Used by pi_deriv and pi_unique to bind both the pseudonym derivation
//     and the key commitment in one challenge.
package zkproof

import (
	"encoding/binary"
	"errors"

	"tsig/internal/crypto/classical"
)

// appendSessionIDCanonical appends len(sessionID) as 4-byte big-endian uint32
// followed by sessionID bytes (canonical encoding for Fiat–Shamir inputs).
func appendSessionIDCanonical(dst []byte, sessionID []byte) ([]byte, error) {
	if len(sessionID) > 0x7fffffff {
		return nil, errors.New("session ID too long")
	}
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(sessionID)))
	dst = append(dst, lb[:]...)
	return append(dst, sessionID...), nil
}

// GenerateChallenge generates a Fiat-Shamir challenge from commitments and public inputs
// c = HashToScalar(commitment || announcement || aux, DST_CHALLENGE)
func GenerateChallenge(commitment *classical.G1, announcement []byte, aux []byte, dst []byte) (*classical.Scalar, error) {
	// Serialize commitment
	commitmentBytes, err := classical.G1ToBytes(commitment)
	if err != nil {
		return nil, err
	}

	// Combine all inputs
	input := append(commitmentBytes, announcement...)
	input = append(input, aux...)

	// Hash to scalar
	challenge, err := classical.HashToScalar(input, dst)
	if err != nil {
		return nil, err
	}

	return challenge, nil
}

// GenerateChallengeWithKeyCommitment generates challenge including pseudonym and key commitment.
// Used for key-binding derivation/uniqueness proofs.
func GenerateChallengeWithKeyCommitment(
	pseudonym *classical.G1,
	commitmentPid *classical.G1,
	commitmentKey *classical.G1,
	keyCommitment *classical.G1,
	sessionID []byte,
	dst []byte,
) (*classical.Scalar, error) {
	// Serialize pseudonym
	pseudonymBytes, err := classical.G1ToBytes(pseudonym)
	if err != nil {
		return nil, errors.New("failed to serialize pseudonym")
	}

	commitmentPidBytes, err := classical.G1ToBytes(commitmentPid)
	if err != nil {
		return nil, errors.New("failed to serialize commitment (pid)")
	}

	commitmentKeyBytes, err := classical.G1ToBytes(commitmentKey)
	if err != nil {
		return nil, errors.New("failed to serialize commitment (key)")
	}

	keyCommitmentBytes, err := classical.G1ToBytes(keyCommitment)
	if err != nil {
		return nil, errors.New("failed to serialize key commitment")
	}

	// Combine: pid || commitmentPid || commitmentKey || keyCommitment || len(sid) || sid
	input := append(pseudonymBytes, commitmentPidBytes...)
	input = append(input, commitmentKeyBytes...)
	input = append(input, keyCommitmentBytes...)
	input, err = appendSessionIDCanonical(input, sessionID)
	if err != nil {
		return nil, err
	}

	challenge, err := classical.HashToScalar(input, dst)
	if err != nil {
		return nil, err
	}

	return challenge, nil
}

