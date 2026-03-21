package zkproof

import (
	"errors"

	"umpc/internal/core/crypto/classical"
)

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

// GenerateChallengeWithPseudonym generates challenge including pseudonym
// Used for π_deriv and π_unique
func GenerateChallengeWithPseudonym(pseudonym *classical.G1, commitment *classical.G1, sessionID []byte, dst []byte) (*classical.Scalar, error) {
	// Serialize pseudonym
	pseudonymBytes, err := classical.G1ToBytes(pseudonym)
	if err != nil {
		return nil, errors.New("failed to serialize pseudonym")
	}

	// Serialize commitment
	commitmentBytes, err := classical.G1ToBytes(commitment)
	if err != nil {
		return nil, errors.New("failed to serialize commitment")
	}

	// Combine: pid || commitment || sid
	input := append(pseudonymBytes, commitmentBytes...)
	input = append(input, sessionID...)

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

	// Combine: pid || commitmentPid || commitmentKey || keyCommitment || sid
	input := append(pseudonymBytes, commitmentPidBytes...)
	input = append(input, commitmentKeyBytes...)
	input = append(input, keyCommitmentBytes...)
	input = append(input, sessionID...)

	challenge, err := classical.HashToScalar(input, dst)
	if err != nil {
		return nil, err
	}

	return challenge, nil
}

