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
//   GenerateChallengeWithKeyCommitment (deprecated)
//     Legacy helper retained only for compatibility tests.
//     New Path-B code must use GenerateJointChallenge.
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

// GenerateChallengeWithKeyCommitment generates a legacy challenge including pseudonym and key commitment.
//
// Deprecated: retained only for legacy tests; use GenerateJointChallenge for Path-B.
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

// GenerateJointChallenge computes the Path-B joint Fiat-Shamir challenge.
//
// Input order:
// pid || A_pid || A_gt || pk_iss(X,Y1,Y2) || sigma1' || sigma2' ||
// m2 || expiry || len(attrs)||attrs || H_sid || len(sid)||sid
func GenerateJointChallenge(
	pid *classical.G1,
	commitmentPid *classical.G1,
	commitmentGT *classical.GT,
	issuerPK *classical.PSKeyPair2Public,
	sig1 *classical.G1,
	sig2 *classical.G1,
	m2 *classical.Scalar,
	expiry int64,
	attrs []byte,
	hSid *classical.G1,
	sessionID []byte,
	dst []byte,
) (*classical.Scalar, error) {
	if pid == nil || commitmentPid == nil || commitmentGT == nil || issuerPK == nil ||
		sig1 == nil || sig2 == nil || m2 == nil || hSid == nil {
		return nil, errors.New("GenerateJointChallenge: nil input")
	}
	if issuerPK.PublicX == nil || issuerPK.PublicY1 == nil || issuerPK.PublicY2 == nil {
		return nil, errors.New("GenerateJointChallenge: incomplete issuer public key")
	}

	pidBytes, err := classical.G1ToBytes(pid)
	if err != nil {
		return nil, err
	}
	aPidBytes, err := classical.G1ToBytes(commitmentPid)
	if err != nil {
		return nil, err
	}
	aGTBytes, err := commitmentGT.MarshalBinary()
	if err != nil {
		return nil, err
	}
	xBytes, err := classical.G2ToBytes(issuerPK.PublicX)
	if err != nil {
		return nil, err
	}
	y1Bytes, err := classical.G2ToBytes(issuerPK.PublicY1)
	if err != nil {
		return nil, err
	}
	y2Bytes, err := classical.G2ToBytes(issuerPK.PublicY2)
	if err != nil {
		return nil, err
	}
	sig1Bytes, err := classical.G1ToBytes(sig1)
	if err != nil {
		return nil, err
	}
	sig2Bytes, err := classical.G1ToBytes(sig2)
	if err != nil {
		return nil, err
	}
	m2Bytes, err := classical.ScalarToBytes(m2)
	if err != nil {
		return nil, err
	}
	hSidBytes, err := classical.G1ToBytes(hSid)
	if err != nil {
		return nil, err
	}

	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], uint64(expiry))
	var attrsLen [4]byte
	binary.BigEndian.PutUint32(attrsLen[:], uint32(len(attrs)))

	input := make([]byte, 0,
		len(pidBytes)+len(aPidBytes)+len(aGTBytes)+
			len(xBytes)+len(y1Bytes)+len(y2Bytes)+
			len(sig1Bytes)+len(sig2Bytes)+
			len(m2Bytes)+8+4+len(attrs)+len(hSidBytes)+4+len(sessionID))
	input = append(input, pidBytes...)
	input = append(input, aPidBytes...)
	input = append(input, aGTBytes...)
	input = append(input, xBytes...)
	input = append(input, y1Bytes...)
	input = append(input, y2Bytes...)
	input = append(input, sig1Bytes...)
	input = append(input, sig2Bytes...)
	input = append(input, m2Bytes[:]...)
	input = append(input, exp[:]...)
	input = append(input, attrsLen[:]...)
	input = append(input, attrs...)
	input = append(input, hSidBytes...)
	input, err = appendSessionIDCanonical(input, sessionID)
	if err != nil {
		return nil, err
	}
	return classical.HashToScalar(input, dst)
}

