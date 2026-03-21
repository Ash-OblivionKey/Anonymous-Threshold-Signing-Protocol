package zkproof

import (
	"errors"
	"fmt"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/core/crypto/common"
	"umpc/internal/identity/pseudonym"
)

// ============================================================================
// UNIQUENESS PROOF (π_unique)
// ============================================================================

// GenerateUniqueProof generates π_unique: same Schnorr DLog-equality statement as π_deriv
// (pid = k·H_sid and K = k·G1) with an independent Fiat–Shamir challenge (DST_CHALLENGE_UNIQUE).
// Sybil resistance in one session follows from unique pid for fixed (k, H_sid) plus duplicate
// detection; π_unique does not prove a strictly stronger statement than π_deriv.
func GenerateUniqueProof(secretKey [32]byte, pid *classical.G1, sessionID []byte) (*Proof, error) {
	if pid == nil {
		return nil, errors.New("pseudonym cannot be nil")
	}
	if len(sessionID) == 0 {
		return nil, errors.New("session ID cannot be empty")
	}

	// Same protocol body as π_deriv; challenge uses DST_CHALLENGE_UNIQUE.
	// k_i and H_sid MUST match pseudonym.DerivePseudonym (same scalar as credential K = k_i·G1).

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		return nil, err
	}
	kDerived := derivData.KDerived
	hSid := derivData.HSid

	pidBytes, err := classical.G1ToBytes(pid)
	if err != nil {
		return nil, err
	}
	derivedPidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		return nil, err
	}
	if len(pidBytes) != len(derivedPidBytes) {
		return nil, errors.New("pseudonym mismatch")
	}
	for i := range pidBytes {
		if pidBytes[i] != derivedPidBytes[i] {
			return nil, errors.New("pseudonym mismatch")
		}
	}

	// Generate random scalar u for commitments
	u, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}

	// Compute key commitment K = k_derived · G1
	g1Gen := classical.G1Generator()
	keyCommitment := classical.ScalarMult(kDerived, g1Gen)

	// Compute commitments: a_pid = u · H_sid, a_key = u · G1
	commitmentPid := classical.ScalarMult(u, hSid)
	commitmentKey := classical.ScalarMult(u, g1Gen)

	// Generate challenge: c = HashToScalar(pid || a_pid || a_key || K || sid, DST_CHALLENGE_UNIQUE)
	dst := []byte(common.DST_CHALLENGE_UNIQUE)
	challenge, err := GenerateChallengeWithKeyCommitment(pid, commitmentPid, commitmentKey, keyCommitment, sessionID, dst)
	if err != nil {
		return nil, err
	}

	// Compute response: r = u + c · k_derived
	ckDerived := &classical.Scalar{}
	ckDerived.Mul(challenge, kDerived) // Scalar multiplication: c * k_derived
	response := &classical.Scalar{}
	response.Add(u, ckDerived)

	// Construct proof
	proof := &Proof{
		Commitment1:   commitmentPid,
		CommitmentKey: commitmentKey,
		KeyCommitment: keyCommitment,
		Response1:     response,
		// No Commitment2, Response2, Response3, or RandomizedSig for π_unique
	}

	return proof, nil
}

// VerifyUniqueProof verifies π_unique (same equations as VerifyDerivProof with DST_CHALLENGE_UNIQUE).
// Verifies: pid = k·H_sid and K = k·G1 for one k (Schnorr DLog equality).
func VerifyUniqueProof(proof *Proof, pid *classical.G1, sessionID []byte) (bool, error) {
	if proof == nil || pid == nil {
		return false, errors.New("proof or pseudonym cannot be nil")
	}
	if len(sessionID) == 0 {
		return false, errors.New("session ID cannot be empty")
	}
	if proof.Commitment1 == nil || proof.Response1 == nil {
		return false, errors.New("proof missing required fields")
	}
	if proof.CommitmentKey == nil || proof.KeyCommitment == nil {
		return false, errors.New("proof missing required fields")
	}

	// Recompute H_sid from session ID only
	hSid, err := classical.HashToG1(sessionID, []byte(common.DST_UMPC_PSEUDONYM))
	if err != nil {
		return false, err
	}

	// Generate challenge: c = HashToScalar(pid || a_pid || a_key || K || sid, DST_CHALLENGE_UNIQUE)
	dst := []byte(common.DST_CHALLENGE_UNIQUE)
	challenge, err := GenerateChallengeWithKeyCommitment(pid, proof.Commitment1, proof.CommitmentKey, proof.KeyCommitment, sessionID, dst)
	if err != nil {
		return false, err
	}

	// Verify key commitment equation: a_key + c·K == r·G1
	g1Gen := classical.G1Generator()
	cKey := classical.ScalarMult(challenge, proof.KeyCommitment)
	leftKey := classical.G1Add(proof.CommitmentKey, cKey)
	rightKey := classical.ScalarMult(proof.Response1, g1Gen)

	leftKeyBytes, err := classical.G1ToBytes(leftKey)
	if err != nil {
		return false, fmt.Errorf("failed to serialize key left side: %w", err)
	}
	rightKeyBytes, err := classical.G1ToBytes(rightKey)
	if err != nil {
		return false, fmt.Errorf("failed to serialize key right side: %w", err)
	}
	if len(leftKeyBytes) != len(rightKeyBytes) {
		return false, errors.New("key commitment verification failed: point size mismatch")
	}
	for i := range leftKeyBytes {
		if leftKeyBytes[i] != rightKeyBytes[i] {
			return false, errors.New("key commitment verification failed: points do not match")
		}
	}

	// Verify pseudonym equation: a_pid + c·pid == r·H_sid
	cPid := classical.ScalarMult(challenge, pid)
	leftPid := classical.G1Add(proof.Commitment1, cPid)
	rightPid := classical.ScalarMult(proof.Response1, hSid)

	leftPidBytes, err := classical.G1ToBytes(leftPid)
	if err != nil {
		return false, fmt.Errorf("failed to serialize pid left side: %w", err)
	}
	rightPidBytes, err := classical.G1ToBytes(rightPid)
	if err != nil {
		return false, fmt.Errorf("failed to serialize pid right side: %w", err)
	}
	if len(leftPidBytes) != len(rightPidBytes) {
		return false, errors.New("pseudonym verification failed: point size mismatch")
	}
	for i := range leftPidBytes {
		if leftPidBytes[i] != rightPidBytes[i] {
			return false, errors.New("pseudonym verification failed: points do not match")
		}
	}

	return true, nil
}

