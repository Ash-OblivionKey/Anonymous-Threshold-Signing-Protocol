package zkproof

import (
	"errors"
	"fmt"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/core/crypto/common"
	"umpc/internal/identity/pseudonym"
)

// ============================================================================
// DERIVATION PROOF (π_deriv)
// ============================================================================

// GenerateDerivProof generates π_deriv: proof that pseudonym was correctly derived
// Proves: pid = k_i · H_sid with the same k_i bound to the credential key commitment.
// Sigma protocol: Prove knowledge of k_i such that pid = k_i · H_sid and K = k_i · G1
func GenerateDerivProof(secretKey [32]byte, pid *classical.G1, sessionID []byte) (*Proof, error) {
	if pid == nil {
		return nil, errors.New("pseudonym cannot be nil")
	}
	if len(sessionID) == 0 {
		return nil, errors.New("session ID cannot be empty")
	}

	// Re-derive pseudonym to get k_i and H_sid
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		return nil, err
	}

	// Verify the pseudonym matches
	pidBytes, err := classical.G1ToBytes(pid)
	if err != nil {
		return nil, err
	}
	derivedPidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		return nil, err
	}

	// Compare pseudonyms
	if len(pidBytes) != len(derivedPidBytes) {
		return nil, errors.New("pseudonym mismatch")
	}
	for i := range pidBytes {
		if pidBytes[i] != derivedPidBytes[i] {
			return nil, errors.New("pseudonym mismatch")
		}
	}

	// Compute key commitment K = k_i · G1
	g1Gen := classical.G1Generator()
	keyCommitment := classical.ScalarMult(derivData.KDerived, g1Gen)

	// Generate random scalar u for commitments
	u, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}

	// Compute commitments: a_pid = u · H_sid, a_key = u · G1
	commitmentPid := classical.ScalarMult(u, derivData.HSid)
	commitmentKey := classical.ScalarMult(u, g1Gen)

	// Generate challenge: c = HashToScalar(pid || a_pid || a_key || K || sid, DST_CHALLENGE_DERIV)
	dst := []byte(common.DST_CHALLENGE_DERIV)
	challenge, err := GenerateChallengeWithKeyCommitment(pid, commitmentPid, commitmentKey, keyCommitment, sessionID, dst)
	if err != nil {
		return nil, err
	}

	// Compute response: r = u + c · k_i
	ckDerived := &classical.Scalar{}
	ckDerived.Mul(challenge, derivData.KDerived) // Scalar multiplication: c * k_derived
	response := &classical.Scalar{}
	response.Add(u, ckDerived)

	// Construct proof
	proof := &Proof{
		Commitment1:   commitmentPid,
		CommitmentKey: commitmentKey,
		KeyCommitment: keyCommitment,
		Response1:     response,
		// No Commitment2, Response2, Response3, or RandomizedSig for π_deriv
	}

	return proof, nil
}

// VerifyDerivProof verifies π_deriv proof
// Verifies: pid = k · H_sid and K = k · G1 for one k.
// H_sid is recomputed from sessionID via HashToG1(sessionID, DST_UMPC_PSEUDONYM) — not taken from the prover.
func VerifyDerivProof(proof *Proof, pid *classical.G1, sessionID []byte) (bool, error) {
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

	// Recompute H_sid from session ID only (must match pseudonym.DerivePseudonym / RFC 9380)
	hSid, err := classical.HashToG1(sessionID, []byte(common.DST_UMPC_PSEUDONYM))
	if err != nil {
		return false, err
	}

	// Generate challenge: c = HashToScalar(pid || a_pid || a_key || K || sid, DST_CHALLENGE_DERIV)
	dst := []byte(common.DST_CHALLENGE_DERIV)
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

