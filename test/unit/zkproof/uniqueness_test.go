package zkproof_test

import (
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
)

// TestGenerateUniqueProof tests π_unique proof generation
func TestGenerateUniqueProof(t *testing.T) {
	// Generate a secret key
	secretKeyScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	var secretKey [32]byte
	secretKeyBytes, err := classical.ScalarToBytes(secretKeyScalar)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	copy(secretKey[:], secretKeyBytes[:])

	sessionID := []byte("test_session_123")

	// Derive pseudonym
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	// Use the G1 point directly from derivation data
	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		t.Fatal("Derivation data missing pseudonym G1 point")
	}

	// Generate uniqueness proof
	proof, err := zkproof.GenerateUniqueProof(secretKey, pidG1, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate uniqueness proof: %v", err)
	}

	if proof == nil {
		t.Fatal("Proof is nil")
	}

	if proof.CommitmentPid == nil {
		t.Error("Proof missing CommitmentPid")
	}

	if proof.Response == nil {
		t.Error("Proof missing Response")
	}
}

// TestVerifyUniqueProof tests π_unique proof verification
func TestVerifyUniqueProof(t *testing.T) {
	// Generate a secret key
	secretKeyScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	var secretKey [32]byte
	secretKeyBytes, err := classical.ScalarToBytes(secretKeyScalar)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	copy(secretKey[:], secretKeyBytes[:])

	sessionID := []byte("test_session_123")

	// Derive pseudonym
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	// Use the G1 point directly from derivation data
	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		t.Fatal("Derivation data missing pseudonym G1 point")
	}

	// Generate uniqueness proof
	proof, err := zkproof.GenerateUniqueProof(secretKey, pidG1, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate uniqueness proof: %v", err)
	}

	// Verify proof
	valid, err := zkproof.VerifyUniqueProof(proof, pidG1, sessionID)
	if err != nil {
		t.Fatalf("Failed to verify uniqueness proof: %v", err)
	}

	if !valid {
		t.Error("Valid uniqueness proof failed verification")
	}
}

// TestUniqueProofSoundness tests that invalid proofs are rejected
func TestUniqueProofSoundness(t *testing.T) {
	// Generate a secret key
	secretKeyScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	var secretKey [32]byte
	secretKeyBytes, err := classical.ScalarToBytes(secretKeyScalar)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	copy(secretKey[:], secretKeyBytes[:])

	sessionID := []byte("test_session_123")

	// Derive pseudonym
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	// Use the G1 point directly from derivation data
	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		t.Fatal("Derivation data missing pseudonym G1 point")
	}

	// Generate valid proof
	proof, err := zkproof.GenerateUniqueProof(secretKey, pidG1, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate uniqueness proof: %v", err)
	}

	// Tamper with proof (modify response)
	tamperedResponse := &classical.Scalar{}
	tamperedResponse.SetBytes([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32})
	tamperedProof := &zkproof.Proof{
		CommitmentPid: proof.CommitmentPid,
		Response:      tamperedResponse,
	}

	// Verify tampered proof should fail
	valid, err := zkproof.VerifyUniqueProof(tamperedProof, pidG1, sessionID)
	if err != nil {
		// Error is acceptable
		return
	}

	if valid {
		t.Error("Tampered proof was incorrectly accepted")
	}
}

