package zkproof_test

import (
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
)

// TestGenerateCredProof tests π_cred proof generation
func TestGenerateCredProof(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Issue a credential
	cred, err := credential.IssueCredential(issuerKeyPair, []byte("test_user_id"), []byte("test_attributes"), 0, 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	// Derive pseudonym
	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("test_session_123")

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		t.Fatal("Derivation data missing pseudonym G1 point")
	}

	// Generate credential proof
	proof, err := zkproof.GenerateCredProof(cred, pidG1, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate credential proof: %v", err)
	}

	if proof == nil {
		t.Fatal("Proof is nil")
	}

	if proof.CommitmentGT == nil {
		t.Error("Proof missing CommitmentGT")
	}

	if proof.Response1 == nil {
		t.Error("Proof missing Response1")
	}

	if proof.RandomizedSig == nil {
		t.Error("Proof missing randomized signature")
	}

	if proof.KeyCommitment == nil {
		t.Error("Proof missing KeyCommitment")
	}
}

// TestVerifyCredProof tests π_cred proof verification
func TestVerifyCredProof(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Issue a credential
	cred, err := credential.IssueCredential(issuerKeyPair, []byte("test_user_id"), []byte("test_attributes"), 0, 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	// Derive pseudonym
	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("test_session_123")

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		t.Fatal("Derivation data missing pseudonym G1 point")
	}

	// Generate credential proof
	proof, err := zkproof.GenerateCredProof(cred, pidG1, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate credential proof: %v", err)
	}

	// Verify proof
	valid, err := zkproof.VerifyCredProof(proof, pidG1, issuerKeyPair, sessionID, cred.Attributes, cred.ExpiryTime)
	if err != nil {
		t.Fatalf("Failed to verify credential proof: %v", err)
	}

	if !valid {
		t.Error("Valid credential proof failed verification")
	}
}

// TestVerifyCredProofRejectsIdentitySigma1 ensures Schnorr-in-GT cannot be trivialized with sigma1'=0.
func TestVerifyCredProofRejectsIdentitySigma1(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("issuer key: %v", err)
	}
	cred, err := credential.IssueCredential(issuerKeyPair, []byte("u"), []byte("attrs"), 0, 0, [32]byte{})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("sess")
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	proof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("gen proof: %v", err)
	}
	proof.RandomizedSig.Sigma1 = &classical.G1{} // identity

	valid, err := zkproof.VerifyCredProof(proof, derivData.Pseudonym, issuerKeyPair, sessionID, cred.Attributes, cred.ExpiryTime)
	if err == nil && valid {
		t.Fatal("expected rejection when sigma1' is identity")
	}
}

// TestVerifyCredProofRejectsContextMismatch ensures embedded expiry/attrs match verifier inputs.
func TestVerifyCredProofRejectsContextMismatch(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("issuer key: %v", err)
	}
	cred, err := credential.IssueCredential(issuerKeyPair, []byte("u"), []byte("attrs"), 42, 0, [32]byte{})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("sess")
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	proof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("gen proof: %v", err)
	}

	valid, err := zkproof.VerifyCredProof(proof, derivData.Pseudonym, issuerKeyPair, sessionID, cred.Attributes, int64(999))
	if err == nil && valid {
		t.Fatal("expected rejection when expiry does not match proof")
	}
}
