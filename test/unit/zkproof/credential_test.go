package zkproof_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
)

func issuePathBCredentialForZKTests(t *testing.T) (*credential.Credential, *classical.PSKeyPair2Public) {
	t.Helper()
	issuerKP2, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair2: %v", err)
	}
	secret, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("GenerateRandomScalar: %v", err)
	}
	secretBytes, err := classical.ScalarToBytes(secret)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	var sk [32]byte
	copy(sk[:], secretBytes[:])
	attrs := []byte("authorized")
	expiry := time.Now().Add(365 * 24 * time.Hour).Unix()
	req, err := credential.IssueCredentialRequest(sk, attrs, expiry, 0, [32]byte{})
	if err != nil {
		t.Fatalf("IssueCredentialRequest: %v", err)
	}
	sig, err := credential.IssueCredentialSign(issuerKP2, req)
	if err != nil {
		t.Fatalf("IssueCredentialSign: %v", err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, issuerKP2.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		t.Fatalf("IssueCredentialFinalize: %v", err)
	}
	return cred, issuerKP2.Public()
}

// TestGenerateCredProof tests π_cred proof generation
func TestGenerateCredProof(t *testing.T) {
	cred, _ := issuePathBCredentialForZKTests(t)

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

	if proof.Response == nil {
		t.Error("Proof missing Response")
	}

	if proof.RandomizedSig == nil {
		t.Error("Proof missing randomized signature")
	}

	if proof.CommitmentPid != nil {
		t.Error("Credential proof should not carry CommitmentPid")
	}
}

// TestVerifyCredProof tests π_cred proof verification
func TestVerifyCredProof(t *testing.T) {
	cred, issuerPK2 := issuePathBCredentialForZKTests(t)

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
	valid, err := zkproof.VerifyCredProofPathB(proof, pidG1, issuerPK2, sessionID, cred.Attributes, cred.ExpiryTime)
	if err != nil {
		t.Fatalf("Failed to verify credential proof: %v", err)
	}

	if !valid {
		t.Error("Valid credential proof failed verification")
	}
}

// TestVerifyCredProofRejectsIdentitySigma1 ensures Schnorr-in-GT cannot be trivialized with sigma1'=0.
func TestVerifyCredProofRejectsIdentitySigma1(t *testing.T) {
	cred, issuerPK2 := issuePathBCredentialForZKTests(t)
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

	valid, err := zkproof.VerifyCredProofPathB(proof, derivData.Pseudonym, issuerPK2, sessionID, cred.Attributes, cred.ExpiryTime)
	if err == nil && valid {
		t.Fatal("expected rejection when sigma1' is identity")
	}
}

// TestVerifyCredProofRejectsContextMismatch ensures embedded expiry/attrs match verifier inputs.
func TestVerifyCredProofRejectsContextMismatch(t *testing.T) {
	cred, issuerPK2 := issuePathBCredentialForZKTests(t)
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

	valid, err := zkproof.VerifyCredProofPathB(proof, derivData.Pseudonym, issuerPK2, sessionID, cred.Attributes, int64(999))
	if err == nil && valid {
		t.Fatal("expected rejection when expiry does not match proof")
	}
}
