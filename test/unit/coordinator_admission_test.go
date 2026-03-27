package unit_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol/coordinator"
)

// TestVerifyAdmissionRequest rejects an empty proof bundle without panicking.
func TestVerifyAdmissionRequest(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	sessionID := []byte("test_session_123")
	session, err := coordinator.NewSession(sessionID, 2, 5, "test_function", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	pseudonym := &classical.G1{}
	pseudonymBytes, err := classical.G1ToBytes(pseudonym)
	if err != nil {
		t.Fatalf("G1ToBytes: %v", err)
	}
	var pidBytes [48]byte
	copy(pidBytes[:], pseudonymBytes[:48])

	req := &coordinator.AdmissionRequest{
		SessionID:      sessionID,
		Pseudonym:      pseudonym,
		PseudonymBytes: pidBytes,
		ZKProof:        &zkproof.ZKProof{},
	}

	resp, err := coordinator.VerifyAdmissionRequest(req, session, issuerKeyPair)
	if err != nil {
		t.Fatalf("VerifyAdmissionRequest failed: %v", err)
	}
	if resp == nil {
		t.Fatal("Response is nil")
	}
	if resp.Accepted {
		t.Fatal("expected rejection for empty ZK proof fields")
	}
}

// TestVerifyAdmissionRequestValidProofBundle exercises the full admission path with honestly generated proofs.
func TestVerifyAdmissionRequestValidProofBundle(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	sessionID := []byte("admission_valid_bundle_session")
	session, err := coordinator.NewSession(sessionID, 2, 5, "sum", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user1"), []byte("authorized"), time.Now().Add(365*24*time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatalf("IssueCredential: %v", err)
	}

	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatalf("DerivePseudonym: %v", err)
	}

	pidSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("G1ToBytes: %v", err)
	}
	var pidBytes [48]byte
	copy(pidBytes[:], pidSlice[:48])

	credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("GenerateCredProof: %v", err)
	}
	derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("GenerateDerivProof: %v", err)
	}
	uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("GenerateUniqueProof: %v", err)
	}

	zk := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
	}

	req := &coordinator.AdmissionRequest{
		SessionID:      sessionID,
		Pseudonym:      derivData.Pseudonym,
		PseudonymBytes: pidBytes,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zk,
	}

	resp, err := coordinator.VerifyAdmissionRequest(req, session, issuerKeyPair)
	if err != nil {
		t.Fatalf("VerifyAdmissionRequest: %v", err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	if !resp.Accepted {
		t.Fatalf("expected admission, got: %s", resp.Reason)
	}
}

// TestVerifyAdmissionRequestNilInputs tests nil input handling
func TestVerifyAdmissionRequestNilInputs(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}
	session, err := coordinator.NewSession([]byte("test"), 2, 5, "test", 0)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	// Test nil request
	_, err = coordinator.VerifyAdmissionRequest(nil, session, issuerKeyPair)
	if err == nil {
		t.Error("Expected error for nil request")
	}

	// Test nil session
	var pidBytes [48]byte
	req := &coordinator.AdmissionRequest{
		SessionID:      []byte("test"),
		PseudonymBytes: pidBytes,
	}
	_, err = coordinator.VerifyAdmissionRequest(req, nil, issuerKeyPair)
	if err == nil {
		t.Error("Expected error for nil session")
	}
}

// TestVerifyAdmissionRequestSessionIDMismatch tests session ID mismatch
func TestVerifyAdmissionRequestSessionIDMismatch(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}
	session, err := coordinator.NewSession([]byte("session_1"), 2, 5, "test", 0)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	pseudonym := &classical.G1{}
	pseudonymBytes, err := classical.G1ToBytes(pseudonym)
	if err != nil {
		t.Fatalf("G1ToBytes: %v", err)
	}
	var pidBytes [48]byte
	copy(pidBytes[:], pseudonymBytes[:48])
	
	req := &coordinator.AdmissionRequest{
		SessionID:      []byte("session_2"), // Different session ID
		Pseudonym:      pseudonym,
		PseudonymBytes: pidBytes,
		ZKProof:        &zkproof.ZKProof{},
	}

	resp, err := coordinator.VerifyAdmissionRequest(req, session, issuerKeyPair)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if resp.Accepted {
		t.Error("Expected rejection for session ID mismatch")
	}
}

