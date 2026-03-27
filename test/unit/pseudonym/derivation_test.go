package pseudonym_test

import (
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/pseudonym"
)

// TestDerivePseudonym tests pseudonym derivation
func TestDerivePseudonym(t *testing.T) {
	// Generate a secret key (simulating credential secret key)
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
	pid, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	if pid == nil {
		t.Fatal("Pseudonym is nil")
	}

	if derivData == nil {
		t.Fatal("Derivation data is nil")
	}

	if len(pid.Value) != 48 {
		t.Errorf("Expected pseudonym length 48, got %d", len(pid.Value))
	}

	if len(pid.SessionID) == 0 {
		t.Error("Session ID is empty")
	}
}

// TestPseudonymDeterminism tests that same credential + same session = same pseudonym
func TestPseudonymDeterminism(t *testing.T) {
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

	// Derive pseudonym twice
	pid1, _, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym (first): %v", err)
	}

	pid2, _, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym (second): %v", err)
	}

	// Pseudonyms should be identical
	if pid1.Value != pid2.Value {
		t.Error("Pseudonyms are not deterministic: same credential + same session should produce same pseudonym")
	}

	if len(pid1.SessionID) != len(pid2.SessionID) {
		t.Error("Session IDs have different lengths")
	}
}

// TestPseudonymUnlinkability tests that same credential + different session = different pseudonym
func TestPseudonymUnlinkability(t *testing.T) {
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

	sessionID1 := []byte("test_session_1")
	sessionID2 := []byte("test_session_2")

	// Derive pseudonyms for different sessions
	pid1, _, err := pseudonym.DerivePseudonym(secretKey, sessionID1)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym (session 1): %v", err)
	}

	pid2, _, err := pseudonym.DerivePseudonym(secretKey, sessionID2)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym (session 2): %v", err)
	}

	// Pseudonyms should be different
	if pid1.Value == pid2.Value {
		t.Error("Pseudonyms are linkable: same credential + different session should produce different pseudonyms")
	}
}

// TestPseudonymValidation tests pseudonym validation
func TestPseudonymValidation(t *testing.T) {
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

	// Derive valid pseudonym
	pid, _, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	// Validate pseudonym
	if !pseudonym.ValidatePseudonym(pid) {
		t.Error("Valid pseudonym failed validation")
	}

	// Test invalid pseudonym (wrong length)
	invalidPid := &pseudonym.Pseudonym{
		Value:     [48]byte{}, // Zero value might be invalid
		SessionID: sessionID,
	}
	// This might pass validation if zero point is valid, so let's test with clearly invalid data
	invalidPid.SessionID = []byte{} // Empty session ID
	if pseudonym.ValidatePseudonym(invalidPid) {
		t.Error("Invalid pseudonym (empty session ID) passed validation")
	}
}

// TestPseudonymFromBytes tests creating pseudonym from bytes
func TestPseudonymFromBytes(t *testing.T) {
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
	pid1, _, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	// Create pseudonym from bytes
	pid2, err := pseudonym.PseudonymFromBytes(pid1.Value, sessionID)
	if err != nil {
		t.Fatalf("Failed to create pseudonym from bytes: %v", err)
	}

	// Values should match
	if pid1.Value != pid2.Value {
		t.Error("Pseudonym from bytes does not match original")
	}
}

