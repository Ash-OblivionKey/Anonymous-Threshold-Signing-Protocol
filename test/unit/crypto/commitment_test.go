package crypto_test

import (
	"testing"

	"umpc/internal/core/crypto/classical"
)

// TestPedersenCommitment tests Pedersen commitment scheme
func TestPedersenCommitment(t *testing.T) {
	// Create commitment scheme
	pc, err := classical.NewPedersenCommitment()
	if err != nil {
		t.Fatalf("Failed to create Pedersen commitment scheme: %v", err)
	}

	// Generate random message and randomness
	message, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate random scalar: %v", err)
	}

	randomness, err := classical.GenerateRandomness()
	if err != nil {
		t.Fatalf("Failed to generate randomness: %v", err)
	}

	// Create commitment
	commitment, err := pc.Commit(message, randomness)
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}
	if commitment == nil {
		t.Fatal("Commitment is nil")
	}

	// Verify commitment
	if !pc.Verify(commitment, message, randomness) {
		t.Error("Commitment verification failed")
	}

	// Test with wrong message (should fail)
	wrongMessage, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate wrong scalar: %v", err)
	}
	if pc.Verify(commitment, wrongMessage, randomness) {
		t.Error("Commitment verification should fail with wrong message")
	}

	// Test with wrong randomness (should fail)
	wrongRandomness, err := classical.GenerateRandomness()
	if err != nil {
		t.Fatalf("Failed to generate wrong randomness: %v", err)
	}
	if pc.Verify(commitment, message, wrongRandomness) {
		t.Error("Commitment verification should fail with wrong randomness")
	}
}

// TestCommitWithRandomness tests commitment creation with automatic randomness
func TestCommitWithRandomness(t *testing.T) {
	pc, err := classical.NewPedersenCommitment()
	if err != nil {
		t.Fatalf("Failed to create Pedersen commitment scheme: %v", err)
	}

	message, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate random scalar: %v", err)
	}

	commitment, randomness, err := pc.CommitWithRandomness(message)
	if err != nil {
		t.Fatalf("Failed to create commitment with randomness: %v", err)
	}

	// Verify commitment
	if !pc.Verify(commitment, message, randomness) {
		t.Error("Commitment verification failed")
	}
}

