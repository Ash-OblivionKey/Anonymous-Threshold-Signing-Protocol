package mpc_test

import (
	"testing"

	"umpc/internal/protocol/mpc"
)

// TestSecretSharingReconstruction tests that shares can reconstruct the original secret
func TestSecretSharingReconstruction(t *testing.T) {
	secret, err := mpc.EncodeFieldElementsFromBytes([]byte("test_secret_12345"))
	if err != nil {
		t.Fatalf("Failed to encode secret: %v", err)
	}
	numShares := 5

	shares, err := mpc.GenerateSecretShares(secret, numShares)
	if err != nil {
		t.Fatalf("Failed to generate shares: %v", err)
	}

	if len(shares) != numShares {
		t.Fatalf("Expected %d shares, got %d", numShares, len(shares))
	}

	// Reconstruct using Shamir interpolation (all shares required in current setup)
	reconstructed, err := mpc.ReconstructShamirSecret(shares)
	if err != nil {
		t.Fatalf("Failed to reconstruct secret: %v", err)
	}

	if string(reconstructed) != string(secret) {
		t.Errorf("Reconstructed secret mismatch:\n  expected: %x\n  got:      %x", secret, reconstructed)
	}
}

// TestSecretSharingUniqueness tests that shares are unique
func TestSecretSharingUniqueness(t *testing.T) {
	secret, err := mpc.EncodeFieldElementsFromBytes([]byte("test_secret"))
	if err != nil {
		t.Fatalf("Failed to encode secret: %v", err)
	}
	numShares := 5

	shares, err := mpc.GenerateSecretShares(secret, numShares)
	if err != nil {
		t.Fatalf("Failed to generate shares: %v", err)
	}

	// Check that shares are different (except possibly the last one)
	shareMap := make(map[string]bool)
	for i, share := range shares {
		shareStr := string(share.Share)
		if shareMap[shareStr] && i < len(shares)-1 {
			t.Errorf("Share %d is duplicate", i+1)
		}
		shareMap[shareStr] = true
	}
}
