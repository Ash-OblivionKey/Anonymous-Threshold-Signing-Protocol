package mpc_test

import (
	"testing"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/protocol/mpc"
)

// TestPlaceholderMPCEngine tests the placeholder MPC engine
func TestPlaceholderMPCEngine(t *testing.T) {
	t.Setenv("UMPC_ALLOW_INSECURE_MPC", "1")

	engine := &mpc.PlaceholderMPCEngine{}

	// Generate participants
	sessionID := []byte("test_session_123")
	participants := make([]*classical.G1, 3)

	for i := 0; i < 3; i++ {
		secretKeyScalar, err := classical.GenerateRandomScalar()
		if err != nil {
			t.Fatalf("Failed to generate secret key: %v", err)
		}

		var secretKey [32]byte
		secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
		copy(secretKey[:], secretKeyBytes[:])

		_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			t.Fatalf("Failed to derive pseudonym: %v", err)
		}

		participants[i] = derivData.Pseudonym
	}

	// Initialize engine
	err := engine.Initialize(participants, sessionID)
	if err != nil {
		t.Fatalf("Failed to initialize engine: %v", err)
	}

	// Add input shares: each participant sends a full set of Shamir shares for their own input
	originalValue, err := mpc.EncodeFieldElementsFromBytes([]byte("test_input"))
	if err != nil {
		t.Fatalf("Failed to encode input: %v", err)
	}
	for i, participant := range participants {
		shares, err := mpc.GenerateSecretShares(originalValue, len(participants))
		if err != nil {
			t.Fatalf("Participant %d: failed to generate shares: %v", i, err)
		}

		var pidBytes [48]byte
		pidBytesSlice, err := classical.G1ToBytes(participant)
		if err != nil {
			t.Fatalf("Participant %d: failed to serialize pseudonym: %v", i, err)
		}
		copy(pidBytes[:], pidBytesSlice[:48])

		for _, share := range shares {
			inputShare, err := mpc.TagShareWithPseudonym(share, participant, pidBytes, sessionID)
			if err != nil {
				t.Fatalf("Participant %d: failed to tag share: %v", i, err)
			}
			if err := engine.AddInputShare(inputShare); err != nil {
				t.Fatalf("Participant %d: failed to add input share: %v", i, err)
			}
		}
	}

	// Execute computation
	result, err := engine.Execute()
	if err != nil {
		t.Fatalf("Failed to execute: %v", err)
	}

	if result == nil {
		t.Fatal("Result is nil")
	}

	// Get result
	retrievedResult, err := engine.GetResult()
	if err != nil {
		t.Fatalf("Failed to get result: %v", err)
	}

	if len(retrievedResult) != len(result) {
		t.Error("Retrieved result length mismatch")
	}

	// Reset
	err = engine.Reset()
	if err != nil {
		t.Fatalf("Failed to reset: %v", err)
	}
}
