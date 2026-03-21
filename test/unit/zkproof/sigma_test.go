package zkproof_test

import (
	"testing"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/core/crypto/common"
	"umpc/internal/identity/zkproof"
)

// TestGenerateChallenge tests Fiat-Shamir challenge generation
func TestGenerateChallenge(t *testing.T) {
	// Create a test commitment (G1 point)
	commitment, err := classical.HashToG1([]byte("test_commitment"), []byte(common.DST_UMPC_HASH))
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}

	announcement := []byte("test_announcement")
	aux := []byte("test_auxiliary_data")
	dst := []byte(common.DST_CHALLENGE_CRED)

	// Test basic functionality
	challenge, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge: %v", err)
	}
	if challenge == nil {
		t.Fatal("GenerateChallenge returned nil")
	}

	// Test determinism - same inputs should produce same challenge
	challenge2, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (second call): %v", err)
	}

	challengeBytes1 := classical.ScalarToBytes(challenge)
	challengeBytes2 := classical.ScalarToBytes(challenge2)
	if challengeBytes1 != challengeBytes2 {
		t.Error("GenerateChallenge is not deterministic")
	}

	// Test different commitments produce different challenges
	commitment2, err := classical.HashToG1([]byte("different_commitment"), []byte(common.DST_UMPC_HASH))
	if err != nil {
		t.Fatalf("Failed to create different commitment: %v", err)
	}
	challenge3, err := zkproof.GenerateChallenge(commitment2, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (different commitment): %v", err)
	}
	challengeBytes3 := classical.ScalarToBytes(challenge3)
	if challengeBytes1 == challengeBytes3 {
		t.Error("GenerateChallenge produces same output for different commitments")
	}

	// Test different announcements produce different challenges
	announcement2 := []byte("different_announcement")
	challenge4, err := zkproof.GenerateChallenge(commitment, announcement2, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (different announcement): %v", err)
	}
	challengeBytes4 := classical.ScalarToBytes(challenge4)
	if challengeBytes1 == challengeBytes4 {
		t.Error("GenerateChallenge produces same output for different announcements")
	}

	// Test different auxiliary data produce different challenges
	aux2 := []byte("different_auxiliary_data")
	challenge5, err := zkproof.GenerateChallenge(commitment, announcement, aux2, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (different aux): %v", err)
	}
	challengeBytes5 := classical.ScalarToBytes(challenge5)
	if challengeBytes1 == challengeBytes5 {
		t.Error("GenerateChallenge produces same output for different auxiliary data")
	}

	// Test different DST produce different challenges
	dst2 := []byte(common.DST_CHALLENGE_DERIV)
	challenge6, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst2)
	if err != nil {
		t.Fatalf("Failed to generate challenge (different DST): %v", err)
	}
	challengeBytes6 := classical.ScalarToBytes(challenge6)
	if challengeBytes1 == challengeBytes6 {
		t.Error("GenerateChallenge produces same output for different DST")
	}
}

// TestGenerateChallengeWithEmptyInputs tests challenge generation with empty inputs
func TestGenerateChallengeWithEmptyInputs(t *testing.T) {
	// Create a test commitment
	commitment, err := classical.HashToG1([]byte("test"), []byte(common.DST_UMPC_HASH))
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}
	dst := []byte(common.DST_CHALLENGE_CRED)

	// Test with empty announcement
	challenge1, err := zkproof.GenerateChallenge(commitment, []byte{}, []byte("aux"), dst)
	if err != nil {
		t.Fatalf("Failed with empty announcement: %v", err)
	}
	if challenge1 == nil {
		t.Fatal("Challenge should not be nil with empty announcement")
	}

	// Test with empty auxiliary data
	challenge2, err := zkproof.GenerateChallenge(commitment, []byte("announcement"), []byte{}, dst)
	if err != nil {
		t.Fatalf("Failed with empty aux: %v", err)
	}
	if challenge2 == nil {
		t.Fatal("Challenge should not be nil with empty aux")
	}

	// Test with both empty
	challenge3, err := zkproof.GenerateChallenge(commitment, []byte{}, []byte{}, dst)
	if err != nil {
		t.Fatalf("Failed with both empty: %v", err)
	}
	if challenge3 == nil {
		t.Fatal("Challenge should not be nil with both empty")
	}

	// All should be different (or at least valid)
	challengeBytes1 := classical.ScalarToBytes(challenge1)
	challengeBytes2 := classical.ScalarToBytes(challenge2)
	challengeBytes3 := classical.ScalarToBytes(challenge3)

	// At least challenge1 and challenge3 should be different
	if challengeBytes1 == challengeBytes3 {
		t.Error("Empty announcement vs both empty should produce different challenges")
	}
	// Verify challenge2 is also valid (different from challenge1)
	if challengeBytes1 == challengeBytes2 {
		t.Error("Empty announcement vs empty aux should produce different challenges")
	}
}

// TestGenerateChallengeWithNilCommitment tests error handling with nil commitment
func TestGenerateChallengeWithNilCommitment(t *testing.T) {
	announcement := []byte("test")
	aux := []byte("test")
	dst := []byte(common.DST_CHALLENGE_CRED)

	// GenerateChallenge will panic when trying to serialize nil commitment
	// This is expected behavior - the function doesn't validate nil inputs
	// We test that it panics (which is acceptable for this research prototype)
	panicked := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				// Panic is expected when passing nil commitment
				// This documents the current behavior
			}
		}()
		_, _ = zkproof.GenerateChallenge(nil, announcement, aux, dst)
	}()

	if !panicked {
		t.Error("GenerateChallenge should panic with nil commitment (current implementation behavior)")
	}
}

// TestGenerateChallengeConsistency tests that challenge generation is consistent
// across multiple calls with same inputs
func TestGenerateChallengeConsistency(t *testing.T) {
	commitment, err := classical.HashToG1([]byte("consistency_test"), []byte(common.DST_UMPC_HASH))
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}

	announcement := []byte("test_announcement")
	aux := []byte("test_aux")
	dst := []byte(common.DST_CHALLENGE_CRED)

	// Generate challenge multiple times
	challenge1, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (first call): %v", err)
	}

	challenge2, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (second call): %v", err)
	}

	challenge3, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (third call): %v", err)
	}

	// All should be identical
	challengeBytes1 := classical.ScalarToBytes(challenge1)
	challengeBytes2 := classical.ScalarToBytes(challenge2)
	challengeBytes3 := classical.ScalarToBytes(challenge3)

	if challengeBytes1 != challengeBytes2 {
		t.Error("GenerateChallenge is not consistent: first != second")
	}
	if challengeBytes2 != challengeBytes3 {
		t.Error("GenerateChallenge is not consistent: second != third")
	}
}

// TestGenerateChallengeWithDifferentDSTs tests challenge generation with different DSTs
func TestGenerateChallengeWithDifferentDSTs(t *testing.T) {
	commitment, err := classical.HashToG1([]byte("dst_test"), []byte(common.DST_UMPC_HASH))
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}

	announcement := []byte("test")
	aux := []byte("test")

	// Test with different DSTs
	dsts := [][]byte{
		[]byte(common.DST_CHALLENGE_CRED),
		[]byte(common.DST_CHALLENGE_DERIV),
		[]byte(common.DST_CHALLENGE_UNIQUE),
	}

	challenges := make([]*classical.Scalar, len(dsts))
	for i, dst := range dsts {
		challenge, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
		if err != nil {
			t.Fatalf("Failed to generate challenge with DST %d: %v", i, err)
		}
		challenges[i] = challenge
	}

	// All challenges should be different (different DSTs)
	for i := 0; i < len(challenges); i++ {
		for j := i + 1; j < len(challenges); j++ {
			bytesI := classical.ScalarToBytes(challenges[i])
			bytesJ := classical.ScalarToBytes(challenges[j])
			if bytesI == bytesJ {
				t.Errorf("Challenges with different DSTs should be different: DST %d vs %d", i, j)
			}
		}
	}
}

