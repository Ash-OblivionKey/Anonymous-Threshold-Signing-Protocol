package mpc_test

import (
	"bytes"
	"testing"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/protocol/mpc"
)

// TestValidateInput tests input validation
func TestValidateInput(t *testing.T) {
	validInput, err := mpc.EncodeFieldElementsFromBytes([]byte{100, 150, 200, 50})
	if err != nil {
		t.Fatalf("Failed to encode valid input: %v", err)
	}
	err = mpc.ValidateInput(validInput, 0, 0)
	if err != nil {
		t.Errorf("Valid input failed validation: %v", err)
	}

	// Nil input
	err = mpc.ValidateInput(nil, 0, 0)
	if err == nil {
		t.Error("Nil input should fail validation")
	}

	// Empty input
	err = mpc.ValidateInput([]byte{}, 0, 0)
	if err == nil {
		t.Error("Empty input should fail validation")
	}

	// Input with non-canonical field element (should fail)
	invalidInput := bytes.Repeat([]byte{0xFF}, mpc.FieldElementSize)
	err = mpc.ValidateInput(invalidInput, 0, 0)
	if err == nil {
		t.Error("Input with non-canonical field element should fail validation")
	}

	// Range validation
	rangeInput, err := mpc.EncodeFieldElementInt64(100)
	if err != nil {
		t.Fatalf("Failed to encode range input: %v", err)
	}
	err = mpc.ValidateInput(rangeInput, 50, 150)
	if err != nil {
		t.Errorf("Input within range should pass: %v", err)
	}

	outOfRange, err := mpc.EncodeFieldElementInt64(200)
	if err != nil {
		t.Fatalf("Failed to encode out-of-range input: %v", err)
	}
	err = mpc.ValidateInput(outOfRange, 50, 150)
	if err == nil {
		t.Error("Input above max should fail validation")
	}
}

// TestGenerateSecretShares tests secret sharing (Shamir)
func TestGenerateSecretShares(t *testing.T) {
	secretRaw := []byte{100, 150, 200, 50, 100, 120, 180, 90}
	secret, err := mpc.EncodeFieldElementsFromBytes(secretRaw)
	if err != nil {
		t.Fatalf("Failed to encode secret: %v", err)
	}
	numShares := 5

	shares, err := mpc.GenerateSecretShares(secret, numShares)
	if err != nil {
		t.Fatalf("Failed to generate shares: %v", err)
	}

	if len(shares) != numShares {
		t.Errorf("Expected %d shares, got %d", numShares, len(shares))
	}

	// Verify all shares have correct structure
	for i, share := range shares {
		if share.Index != i+1 {
			t.Errorf("Share %d has wrong index: expected %d, got %d", i, i+1, share.Index)
		}
		if share.TotalShares != numShares {
			t.Errorf("Share %d has wrong total shares: expected %d, got %d", i, numShares, share.TotalShares)
		}
		if len(share.Share) == 0 {
			t.Errorf("Share %d is empty", i)
		}
		if len(share.Share) != len(secret) {
			t.Errorf("Share %d has wrong length: expected %d, got %d", i, len(secret), len(share.Share))
		}
	}

	// Test reconstruction
	reconstructed, err := mpc.ReconstructShamirSecret(shares)
	if err != nil {
		t.Fatalf("Failed to reconstruct secret: %v", err)
	}

	if len(reconstructed) != len(secret) {
		t.Errorf("Reconstructed secret has wrong length: expected %d, got %d", len(secret), len(reconstructed))
	}

	// Verify reconstruction matches original
	for i := range secret {
		if reconstructed[i] != secret[i] {
			t.Errorf("Byte %d mismatch: expected %d, got %d", i, secret[i], reconstructed[i])
		}
	}
}

// TestPrepareMPCInput tests MPC input preparation
func TestPrepareMPCInput(t *testing.T) {
	// Generate a secret key for pseudonym derivation
	secretKeyScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	var secretKey [32]byte
	secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
	copy(secretKey[:], secretKeyBytes[:])

	sessionID := []byte("test_session_123")

	// Derive pseudonym
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		t.Fatal("Derivation data missing pseudonym G1 point")
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(pidG1)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	originalValue, err := mpc.EncodeFieldElementsFromBytes([]byte{100, 150, 200, 50, 100, 120})
	if err != nil {
		t.Fatalf("Failed to encode input: %v", err)
	}
	numParticipants := 5

	mpcInput, err := mpc.PrepareMPCInput(originalValue, pidG1, pidBytes, sessionID, numParticipants)
	if err != nil {
		t.Fatalf("Failed to prepare MPC input: %v", err)
	}

	if mpcInput == nil {
		t.Fatal("MPC input is nil")
	}

	if len(mpcInput.Shares) != numParticipants {
		t.Errorf("Expected %d shares, got %d", numParticipants, len(mpcInput.Shares))
	}

	if len(mpcInput.OriginalValue) != len(originalValue) {
		t.Error("Original value length mismatch")
	}
}

// TestTagShareWithPseudonym tests share tagging
func TestTagShareWithPseudonym(t *testing.T) {
	// Generate a secret key for pseudonym derivation
	secretKeyScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	var secretKey [32]byte
	secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
	copy(secretKey[:], secretKeyBytes[:])

	sessionID := []byte("test_session_123")

	// Derive pseudonym
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		t.Fatal("Derivation data missing pseudonym G1 point")
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(pidG1)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	shareValue, err := mpc.EncodeFieldElementsFromBytes([]byte{100, 150, 200})
	if err != nil {
		t.Fatalf("Failed to encode share: %v", err)
	}
	share := mpc.SecretShare{
		Share:       shareValue,
		Index:       1,
		TotalShares: 5,
	}

	// Tag share
	inputShare, err := mpc.TagShareWithPseudonym(share, pidG1, pidBytes, sessionID)
	if err != nil {
		t.Fatalf("Failed to tag share: %v", err)
	}

	if inputShare == nil {
		t.Fatal("Input share is nil")
	}

	if inputShare.ShareIndex != share.Index {
		t.Errorf("Share index mismatch: expected %d, got %d", share.Index, inputShare.ShareIndex)
	}

	if len(inputShare.ShareValue) != len(share.Share) {
		t.Error("Share value length mismatch")
	}
}

// TestShamirSecretSharing tests Shamir secret sharing reconstruction
func TestShamirSecretSharing(t *testing.T) {
	// Test with different secret lengths
	testCases := []struct {
		name      string
		secret    []byte
		numShares int
	}{
		{"Short secret", []byte{100, 150, 200}, 3},
		{"Medium secret", []byte{50, 100, 150, 200, 100, 120}, 5},
		{"Long secret", []byte{10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150}, 7},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encodedSecret, err := mpc.EncodeFieldElementsFromBytes(tc.secret)
			if err != nil {
				t.Fatalf("Failed to encode secret: %v", err)
			}

			shares, err := mpc.GenerateShamirShares(encodedSecret, tc.numShares)
			if err != nil {
				t.Fatalf("Failed to generate shares: %v", err)
			}

			if len(shares) != tc.numShares {
				t.Errorf("Expected %d shares, got %d", tc.numShares, len(shares))
			}

			// Reconstruct secret
			reconstructed, err := mpc.ReconstructShamirSecret(shares)
			if err != nil {
				t.Fatalf("Failed to reconstruct secret: %v", err)
			}

			// Verify reconstruction matches original
			if len(reconstructed) != len(encodedSecret) {
				t.Errorf("Reconstructed length mismatch: expected %d, got %d", len(encodedSecret), len(reconstructed))
			}

			for i := range encodedSecret {
				if reconstructed[i] != encodedSecret[i] {
					t.Errorf("Byte %d mismatch: expected %d, got %d", i, encodedSecret[i], reconstructed[i])
				}
			}
		})
	}
}

// TestShamirSecretSharingInsufficientShares tests that reconstruction fails with insufficient shares
func TestShamirSecretSharingInsufficientShares(t *testing.T) {
	secret, err := mpc.EncodeFieldElementsFromBytes([]byte{100, 150, 200})
	if err != nil {
		t.Fatalf("Failed to encode secret: %v", err)
	}
	numShares := 5

	shares, err := mpc.GenerateShamirShares(secret, numShares)
	if err != nil {
		t.Fatalf("Failed to generate shares: %v", err)
	}

	// Try to reconstruct with fewer shares (should fail)
	incompleteShares := shares[:numShares-1]
	_, err = mpc.ReconstructShamirSecret(incompleteShares)
	if err == nil {
		t.Error("Reconstruction with insufficient shares should fail")
	}
}
