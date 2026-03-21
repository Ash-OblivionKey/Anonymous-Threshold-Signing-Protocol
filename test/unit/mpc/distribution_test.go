package mpc_test

import (
	"testing"

	"umpc/internal/protocol/mpc"
)

// TestCreateResultVerification tests result verification creation
func TestCreateResultVerification(t *testing.T) {
	result := []byte("test_result_12345")
	participantCount := 5
	sessionID := []byte("test_session")
	mpcFunc := mpc.MPCFunctionSum

	verification, err := mpc.CreateResultVerification(result, participantCount, sessionID, mpcFunc)
	if err != nil {
		t.Fatalf("Failed to create verification: %v", err)
	}

	if verification == nil {
		t.Fatal("Verification is nil")
	}

	if verification.ParticipantCount != participantCount {
		t.Errorf("Participant count mismatch: expected %d, got %d", participantCount, verification.ParticipantCount)
	}

	if len(verification.SessionID) != len(sessionID) {
		t.Error("Session ID length mismatch")
	}

	if verification.MPCFunction != mpcFunc {
		t.Errorf("MPC function mismatch: expected %s, got %s", mpcFunc, verification.MPCFunction)
	}

	// Verify hash is not all zeros
	allZeros := true
	for _, b := range verification.ResultHash {
		if b != 0 {
			allZeros = false
			break
		}
	}
	if allZeros {
		t.Error("Result hash is all zeros")
	}
}

// TestVerifyResult tests result verification
func TestVerifyResult(t *testing.T) {
	result := []byte("test_result")
	participantCount := 3
	sessionID := []byte("test_session")
	mpcFunc := mpc.MPCFunctionSum

	verification, err := mpc.CreateResultVerification(result, participantCount, sessionID, mpcFunc)
	if err != nil {
		t.Fatalf("Failed to create verification: %v", err)
	}

	// Verify correct result
	err = mpc.VerifyResult(result, verification)
	if err != nil {
		t.Errorf("Verification failed for correct result: %v", err)
	}

	// Verify tampered result fails
	tamperedResult := []byte("tampered_result")
	err = mpc.VerifyResult(tamperedResult, verification)
	if err == nil {
		t.Error("Verification should fail for tampered result")
	}
}

// TestVerifyResultInvalidMetadata tests verification with invalid metadata
func TestVerifyResultInvalidMetadata(t *testing.T) {
	result := []byte("test_result")
	verification := &mpc.ResultVerification{
		ResultHash:      [32]byte{},
		ParticipantCount: 1, // Invalid: less than 2
		SessionID:       []byte("test"),
		MPCFunction:     mpc.MPCFunctionSum,
	}

	// Set correct hash
	hash := [32]byte{}
	copy(hash[:], []byte("test_hash_123456789012345678901234"))
	verification.ResultHash = hash

	err := mpc.VerifyResult(result, verification)
	if err == nil {
		t.Error("Verification should fail for invalid participant count")
	}
}

// TestCreateResultMetadata tests result metadata creation
func TestCreateResultMetadata(t *testing.T) {
	sessionID := []byte("test_session")
	mpcFunc := "sum"
	participantCount := 5
	inputShareCount := 5
	resultSize := 10

	metadata := mpc.CreateResultMetadata(sessionID, mpcFunc, participantCount, inputShareCount, resultSize)

	if metadata == nil {
		t.Fatal("Metadata is nil")
	}

	if len(metadata.SessionID) != len(sessionID) {
		t.Error("Session ID length mismatch")
	}

	if metadata.MPCFunction != mpcFunc {
		t.Errorf("MPC function mismatch: expected %s, got %s", mpcFunc, metadata.MPCFunction)
	}

	if metadata.ParticipantCount != participantCount {
		t.Errorf("Participant count mismatch: expected %d, got %d", participantCount, metadata.ParticipantCount)
	}

	if metadata.InputShareCount != inputShareCount {
		t.Errorf("Input share count mismatch: expected %d, got %d", inputShareCount, metadata.InputShareCount)
	}

	if metadata.ResultSize != resultSize {
		t.Errorf("Result size mismatch: expected %d, got %d", resultSize, metadata.ResultSize)
	}
}

// TestValidateResultMetadata tests metadata validation
func TestValidateResultMetadata(t *testing.T) {
	// Valid metadata
	validMetadata := mpc.CreateResultMetadata(
		[]byte("test_session"),
		"sum",
		5,
		5,
		10,
	)

	err := mpc.ValidateResultMetadata(validMetadata)
	if err != nil {
		t.Errorf("Valid metadata failed validation: %v", err)
	}

	// Invalid: nil metadata
	err = mpc.ValidateResultMetadata(nil)
	if err == nil {
		t.Error("Nil metadata should fail validation")
	}

	// Invalid: empty session ID
	invalidMetadata := mpc.CreateResultMetadata(
		[]byte{}, // Empty session ID
		"sum",
		5,
		5,
		10,
	)
	err = mpc.ValidateResultMetadata(invalidMetadata)
	if err == nil {
		t.Error("Metadata with empty session ID should fail validation")
	}

	// Invalid: participant count < 2
	invalidMetadata2 := mpc.CreateResultMetadata(
		[]byte("test_session"),
		"sum",
		1, // Invalid: less than 2
		1,
		10,
	)
	err = mpc.ValidateResultMetadata(invalidMetadata2)
	if err == nil {
		t.Error("Metadata with participant count < 2 should fail validation")
	}

	// Invalid: input share count < participant count
	invalidMetadata3 := mpc.CreateResultMetadata(
		[]byte("test_session"),
		"sum",
		5,
		3, // Invalid: less than participant count
		10,
	)
	err = mpc.ValidateResultMetadata(invalidMetadata3)
	if err == nil {
		t.Error("Metadata with input share count < participant count should fail validation")
	}
}

