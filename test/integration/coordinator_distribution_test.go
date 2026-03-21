package integration_test

import (
	"testing"

	"umpc/internal/protocol/coordinator"
	"umpc/internal/protocol/messages"
)

// TestDistributeResult tests result distribution
func TestDistributeResult(t *testing.T) {
	// Create a session
	sessionID := []byte("test_session_distribution")
	session, err := coordinator.NewSession(sessionID, 2, 5, "sum", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	// Create a valid result
	result := &messages.ResultDistribution{
		SessionID:        sessionID,
		Result:           []byte("test_result"),
		Success:          true,
		ParticipantCount: 0, // No participants yet
		MPCFunction:      "sum",
	}

	// Should fail because no participants (less than minimum)
	_, err = coordinator.DistributeResult(result, session)
	if err == nil {
		t.Error("Distribution should fail with no participants (below minimum)")
	}

	// Add 2 participants (meets minimum of 2)
	participant1 := &coordinator.Participant{
		PseudonymBytes: [48]byte{1, 2, 3},
	}
	participant2 := &coordinator.Participant{
		PseudonymBytes: [48]byte{4, 5, 6},
	}
	session.AddParticipant([48]byte{1, 2, 3}, participant1)
	session.AddParticipant([48]byte{4, 5, 6}, participant2)

	// Update result with correct participant count
	result.ParticipantCount = 2

	// Should succeed now
	distResult, err := coordinator.DistributeResult(result, session)
	if err != nil {
		t.Errorf("Distribution should succeed: %v", err)
	}

	if distResult == nil {
		t.Fatal("Distribution result should not be nil")
	}

	if distResult.TotalRecipients != 2 {
		t.Errorf("Expected 2 recipients, got %d", distResult.TotalRecipients)
	}

	if distResult.DeliveredCount != 2 {
		t.Errorf("Expected 2 delivered, got %d", distResult.DeliveredCount)
	}
}

// TestDistributeResultValidation tests result distribution validation
func TestDistributeResultValidation(t *testing.T) {
	sessionID := []byte("test_session")
	session, _ := coordinator.NewSession(sessionID, 2, 5, "sum", 0)

	// Test nil result
	_, err := coordinator.DistributeResult(nil, session)
	if err == nil {
		t.Error("Distribution should fail for nil result")
	}

	// Test nil session
	result := &messages.ResultDistribution{
		SessionID: sessionID,
		Result:    []byte("test"),
		Success:   true,
	}
	_, err = coordinator.DistributeResult(result, nil)
	if err == nil {
		t.Error("Distribution should fail for nil session")
	}

	// Test session ID mismatch
	wrongSessionID := []byte("wrong_session")
	result.SessionID = wrongSessionID
	_, err = coordinator.DistributeResult(result, session)
	if err == nil {
		t.Error("Distribution should fail for session ID mismatch")
	}

	// Test failed result
	result.SessionID = sessionID
	result.Success = false
	result.Error = "test error"
	_, err = coordinator.DistributeResult(result, session)
	if err == nil {
		t.Error("Distribution should fail for unsuccessful result")
	}

	// Test empty result
	result.Success = true
	result.Result = []byte{}
	_, err = coordinator.DistributeResult(result, session)
	if err == nil {
		t.Error("Distribution should fail for empty result")
	}
}

// TestGetResultRecipients tests getting result recipients
func TestGetResultRecipients(t *testing.T) {
	sessionID := []byte("test_session")
	session, err := coordinator.NewSession(sessionID, 2, 5, "sum", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	// Initially no participants
	recipients, err := coordinator.GetResultRecipients(session)
	if err != nil {
		t.Fatalf("Failed to get recipients: %v", err)
	}

	if len(recipients) != 0 {
		t.Errorf("Expected 0 recipients, got %d", len(recipients))
	}

	// Add participants
	participant1 := &coordinator.Participant{
		PseudonymBytes: [48]byte{1},
	}
	participant2 := &coordinator.Participant{
		PseudonymBytes: [48]byte{2},
	}

	session.AddParticipant([48]byte{1}, participant1)
	session.AddParticipant([48]byte{2}, participant2)

	recipients, err = coordinator.GetResultRecipients(session)
	if err != nil {
		t.Fatalf("Failed to get recipients: %v", err)
	}

	if len(recipients) != 2 {
		t.Errorf("Expected 2 recipients, got %d", len(recipients))
	}

	// Verify recipients have correct structure (classical mode)
	for i, recipient := range recipients {
		if recipient.CryptographicMode != messages.CryptographicModeClassical {
			t.Errorf("Recipient %d: Expected classical mode, got %v", i, recipient.CryptographicMode)
		}
		if recipient.PseudonymBytes == [48]byte{} {
			t.Errorf("Recipient %d: PseudonymBytes should not be empty", i)
		}
	}
}

// TestDistributionResultValidation tests distribution result validation
func TestDistributionResultValidation(t *testing.T) {
	distResult := &coordinator.DistributionResult{
		SessionID:       []byte("test_session"),
		TotalRecipients: 3,
		DeliveredCount:  2,
		FailedCount:     1,
		PendingCount:    0,
		Records: []coordinator.DistributionRecord{
			{
				PseudonymBytes:     [48]byte{1},
				CryptographicMode:   messages.CryptographicModeClassical,
				Status:              coordinator.DistributionStatusDelivered,
			},
			{
				PseudonymBytes:     [48]byte{2},
				CryptographicMode:   messages.CryptographicModeClassical,
				Status:              coordinator.DistributionStatusDelivered,
			},
			{
				PseudonymBytes:     [48]byte{3},
				CryptographicMode:   messages.CryptographicModeClassical,
				Status:              coordinator.DistributionStatusFailed,
			},
		},
	}

	err := coordinator.ValidateDistributionResult(distResult)
	if err != nil {
		t.Errorf("Valid distribution result should pass validation: %v", err)
	}

	// Test invalid distribution result
	invalidResult := &coordinator.DistributionResult{
		SessionID:       []byte("test"),
		TotalRecipients: 3,
		DeliveredCount:  2,
		FailedCount:     1,
		PendingCount:    1, // Wrong: should be 0
		Records:         []coordinator.DistributionRecord{},
	}

	err = coordinator.ValidateDistributionResult(invalidResult)
	if err == nil {
		t.Error("Invalid distribution result should fail validation")
	}
}

// TestRetryFailedDistributions tests retry mechanism
func TestRetryFailedDistributions(t *testing.T) {
	sessionID := []byte("test_session")
	session, _ := coordinator.NewSession(sessionID, 2, 5, "sum", 0)

	// Add participants
	participant1 := &coordinator.Participant{PseudonymBytes: [48]byte{1}}
	participant2 := &coordinator.Participant{PseudonymBytes: [48]byte{2}}
	session.AddParticipant([48]byte{1}, participant1)
	session.AddParticipant([48]byte{2}, participant2)

	result := &messages.ResultDistribution{
		SessionID:        sessionID,
		Result:           []byte("test_result"),
		Success:          true,
		ParticipantCount: 2,
		MPCFunction:      "sum",
	}

	distResult, err := coordinator.DistributeResult(result, session)
	if err != nil {
		t.Fatalf("Distribution should succeed: %v", err)
	}

	// Test retry (should not change anything since all succeeded)
	retryResult, err := coordinator.RetryFailedDistributions(result, distResult, 3)
	if err != nil {
		t.Errorf("Retry should not fail: %v", err)
	}

	if retryResult.DeliveredCount != distResult.DeliveredCount {
		t.Errorf("Retry should not change delivered count: expected %d, got %d",
			distResult.DeliveredCount, retryResult.DeliveredCount)
	}
}

// TestGetDistributionErrors tests error retrieval
func TestGetDistributionErrors(t *testing.T) {
	distResult := &coordinator.DistributionResult{
		SessionID:       []byte("test"),
		TotalRecipients: 2,
		DeliveredCount:  1,
		FailedCount:     1,
		Records: []coordinator.DistributionRecord{
			{
				PseudonymBytes:     [48]byte{1},
				CryptographicMode:   messages.CryptographicModeClassical,
				Status:              coordinator.DistributionStatusDelivered,
			},
			{
				PseudonymBytes:     [48]byte{2},
				CryptographicMode:   messages.CryptographicModeClassical,
				Status:              coordinator.DistributionStatusFailed,
				Error:               "test error",
			},
		},
	}

	errors := coordinator.GetDistributionErrors(distResult)
	if len(errors) != 1 {
		t.Errorf("Expected 1 error, got %d", len(errors))
	}
}

// TestHasDistributionFailures tests failure detection
func TestHasDistributionFailures(t *testing.T) {
	distResult := &coordinator.DistributionResult{
		SessionID:       []byte("test"),
		TotalRecipients: 2,
		DeliveredCount:  2,
		FailedCount:     0,
	}

	if coordinator.HasDistributionFailures(distResult) {
		t.Error("Should not have failures")
	}

	distResult.FailedCount = 1
	if !coordinator.HasDistributionFailures(distResult) {
		t.Error("Should have failures")
	}
}
