package unit_test

import (
	"testing"
	"time"

	"tsig/internal/protocol/coordinator"
)

// TestDuplicateDetection tests duplicate pseudonym detection in sessions
func TestDuplicateDetection(t *testing.T) {
	sessionID := []byte("test_duplicate_session")
	session, err := coordinator.NewSession(sessionID, 1, 10, "test_function", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	var pid1 [48]byte
	copy(pid1[:], []byte("pseudonym_1"))

	var pid2 [48]byte
	copy(pid2[:], []byte("pseudonym_2"))

	var pid3 [48]byte
	copy(pid3[:], []byte("pseudonym_3"))

	// Add first participant
	participant1 := &coordinator.Participant{
		PseudonymBytes: pid1,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}
	err = session.AddParticipant(pid1, participant1)
	if err != nil {
		t.Fatalf("Failed to add first participant: %v", err)
	}

	if session.GetParticipantCount() != 1 {
		t.Errorf("Expected count 1, got %d", session.GetParticipantCount())
	}

	// Verify HasParticipant works
	if !session.HasParticipant(pid1) {
		t.Error("Session should have pid1")
	}

	// Add second participant
	participant2 := &coordinator.Participant{
		PseudonymBytes: pid2,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}
	err = session.AddParticipant(pid2, participant2)
	if err != nil {
		t.Fatalf("Failed to add second participant: %v", err)
	}

	if session.GetParticipantCount() != 2 {
		t.Errorf("Expected count 2, got %d", session.GetParticipantCount())
	}

	if !session.HasParticipant(pid2) {
		t.Error("Session should have pid2")
	}

	// Try to add duplicate - should fail
	err = session.AddParticipant(pid1, participant1)
	if err == nil {
		t.Error("Should reject duplicate pseudonym")
	}
	if err != nil && err.Error() != "duplicate pseudonym" {
		t.Errorf("Expected 'duplicate pseudonym' error, got: %v", err)
	}

	// Count should still be 2
	if session.GetParticipantCount() != 2 {
		t.Errorf("Expected count 2 after duplicate attempt, got %d", session.GetParticipantCount())
	}

	// Verify HasParticipant still works correctly
	if !session.HasParticipant(pid1) {
		t.Error("Session should still have pid1")
	}
	if !session.HasParticipant(pid2) {
		t.Error("Session should still have pid2")
	}
	if session.HasParticipant(pid3) {
		t.Error("Session should not have pid3")
	}

	// Add third participant (different pseudonym) - should succeed
	participant3 := &coordinator.Participant{
		PseudonymBytes: pid3,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}
	err = session.AddParticipant(pid3, participant3)
	if err != nil {
		t.Fatalf("Failed to add third participant: %v", err)
	}

	if session.GetParticipantCount() != 3 {
		t.Errorf("Expected count 3, got %d", session.GetParticipantCount())
	}

	// Try to add duplicate of second participant
	err = session.AddParticipant(pid2, participant2)
	if err == nil {
		t.Error("Should reject duplicate pseudonym (pid2)")
	}
}

// TestDuplicateDetectionWithGetParticipant tests GetParticipant retrieval
func TestDuplicateDetectionWithGetParticipant(t *testing.T) {
	sessionID := []byte("test_get_participant_session")
	session, err := coordinator.NewSession(sessionID, 1, 5, "test_function", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	var pid1 [48]byte
	copy(pid1[:], []byte("participant_1"))

	participant1 := &coordinator.Participant{
		PseudonymBytes: pid1,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}

	// Add participant
	err = session.AddParticipant(pid1, participant1)
	if err != nil {
		t.Fatalf("Failed to add participant: %v", err)
	}

	// Retrieve participant
	retrieved, exists := session.GetParticipant(pid1)
	if !exists {
		t.Error("Participant should exist")
	}
	if retrieved == nil {
		t.Error("Retrieved participant should not be nil")
	}
	if retrieved.PseudonymBytes != pid1 {
		t.Error("Retrieved participant should have correct pseudonym")
	}

	// Try to retrieve non-existent participant
	var pid2 [48]byte
	copy(pid2[:], []byte("participant_2"))
	_, exists = session.GetParticipant(pid2)
	if exists {
		t.Error("Non-existent participant should not be found")
	}
}

