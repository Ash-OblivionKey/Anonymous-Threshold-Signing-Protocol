package unit_test

import (
	"testing"
	"time"

	"umpc/internal/protocol/coordinator"
)

// TestNewSession tests session creation
func TestNewSession(t *testing.T) {
	sessionID := []byte("test_session_123")
	minParticipants := 3
	maxParticipants := 10

	session, err := coordinator.NewSession(sessionID, minParticipants, maxParticipants, "test_function", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	if session == nil {
		t.Fatal("Session is nil")
	}

	if session.Status != coordinator.SessionStatusOpen {
		t.Errorf("Expected status Open, got %v", session.Status)
	}

	if session.MinParticipants != minParticipants {
		t.Errorf("Expected min participants %d, got %d", minParticipants, session.MinParticipants)
	}

	if session.MaxParticipants != maxParticipants {
		t.Errorf("Expected max participants %d, got %d", maxParticipants, session.MaxParticipants)
	}

	if session.GetParticipantCount() != 0 {
		t.Errorf("Expected 0 participants, got %d", session.GetParticipantCount())
	}
}

// TestSessionAddParticipant tests adding participants
func TestSessionAddParticipant(t *testing.T) {
	sessionID := []byte("test_session_123")
	session, err := coordinator.NewSession(sessionID, 2, 5, "test_function", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	// Add first participant
	var pid1 [48]byte
	copy(pid1[:], []byte("participant_1"))
	participant1 := &coordinator.Participant{
		PseudonymBytes: pid1,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}

	err = session.AddParticipant(pid1, participant1)
	if err != nil {
		t.Fatalf("Failed to add participant: %v", err)
	}

	if session.GetParticipantCount() != 1 {
		t.Errorf("Expected 1 participant, got %d", session.GetParticipantCount())
	}

	// Add second participant
	var pid2 [48]byte
	copy(pid2[:], []byte("participant_2"))
	participant2 := &coordinator.Participant{
		PseudonymBytes: pid2,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}

	err = session.AddParticipant(pid2, participant2)
	if err != nil {
		t.Fatalf("Failed to add participant: %v", err)
	}

	if session.GetParticipantCount() != 2 {
		t.Errorf("Expected 2 participants, got %d", session.GetParticipantCount())
	}

	// Check status updated
	if !session.HasMinimumParticipants() {
		t.Error("Session should have minimum participants")
	}

	if session.Status != coordinator.SessionStatusReady {
		t.Errorf("Expected status Ready, got %v", session.Status)
	}
}

// TestSessionDuplicateDetection tests duplicate pseudonym detection
func TestSessionDuplicateDetection(t *testing.T) {
	sessionID := []byte("test_session_123")
	session, err := coordinator.NewSession(sessionID, 1, 5, "test_function", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	var pid [48]byte
	copy(pid[:], []byte("participant_1"))
	participant := &coordinator.Participant{
		PseudonymBytes: pid,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}

	// Add participant
	err = session.AddParticipant(pid, participant)
	if err != nil {
		t.Fatalf("Failed to add participant: %v", err)
	}

	// Try to add same participant again
	err = session.AddParticipant(pid, participant)
	if err == nil {
		t.Error("Expected error when adding duplicate participant")
	}

	// Check HasParticipant
	if !session.HasParticipant(pid) {
		t.Error("Session should have participant")
	}
}

// TestSessionFull tests session full detection
func TestSessionFull(t *testing.T) {
	sessionID := []byte("test_session_123")
	session, err := coordinator.NewSession(sessionID, 1, 2, "test_function", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	// Add first participant
	var pid1 [48]byte
	copy(pid1[:], []byte("participant_1"))
	participant1 := &coordinator.Participant{
		PseudonymBytes: pid1,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}
	err = session.AddParticipant(pid1, participant1)
	if err != nil {
		t.Fatalf("Failed to add participant: %v", err)
	}

	if session.IsFull() {
		t.Error("Session should not be full yet")
	}

	// Add second participant
	var pid2 [48]byte
	copy(pid2[:], []byte("participant_2"))
	participant2 := &coordinator.Participant{
		PseudonymBytes: pid2,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}
	err = session.AddParticipant(pid2, participant2)
	if err != nil {
		t.Fatalf("Failed to add participant: %v", err)
	}

	if !session.IsFull() {
		t.Error("Session should be full")
	}

	// Try to add third participant
	var pid3 [48]byte
	copy(pid3[:], []byte("participant_3"))
	participant3 := &coordinator.Participant{
		PseudonymBytes: pid3,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}
	err = session.AddParticipant(pid3, participant3)
	if err == nil {
		t.Error("Expected error when adding participant to full session")
	}
}

