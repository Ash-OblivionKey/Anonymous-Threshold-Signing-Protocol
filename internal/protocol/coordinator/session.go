// Package coordinator provides the coordinator logic for managing MPC sessions,
// participant admission, and protocol flow orchestration.
// The coordinator verifies ZK proofs, manages sessions, and executes MPC computations.
package coordinator

import (
	"errors"
	"time"

	"umpc/internal/identity/credential"
)

// ============================================================================
// SESSION MANAGEMENT
// ============================================================================

// NewSession creates a new MPC session with the specified parameters.
// Returns an error if the session ID is empty or if minParticipants > maxParticipants.
// deadline is a Unix timestamp (0 means no deadline).
func NewSession(sessionID []byte, minParticipants, maxParticipants int, mpcFunction string, deadline int64) (*Session, error) {
	if len(sessionID) == 0 {
		return nil, errors.New("session ID cannot be empty")
	}
	if minParticipants < 1 {
		return nil, errors.New("minimum participants must be at least 1 (for MPC, at least 2 participants are required)")
	}
	if maxParticipants < minParticipants {
		return nil, errors.New("maximum participants must be at least minimum participants")
	}
	if deadline < 0 {
		return nil, errors.New("deadline must be non-negative (0 means no deadline)")
	}

	session := &Session{
		SessionID:       sessionID,
		Status:          SessionStatusOpen,
		MinParticipants: minParticipants,
		MaxParticipants: maxParticipants,
		Participants:    make(map[string]*Participant),
		CreatedAt:       time.Now(),
		Deadline:        deadline,
		MPCFunction:     mpcFunction,
		RevocationList:  credential.NewRevocationList(),
	}

	return session, nil
}

// IsExpired checks if the session has passed its deadline
// Returns true if deadline > 0 and current time >= deadline
func (s *Session) IsExpired() bool {
	if s.Deadline == 0 {
		return false // No deadline set
	}
	return time.Now().Unix() >= s.Deadline
}

// GetParticipantCount returns the current number of participants in the session.
// This operation is thread-safe.
func (s *Session) GetParticipantCount() int {
	s.ParticipantMutex.RLock()
	defer s.ParticipantMutex.RUnlock()
	return len(s.Participants)
}

// IsFull returns whether the session has reached the maximum number of participants.
// Returns true if GetParticipantCount() >= MaxParticipants.
func (s *Session) IsFull() bool {
	return s.GetParticipantCount() >= s.MaxParticipants
}

// HasMinimumParticipants returns whether the session has reached the minimum number of participants.
// Returns true if GetParticipantCount() >= MinParticipants.
func (s *Session) HasMinimumParticipants() bool {
	return s.GetParticipantCount() >= s.MinParticipants
}

// UpdateStatus updates the session status based on current participant count
// Must be called while holding ParticipantMutex lock
func (s *Session) UpdateStatus() {
	count := len(s.Participants) // Use len directly since we're already locked

	switch s.Status {
	case SessionStatusOpen:
		if count >= s.MinParticipants {
			s.Status = SessionStatusReady
			now := time.Now()
			s.StartedAt = &now
		}
	case SessionStatusReady:
		if count >= s.MaxParticipants {
			s.Status = SessionStatusRunning
		}
	}
}

// AddParticipant adds a participant to the session
// This function performs all checks atomically under lock to prevent race conditions
func (s *Session) AddParticipant(pseudonymBytes [48]byte, participant *Participant) error {
	s.ParticipantMutex.Lock()
	defer s.ParticipantMutex.Unlock()

	// Check if session has expired (deadline enforcement)
	if s.IsExpired() {
		s.Status = SessionStatusCancelled
		return errors.New("session deadline has passed")
	}

	// Check for duplicate pseudonym
	pseudonymKey := string(pseudonymBytes[:])
	if _, exists := s.Participants[pseudonymKey]; exists {
		return errors.New("duplicate pseudonym")
	}

	// Check if session is full
	if len(s.Participants) >= s.MaxParticipants {
		return errors.New("session is full")
	}

	// Check if session is still accepting participants
	if s.Status != SessionStatusOpen && s.Status != SessionStatusReady {
		return errors.New("session is not accepting new participants")
	}

	// Add participant
	s.Participants[pseudonymKey] = participant

	// Update status
	s.UpdateStatus()

	return nil
}

// AddParticipantByKey adds a participant to the session using a string key
// This function performs all checks atomically under lock to prevent race conditions
func (s *Session) AddParticipantByKey(pseudonymKey string, participant *Participant) error {
	s.ParticipantMutex.Lock()
	defer s.ParticipantMutex.Unlock()

	// Check if session has expired (deadline enforcement)
	if s.IsExpired() {
		s.Status = SessionStatusCancelled
		return errors.New("session deadline has passed")
	}

	// Check for duplicate pseudonym
	if _, exists := s.Participants[pseudonymKey]; exists {
		return errors.New("duplicate pseudonym")
	}

	// Check if session is full
	if len(s.Participants) >= s.MaxParticipants {
		return errors.New("session is full")
	}

	// Check if session is still accepting participants
	if s.Status != SessionStatusOpen && s.Status != SessionStatusReady {
		return errors.New("session is not accepting new participants")
	}

	// Add participant
	s.Participants[pseudonymKey] = participant

	// Update status
	s.UpdateStatus()

	return nil
}

// HasParticipant checks if a pseudonym is already in the session
func (s *Session) HasParticipant(pseudonymBytes [48]byte) bool {
	s.ParticipantMutex.RLock()
	defer s.ParticipantMutex.RUnlock()

	pseudonymKey := string(pseudonymBytes[:])
	_, exists := s.Participants[pseudonymKey]
	return exists
}

// GetParticipant retrieves a participant by pseudonym
func (s *Session) GetParticipant(pseudonymBytes [48]byte) (*Participant, bool) {
	s.ParticipantMutex.RLock()
	defer s.ParticipantMutex.RUnlock()

	pseudonymKey := string(pseudonymBytes[:])
	participant, exists := s.Participants[pseudonymKey]
	return participant, exists
}

// Cancel cancels the session
func (s *Session) Cancel() {
	s.ParticipantMutex.Lock()
	defer s.ParticipantMutex.Unlock()
	s.Status = SessionStatusCancelled
}

// Complete marks the session as completed
func (s *Session) Complete() {
	s.ParticipantMutex.Lock()
	defer s.ParticipantMutex.Unlock()
	s.Status = SessionStatusCompleted
}
