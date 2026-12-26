// Package coordinator provides the coordinator logic for managing MPC sessions,
// participant admission, and protocol flow orchestration.
// The coordinator verifies ZK proofs, manages sessions, and executes MPC computations.
package coordinator

import (
	"errors"
	"time"

	"tsig/internal/identity/credential"
	"tsig/internal/protocol/messages"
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
		RelayQueues:     make(map[string][]messages.MPCRelayMessage),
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

// UpdateStatus updates the session status based on current participant count.
// Must be called while holding ParticipantMutex lock.
//
// SessionStatusRunning is intentionally not set here.  In the FROST flow the
// status transitions directly Open → Ready → FROSTKeyDist (via PrepareFROSTKeys).
// The Running state is vestigial from the removed centralized MPC engine and
// must not be entered during the FROST signing flow.
func (s *Session) UpdateStatus() {
	count := len(s.Participants) // Use len directly since we're already locked

	switch s.Status {
	case SessionStatusOpen:
		if count >= s.MinParticipants {
			s.Status = SessionStatusReady
			now := time.Now()
			s.StartedAt = &now
		}
	}
}

// AddParticipant adds a participant to the session
// This function performs all checks atomically under lock to prevent race conditions
func (s *Session) AddParticipant(pseudonymBytes [48]byte, participant *Participant) error {
	return s.addParticipant(string(pseudonymBytes[:]), participant)
}

// AddParticipantByKey adds a participant to the session using a string key
// This function performs all checks atomically under lock to prevent race conditions
func (s *Session) AddParticipantByKey(pseudonymKey string, participant *Participant) error {
	return s.addParticipant(pseudonymKey, participant)
}

func (s *Session) addParticipant(pseudonymKey string, participant *Participant) error {
	s.ParticipantMutex.Lock()
	defer s.ParticipantMutex.Unlock()

	if s.IsExpired() {
		s.Status = SessionStatusCancelled
		return errors.New("session deadline has passed")
	}

	if _, exists := s.Participants[pseudonymKey]; exists {
		return errors.New("duplicate pseudonym")
	}

	if len(s.Participants) >= s.MaxParticipants {
		return errors.New("session is full")
	}

	if s.Status != SessionStatusOpen && s.Status != SessionStatusReady {
		return errors.New("session is not accepting new participants")
	}

	s.Participants[pseudonymKey] = participant
	s.UpdateStatus()

	return nil
}

// RemoveParticipant removes an admitted participant by pseudonym bytes.
// Used to roll back admission when post-admission setup (e.g. MPC engine) fails.
func (s *Session) RemoveParticipant(pseudonymBytes [48]byte) {
	s.ParticipantMutex.Lock()
	defer s.ParticipantMutex.Unlock()

	key := string(pseudonymBytes[:])
	if _, ok := s.Participants[key]; !ok {
		return
	}
	delete(s.Participants, key)

	count := len(s.Participants)

	s.ResultMutex.RLock()
	signingDone := s.LastResult != nil && s.LastResult.Success
	s.ResultMutex.RUnlock()
	if signingDone {
		s.Status = SessionStatusCompleted
		return
	}

	// Status is protected by ParticipantMutex (already held); FROSTMu is not needed here.
	inDistributedFROST := s.Status == SessionStatusFROSTKeyDist ||
		s.Status == SessionStatusFROSTRound1 || s.Status == SessionStatusFROSTRound2
	if inDistributedFROST {
		// Removing a participant during FROST rounds aborts signing — mark Cancelled, not Completed.
		s.Status = SessionStatusCancelled
		return
	}

	switch s.Status {
	case SessionStatusReady:
		if count < s.MinParticipants {
			s.Status = SessionStatusOpen
			s.StartedAt = nil
		}
	}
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
