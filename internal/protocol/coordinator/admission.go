package coordinator

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"tsig/internal/identity/credential"
	"tsig/internal/identity/zkproof"
)

// ============================================================================
// ADMISSION VERIFICATION
// ============================================================================

// VerifyAdmissionRequest verifies an admission request and determines if participant should be admitted.
// Algorithm order matches docs/architecture.md §3.1: session ID, cheap duplicate/session checks, then ZK proofs.
func VerifyAdmissionRequest(req *AdmissionRequest, session *Session, issuerKeyPair interface{}) (*AdmissionResponse, error) {
	if req == nil || session == nil {
		return nil, errors.New("request and session cannot be nil")
	}

	// Step 1: Verify session ID matches
	if !verifySessionIDMatches(req.SessionID, session.SessionID) {
		return &AdmissionResponse{
			Accepted: false,
			Reason:   "session ID mismatch",
		}, nil
	}

	// Step 2-4: Early validation check (optimization to fail fast before expensive ZK verification)
	// NOTE: This is an optimization check. The REAL atomic check happens in AddParticipant() below.
	// This early check allows us to reject invalid requests before expensive ZK proof verification,
	// but AddParticipant() will re-check all conditions atomically under lock to prevent race conditions.
	earlyCheck := performEarlyValidationCheck(session, req.PseudonymBytes)
	if earlyCheck != nil {
		return earlyCheck, nil
	}

	// Step 5: Verify ZK proofs (includes non-revocation when the list is non-empty)
	if err := verifyZKProofs(req, issuerKeyPair, session); err != nil {
		return &AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}, nil
	}

	// Step 6: Enforce expiry/authorization constraints
	if err := validateAdmissionClaims(session, req.Attributes, req.ExpiryTime); err != nil {
		return &AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}, nil
	}

	// Step 7: All checks passed - admit participant
	return admitParticipant(session, req)
}

// sessionIDEqual reports whether two session IDs are equal using a constant-time
// comparison that does not leak length information via short-circuit.
// Both slices are hashed to a fixed 32-byte SHA-256 digest before the byte-level
// comparison, so timing is independent of input lengths.
// Returns false if either argument is empty.
func sessionIDEqual(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	ha := sha256.Sum256(a)
	hb := sha256.Sum256(b)
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// verifySessionIDMatches checks if two session IDs match using sessionIDEqual.
func verifySessionIDMatches(reqSessionID, sessionSessionID []byte) bool {
	return sessionIDEqual(reqSessionID, sessionSessionID)
}

// performEarlyValidationCheck performs early validation to fail fast before expensive ZK verification
func performEarlyValidationCheck(session *Session, pseudonymBytes [48]byte) *AdmissionResponse {
	session.ParticipantMutex.RLock()
	sessionStatus := session.Status
	participantCount := len(session.Participants)
	maxParticipants := session.MaxParticipants
	deadline := session.Deadline
	pseudonymKey := string(pseudonymBytes[:])
	hasParticipant := false
	if _, exists := session.Participants[pseudonymKey]; exists {
		hasParticipant = true
	}
	session.ParticipantMutex.RUnlock()

	// Check if session has expired (deadline enforcement)
	if deadline > 0 && time.Now().Unix() >= deadline {
		return &AdmissionResponse{
			Accepted:            false,
			Reason:              "session deadline has passed",
			SessionStatus:       SessionStatusCancelled,
			CurrentParticipants: participantCount,
		}
	}

	// Early rejection checks (optimization - real check happens in AddParticipant())
	if sessionStatus != SessionStatusOpen && sessionStatus != SessionStatusReady {
		return &AdmissionResponse{
			Accepted:            false,
			Reason:              "session is not accepting new participants",
			SessionStatus:       sessionStatus,
			CurrentParticipants: participantCount,
		}
	}

	if participantCount >= maxParticipants {
		return &AdmissionResponse{
			Accepted:            false,
			Reason:              "session is full",
			SessionStatus:       sessionStatus,
			CurrentParticipants: participantCount,
		}
	}

	if hasParticipant {
		return &AdmissionResponse{
			Accepted:            false,
			Reason:              "duplicate pseudonym",
			SessionStatus:       sessionStatus,
			CurrentParticipants: participantCount,
		}
	}

	return nil // All early checks passed
}

// verifyZKProofs verifies the full proof bundle via zkproof.VerifyZKProof.
func verifyZKProofs(req *AdmissionRequest, issuerKeyPair interface{}, session *Session) error {
	if req.ZKProof == nil {
		return errors.New("ZK proof is nil")
	}

	zkProof, ok := req.ZKProof.(*zkproof.ZKProof)
	if !ok {
		return errors.New("invalid ZK proof type")
	}
	if zkProof == nil {
		return errors.New("ZK proof is nil after type assertion")
	}

	okVerify, err := zkproof.VerifyZKProof(zkProof, req.Pseudonym, issuerKeyPair, session.RevocationList, req.SessionID, req.Attributes, req.ExpiryTime)
	if err != nil {
		return err
	}
	if !okVerify {
		return errors.New("ZK proof verification failed")
	}
	return nil
}

func validateAdmissionClaims(session *Session, attributes []byte, expiryTime int64) error {
	if expiryTime > 0 && time.Now().Unix() > expiryTime {
		return errors.New("credential has expired")
	}
	if len(session.RequiredAttributes) > 0 {
		// Strip the 36-byte policy prefix (KeyShareIndex + SigningGroupID) added by
		// EncodePolicyAttrs before comparing to RequiredAttributes, which stores bare
		// application attributes. If the prefix is absent (legacy credential), fall
		// back to the raw bytes so the comparison still works.
		_, _, appAttrs, ok := credential.DecodePolicyAttrs(attributes)
		if !ok {
			appAttrs = attributes
		}
		if !bytes.Equal(appAttrs, session.RequiredAttributes) {
			return errors.New("credential attributes not authorized for this session")
		}
	}
	return nil
}

// admitParticipant adds the participant to the session and returns the admission response
func admitParticipant(session *Session, req *AdmissionRequest) (*AdmissionResponse, error) {
	// Extract KeyShareIndex and SigningGroupID from policy-prefixed attributes
	// (zero values for legacy credentials that lack the 36-byte prefix).
	var signingGroupID [32]byte
	var keyShareIndex uint32
	if idx, gid, _, ok := credential.DecodePolicyAttrs(req.Attributes); ok {
		keyShareIndex = idx
		signingGroupID = gid
	}

	// Create participant record
	participant := &Participant{
		Pseudonym:       req.Pseudonym,
		PseudonymBytes:  req.PseudonymBytes,
		AdmittedAt:      time.Now(),
		ZKProof:         req.ZKProof,
		Verified:        true,
		SigningGroupID:  signingGroupID,
		KeyShareIndex:   keyShareIndex,
	}

	// CRITICAL: AddParticipant performs ALL checks atomically under lock to prevent race conditions.
	// Even though we did early checks above, this is the authoritative check that prevents TOCTOU races.
	// If state changed between the early check and now, AddParticipant() will reject appropriately.
	err := session.AddParticipant(req.PseudonymBytes, participant)

	if err != nil {
		return &AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}, nil
	}

	session.ParticipantMutex.RLock()
	participantCountAfter := len(session.Participants)
	session.ParticipantMutex.RUnlock()

	// Threshold reached: generate FROST key material for distributed signing.
	//
	// Use >= (not ==) to avoid a TOCTOU race: if two participants arrive
	// concurrently and both complete AddParticipant in rapid succession, the
	// goroutine that reads participantCountAfter may see a value already above
	// MinParticipants, causing == to be false for both and leaving the session
	// permanently without key material.
	//
	// PrepareFROSTKeys is idempotent (returns nil immediately if Status >=
	// FROSTKeyDist), so multiple concurrent callers reaching this branch are
	// harmless — only the first one will actually run key generation.
	if participantCountAfter >= session.MinParticipants {
		if err := PrepareFROSTKeys(session, session.MinParticipants); err != nil {
			session.RemoveParticipant(req.PseudonymBytes)
			return &AdmissionResponse{
				Accepted: false,
				Reason:   err.Error(),
			}, nil
		}
	}

	session.ParticipantMutex.RLock()
	finalStatus := session.Status
	participantCountAfter = len(session.Participants)
	session.ParticipantMutex.RUnlock()

	return &AdmissionResponse{
		Accepted:            true,
		Reason:              "admitted",
		SessionStatus:       finalStatus,
		CurrentParticipants: participantCountAfter,
	}, nil
}
