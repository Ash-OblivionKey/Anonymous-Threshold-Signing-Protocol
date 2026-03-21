package coordinator

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/zkproof"
)

// ============================================================================
// ADMISSION VERIFICATION
// ============================================================================

// VerifyAdmissionRequest verifies an admission request and determines if participant should be admitted.
// Algorithm order matches docs/architecture.md §3.1: session ID, cheap duplicate/session checks, then ZK proofs.
func VerifyAdmissionRequest(req *AdmissionRequest, session *Session, issuerKeyPair *classical.PSKeyPair) (*AdmissionResponse, error) {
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

	// Step 5: Verify ZK proofs
	if err := verifyZKProofs(req, issuerKeyPair); err != nil {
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

	// Step 7: Verify non-revocation if revocation list is populated
	if err := verifyNonRevocation(req.ZKProof, session.RevocationList); err != nil {
		return &AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}, nil
	}

	// Step 8: All checks passed - admit participant
	return admitParticipant(session, req)
}

// verifySessionIDMatches checks if two session IDs match using a constant-time
// comparison to prevent timing side-channels.
func verifySessionIDMatches(reqSessionID, sessionSessionID []byte) bool {
	return subtle.ConstantTimeCompare(reqSessionID, sessionSessionID) == 1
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

// verifyZKProofs verifies all ZK proofs in the admission request
func verifyZKProofs(req *AdmissionRequest, issuerKeyPair *classical.PSKeyPair) error {
	// Check for nil ZKProof before type assertion to prevent nil pointer dereference
	if req.ZKProof == nil {
		return errors.New("ZK proof is nil")
	}

	zkProof, ok := req.ZKProof.(*zkproof.ZKProof)
	if !ok {
		return errors.New("invalid ZK proof type")
	}

	// Additional nil check after type assertion (defensive programming)
	if zkProof == nil {
		return errors.New("ZK proof is nil after type assertion")
	}

	// Verify π_cred (credential possession)
	validCred, err := zkproof.VerifyCredProof(&zkProof.CredProof, req.Pseudonym, issuerKeyPair, req.SessionID, req.Attributes, req.ExpiryTime)
	if err != nil || !validCred {
		return errors.New("credential proof verification failed")
	}

	// Ensure key commitment is consistent across proofs
	if zkProof.CredProof.KeyCommitment == nil || zkProof.DerivProof.KeyCommitment == nil || zkProof.UniqueProof.KeyCommitment == nil {
		return errors.New("missing key commitment in proof bundle")
	}
	credKeyBytes, err := classical.G1ToBytes(zkProof.CredProof.KeyCommitment)
	if err != nil {
		return errors.New("invalid key commitment in credential proof")
	}
	derivKeyBytes, err := classical.G1ToBytes(zkProof.DerivProof.KeyCommitment)
	if err != nil {
		return errors.New("invalid key commitment in derivation proof")
	}
	uniqueKeyBytes, err := classical.G1ToBytes(zkProof.UniqueProof.KeyCommitment)
	if err != nil {
		return errors.New("invalid key commitment in uniqueness proof")
	}
	if subtle.ConstantTimeCompare(credKeyBytes, derivKeyBytes) != 1 ||
		subtle.ConstantTimeCompare(credKeyBytes, uniqueKeyBytes) != 1 {
		return errors.New("key commitment mismatch across proofs")
	}

	// Verify π_deriv (correct derivation)
	validDeriv, err := zkproof.VerifyDerivProof(&zkProof.DerivProof, req.Pseudonym, req.SessionID)
	if err != nil || !validDeriv {
		return errors.New("derivation proof verification failed")
	}

	// Verify π_unique (uniqueness)
	validUnique, err := zkproof.VerifyUniqueProof(&zkProof.UniqueProof, req.Pseudonym, req.SessionID)
	if err != nil || !validUnique {
		return errors.New("uniqueness proof verification failed")
	}

	return nil
}

func validateAdmissionClaims(session *Session, attributes []byte, expiryTime int64) error {
	if expiryTime > 0 && time.Now().Unix() > expiryTime {
		return errors.New("credential has expired")
	}
	if len(session.RequiredAttributes) > 0 && !bytes.Equal(attributes, session.RequiredAttributes) {
		return errors.New("credential attributes not authorized for this session")
	}
	return nil
}

// verifyNonRevocation verifies the non-revocation proof if a revocation list is provided.
func verifyNonRevocation(zkProofValue interface{}, revocationList *credential.RevocationList) error {
	if revocationList == nil || revocationList.Size() == 0 {
		return nil
	}

	if zkProofValue == nil {
		return errors.New("missing non-revocation proof")
	}
	zkProof, ok := zkProofValue.(*zkproof.ZKProof)
	if !ok || zkProof == nil {
		return errors.New("invalid ZK proof type for non-revocation")
	}
	if zkProof.NonRevProof == nil {
		return errors.New("missing non-revocation proof")
	}

	valid, err := zkproof.VerifyNonRevProof(zkProof.NonRevProof, zkProof.CredProof.KeyCommitment, revocationList)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("non-revocation proof verification failed")
	}
	return nil
}

// admitParticipant adds the participant to the session and returns the admission response
func admitParticipant(session *Session, req *AdmissionRequest) (*AdmissionResponse, error) {
	// Create participant record
	participant := &Participant{
		Pseudonym:      req.Pseudonym,
		PseudonymBytes: req.PseudonymBytes,
		AdmittedAt:     time.Now(),
		ZKProof:        req.ZKProof,
		Verified:       true,
	}

	// CRITICAL: AddParticipant performs ALL checks atomically under lock to prevent race conditions.
	// Even though we did early checks above, this is the authoritative check that prevents TOCTOU races.
	// If state changed between the early check and now, AddParticipant() will reject appropriately.
	err := session.AddParticipant(req.PseudonymBytes, participant)

	// Read final state with lock for response
	session.ParticipantMutex.RLock()
	participantCountAfter := len(session.Participants)
	finalStatus := session.Status
	session.ParticipantMutex.RUnlock()

	if err != nil {
		return &AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}, nil
	}

	// Return response with final state (already captured above with lock)
	return &AdmissionResponse{
		Accepted:            true,
		Reason:              "admitted",
		SessionStatus:       finalStatus,
		CurrentParticipants: participantCountAfter,
	}, nil
}
