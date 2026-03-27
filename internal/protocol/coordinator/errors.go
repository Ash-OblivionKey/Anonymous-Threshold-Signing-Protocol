package coordinator

import (
	"errors"
	"fmt"
)

// ============================================================================
// STANDARDIZED ERROR MESSAGES
// ============================================================================

// Standard error message formats for consistency across the codebase

// ErrNilValue returns a standardized error for nil value
func ErrNilValue(fieldName string) error {
	return fmt.Errorf("%s cannot be nil", fieldName)
}

// ErrEmptyValue returns a standardized error for empty value
func ErrEmptyValue(fieldName string) error {
	return fmt.Errorf("%s cannot be empty", fieldName)
}

// ErrInvalidValue returns a standardized error for invalid value
func ErrInvalidValue(fieldName, reason string) error {
	return fmt.Errorf("invalid %s: %s", fieldName, reason)
}

// ErrMismatch returns a standardized error for value mismatch
func ErrMismatch(fieldName, expected, actual string) error {
	return fmt.Errorf("%s mismatch: expected %s, got %s", fieldName, expected, actual)
}

// ErrTooLarge returns a standardized error for value exceeding maximum
func ErrTooLarge(fieldName string, actual, max int) error {
	return fmt.Errorf("%s too large: %d (max %d)", fieldName, actual, max)
}

// ErrTooSmall returns a standardized error for value below minimum
func ErrTooSmall(fieldName string, actual, min int) error {
	return fmt.Errorf("%s too small: %d (min %d)", fieldName, actual, min)
}

// ErrOperationFailed returns a standardized error for failed operation
func ErrOperationFailed(operation string, err error) error {
	if err != nil {
		return fmt.Errorf("failed to %s: %w", operation, err)
	}
	return fmt.Errorf("failed to %s", operation)
}

// ErrNotReady returns a standardized error for operation on not-ready state
func ErrNotReady(resource, reason string) error {
	return fmt.Errorf("%s not ready: %s", resource, reason)
}

// ErrNotFound returns a standardized error for resource not found
func ErrNotFound(resource string) error {
	return fmt.Errorf("%s not found", resource)
}

// ErrAlreadyExists returns a standardized error for resource that already exists
func ErrAlreadyExists(resource string) error {
	return fmt.Errorf("%s already exists", resource)
}

// ============================================================================
// DOMAIN-SPECIFIC ERRORS
// ============================================================================

var (
	// Session errors
	ErrSessionNotInitialized = errors.New("session not initialized")
	ErrSessionIDMismatch     = errors.New("session ID mismatch")
	ErrSessionFull           = errors.New("session is full")
	ErrSessionNotAccepting   = errors.New("session is not accepting new participants")
	ErrSessionCancelled      = errors.New("session is cancelled")

	// Participant errors
	ErrDuplicatePseudonym = errors.New("duplicate pseudonym")
	ErrParticipantNotFound = errors.New("participant not found")
	ErrParticipantNotAdmitted = errors.New("participant not admitted")

	// Cryptographic errors
	ErrInvalidZKProof            = errors.New("invalid ZK proof")
	ErrZKProofVerificationFailed = errors.New("ZK proof verification failed")

	// MPC errors
	ErrMPCEngineNotInitialized = errors.New("MPC engine not initialized")
	ErrMPCEngineNotReady       = errors.New("MPC engine not ready")
	ErrInsufficientShares      = errors.New("insufficient shares for MPC computation")

	// Distribution errors
	ErrNoRecipients      = errors.New("no recipients to distribute result to")
	ErrDistributionFailed = errors.New("distribution failed")

	// Legacy MessageTypeInputSubmission path (coordinator-side FROST) removed; use /frost/* + participate.
	ErrInputSubmissionDeprecated = errors.New("input submission removed: use signer participate and coordinator /frost/* endpoints for distributed FROST")
)

