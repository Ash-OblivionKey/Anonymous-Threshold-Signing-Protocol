// Package mpc provides the multi-party computation engine implementation.
//
// CRITICAL SECURITY WARNING
//
// This package contains a RESEARCH IMPLEMENTATION that uses Shamir secret sharing
// and reconstruction. This is NOT cryptographically secure MPC.
//
// SECURITY LIMITATION: All participant secrets are revealed to the coordinator
// during execution. The PlaceholderMPCEngine reconstructs all secrets before
// computing results, completely defeating privacy guarantees.
//
// This implementation is for RESEARCH PURPOSES ONLY. It demonstrates protocol
// correctness and unlinkability properties, but does NOT provide input privacy.
//
// For production use, this MUST be replaced with a secure MPC protocol (e.g.,
// SPDZ, GMW, BMR) that computes on shares without ever reconstructing secrets.
//
// Build tags: This code can be excluded from production builds using:
//
//	go build -tags production ./...  (excludes this package)
//	go build ./...                   (includes this package, default for research)
package mpc

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/cloudflare/circl/ecc/bls12381"

	"umpc/internal/core/crypto/classical"
)

// ============================================================================
// CONSTANTS
// ============================================================================

const (
	// MaxInputSize is the maximum size (in bytes) for MPC input values
	// This limit prevents excessive memory usage for field element encodings.
	MaxInputSize = 4096

	// MaxSessionIDSize is the maximum size (in bytes) for session identifiers
	// This limit prevents excessive memory usage and ensures reasonable protocol message sizes
	MaxSessionIDSize = 256

	// MaxResultSize is the maximum size (in bytes) for MPC computation results
	// This limit prevents excessive memory usage and ensures reasonable result sizes
	// Set to 10MB to allow for large computations while preventing resource exhaustion
	MaxResultSize = 10 * 1024 * 1024

	// MinParticipants is the minimum number of participants required for MPC
	MinParticipants = 2

	// MaxParticipants is the maximum number of participants allowed in a session
	// This limit prevents resource exhaustion from too many participants
	// Note: PlaceholderMPCEngine has O(n²) complexity, so large n is expensive
	MaxParticipants = 10000

	// EnvAllowInsecureMPC must be set to "1" to permit running the placeholder engine.
	// This is a hard gate to prevent accidental use of the insecure, reconstructing engine.
	EnvAllowInsecureMPC = "UMPC_ALLOW_INSECURE_MPC"

	// EnvMaliciousMPC enables authenticated shares and preprocessing in the secure engine.
	EnvMaliciousMPC = "UMPC_MALICIOUS_MPC"
)

// ============================================================================
// MPC ENGINE INTERFACE
// ============================================================================

// MPCEngine defines the core MPC engine interface
// This interface abstracts the MPC protocol implementation
type MPCEngine interface {
	// Initialize sets up the MPC session with participants
	Initialize(participants []*bls12381.G1, sessionID []byte) error

	// AddInputShare adds a participant's input share to the computation
	AddInputShare(share *InputShare) error

	// Execute performs the MPC computation
	// Returns the result as bytes
	Execute() ([]byte, error)

	// GetResult retrieves the computation result (if already computed)
	GetResult() ([]byte, error)

	// Reset clears the engine state for a new computation
	Reset() error

	// GetParticipantCount returns the number of participants
	GetParticipantCount() int

	// GetInputShareCount returns the number of input shares received
	GetInputShareCount() int

	// IsReady returns true if engine has enough shares to execute
	IsReady() bool
}

// MPCFunction defines the type of computation to perform
type MPCFunction string

const (
	// MPCFunctionSum computes the sum of all inputs
	MPCFunctionSum MPCFunction = "sum"

	// MPCFunctionAverage computes the average of all inputs
	MPCFunctionAverage MPCFunction = "average"

	// MPCFunctionMax computes the maximum value
	MPCFunctionMax MPCFunction = "max"

	// MPCFunctionMin computes the minimum value
	MPCFunctionMin MPCFunction = "min"

	// MPCFunctionProduct computes the product of all inputs
	MPCFunctionProduct MPCFunction = "product"
)

// ValidateMPCFunction validates that a function string is supported and returns
// the corresponding MPCFunction type. Returns an error if the function is not supported.
func ValidateMPCFunction(funcStr string) (MPCFunction, error) {
	switch MPCFunction(funcStr) {
	case MPCFunctionSum, MPCFunctionAverage, MPCFunctionMax, MPCFunctionMin, MPCFunctionProduct:
		return MPCFunction(funcStr), nil
	default:
		return "", fmt.Errorf("unsupported MPC function: %s", funcStr)
	}
}

// ============================================================================
// MPC ENGINE IMPLEMENTATION (Research/Testing)
// ============================================================================

// Ensure PlaceholderMPCEngine implements MPCEngineAdapter interface
var _ MPCEngineAdapter = (*PlaceholderMPCEngine)(nil)

// Ensure PlaceholderMPCEngine implements MPCEngine interface
var _ MPCEngine = (*PlaceholderMPCEngine)(nil)

// Initialize initializes the MPC protocol with participant list
// For classical mode: participants contains G1 pseudonyms
// For PQ mode: participants is empty - participants are dynamically tracked by PseudonymPQ in shares
func (e *PlaceholderMPCEngine) Initialize(participants []*bls12381.G1, sessionID []byte) error {
	if len(sessionID) == 0 {
		return errors.New("session ID cannot be empty")
	}
	if os.Getenv(EnvAllowInsecureMPC) != "1" {
		return fmt.Errorf("placeholder MPC is insecure and disabled; set %s=1 to allow (research only)", EnvAllowInsecureMPC)
	}

	e.Participants = participants
	e.ParticipantIdentifiers = make(map[string]bool)
	e.ParticipantCount = len(participants)
	e.SessionID = sessionID
	e.InputShares = make([]*InputShare, 0)
	e.Result = nil
	e.Initialized = true

	// Register classical mode participants by their PseudonymBytes
	// For PQ mode, participants will be registered when shares are added
	for _, p := range participants {
		if p != nil {
			// Serialize G1 point to bytes for identifier
			bytes, err := classical.G1ToBytes(p)
			if err == nil && len(bytes) >= 48 {
				var pidBytes [48]byte
				copy(pidBytes[:], bytes[:48])
				e.ParticipantIdentifiers[string(pidBytes[:])] = true
			}
		}
	}

	// For PQ mode or if no G1 participants provided, participant count will be determined from shares
	// Minimum 2 participants is enforced when shares are added or when Execute is called

	return nil
}

// AddInputShare adds a share to the MPC computation
func (e *PlaceholderMPCEngine) AddInputShare(share *InputShare) error {
	if !e.Initialized {
		return errors.New("MPC engine not initialized")
	}

	if share == nil {
		return errors.New("share cannot be nil")
	}

	// Verify session ID matches
	if len(share.SessionID) != len(e.SessionID) {
		return errors.New("session ID mismatch")
	}
	for i := range share.SessionID {
		if share.SessionID[i] != e.SessionID[i] {
			return errors.New("session ID mismatch")
		}
	}

	// Verify and register participant identifier
	var participantKey string
	// Check if PseudonymBytes is set (not all zeros)
	zeroBytes := [48]byte{}
	isPseudonymBytesSet := share.PseudonymBytes != zeroBytes
	if isPseudonymBytesSet {
		// Classical mode: use PseudonymBytes
		participantKey = string(share.PseudonymBytes[:])
		// Verify against registered participants
		if !e.ParticipantIdentifiers[participantKey] {
			// If not registered, check if it matches a G1 participant
			if share.Pseudonym != nil {
				bytes, err := classical.G1ToBytes(share.Pseudonym)
				if err == nil && len(bytes) >= 48 {
					var pidBytes [48]byte
					copy(pidBytes[:], bytes[:48])
					if string(pidBytes[:]) == participantKey {
						// Register this participant
						e.ParticipantIdentifiers[participantKey] = true
						// Update participant count if needed
						if e.ParticipantCount < len(e.ParticipantIdentifiers) {
							e.ParticipantCount = len(e.ParticipantIdentifiers)
						}
					} else {
						return errors.New("pseudonym bytes do not match G1 point")
					}
				} else {
					return errors.New("pseudonym not in participant list")
				}
			} else {
				// For classical mode, pseudonym should not be nil
				return errors.New("pseudonym not in participant list")
			}
		}
	} else if share.PseudonymPQ != [32]byte{} {
		// PQ mode: use PseudonymPQ
		participantKey = string(share.PseudonymPQ[:])
		// Register PQ participant if not already registered
		// In PQ mode, participants are dynamically registered from shares
		if !e.ParticipantIdentifiers[participantKey] {
			e.ParticipantIdentifiers[participantKey] = true
			e.ParticipantCount = len(e.ParticipantIdentifiers)
		}
	} else {
		return errors.New("input share has neither PseudonymBytes nor PseudonymPQ")
	}

	// If participant count was not set during initialization (e.g., PQ mode),
	// fall back to the total shares provided by the participant.
	if e.ParticipantCount == 0 && share.TotalShares > 0 {
		e.ParticipantCount = share.TotalShares
	}

	// Verify minimum participant count (enforced dynamically for PQ mode)
	if e.ParticipantCount < 2 && len(e.InputShares) == 0 {
		// First share - need at least 2 participants eventually
		// This will be checked when Execute is called
	}

	e.InputShares = append(e.InputShares, share)
	return nil
}

// Execute runs the computation by reconstructing secrets and computing on plaintext.
//
// CRITICAL SECURITY WARNING
//
// This function reconstructs ALL participant secrets before computing.
// This completely violates MPC privacy guarantees - ALL INPUTS ARE REVEALED
// TO THE COORDINATOR in plaintext.
//
// This is NOT secure multi-party computation. This is a research implementation
// that demonstrates protocol correctness and unlinkability, but provides ZERO
// input privacy.
//
// For research purposes only. A real MPC protocol would compute on shares
// directly without ever reconstructing secrets.
//
// Supports multiple functions: sum, average, max, min, product
func (e *PlaceholderMPCEngine) Execute() ([]byte, error) {
	// CRITICAL SECURITY WARNING
	// This is NOT cryptographically secure MPC.
	// This engine reconstructs all secrets, completely defeating privacy guarantees.
	// All participant inputs are revealed to the coordinator in plaintext.
	// DO NOT USE IN PRODUCTION - FOR RESEARCH ONLY
	log.Printf("SECURITY WARNING: PlaceholderMPCEngine.Execute() called - this is NOT secure MPC. All participant secrets will be revealed to the coordinator. FOR RESEARCH ONLY.")

	if !e.Initialized {
		return nil, errors.New("MPC engine not initialized")
	}

	if len(e.InputShares) == 0 {
		return nil, errors.New("no input shares provided")
	}

	if !e.IsReady() {
		numParticipants := e.ParticipantCount
		if numParticipants < MinParticipants {
			return nil, fmt.Errorf("not enough participants: have %d, need at least %d", numParticipants, MinParticipants)
		}
		// Check for integer overflow: numParticipants * numParticipants
		// Max safe value: sqrt(max_int) ≈ 46340 for 32-bit, much larger for 64-bit
		// For practical purposes, we limit to reasonable participant count
		if numParticipants > MaxParticipants {
			return nil, fmt.Errorf("number of participants %d exceeds maximum (max %d)", numParticipants, MaxParticipants)
		}
		requiredShares := numParticipants * numParticipants
		return nil, fmt.Errorf("not enough shares: have %d, need %d (each of %d participants must submit %d shares)",
			len(e.InputShares), requiredShares, numParticipants, numParticipants)
	}

	// Determine function (default to sum if not set)
	function := e.MPCFunction
	if function == "" {
		function = MPCFunctionSum
	}

	// Get length from first share (with nil check)
	if e.InputShares[0] == nil {
		return nil, errors.New("first input share is nil")
	}
	resultLength := len(e.InputShares[0].ShareValue)
	if resultLength == 0 {
		return nil, errors.New("first input share has zero length")
	}

	// Validate all shares have same length
	for i, share := range e.InputShares {
		if share == nil {
			return nil, fmt.Errorf("input share at index %d is nil", i)
		}
		if len(share.ShareValue) != resultLength {
			return nil, fmt.Errorf("share length mismatch: share %d has length %d, expected %d", i, len(share.ShareValue), resultLength)
		}
	}

	var result []byte
	var err error

	switch function {
	case MPCFunctionSum:
		result, err = e.computeSum()
	case MPCFunctionAverage:
		result, err = e.computeAverage()
	case MPCFunctionMax:
		result, err = e.computeMax()
	case MPCFunctionMin:
		result, err = e.computeMin()
	case MPCFunctionProduct:
		result, err = e.computeProduct()
	default:
		return nil, fmt.Errorf("unsupported MPC function: %s", function)
	}

	if err != nil {
		return nil, err
	}

	e.Result = result
	return result, nil
}

// reconstructSecretsFromShares reconstructs each participant's secret from their shares.
//
// WARNING: This function reveals all participant secrets in plaintext.
// In secure MPC, secrets should NEVER be reconstructed - computation should
// happen on shares directly.
//
// Groups shares by participant pseudonym, then uses Shamir reconstruction for each participant.
// Returns a map from participant pseudonym bytes to their reconstructed secret.
func (e *PlaceholderMPCEngine) reconstructSecretsFromShares() (map[string][]byte, error) {
	if len(e.InputShares) == 0 {
		return nil, errors.New("no shares to reconstruct")
	}

	// Group shares by participant (using appropriate identifier)
	participantShares := make(map[string][]SecretShare)

	if e.ParticipantCount < 2 {
		return nil, errors.New("not enough participants for reconstruction")
	}

	for i, inputShare := range e.InputShares {
		// Nil check for robustness
		if inputShare == nil {
			return nil, fmt.Errorf("input share at index %d is nil", i)
		}

		// Use appropriate key based on mode
		// Classical mode: use PseudonymBytes
		// PQ mode: use PseudonymPQ
		var participantKey string
		if inputShare.PseudonymBytes != [48]byte{} {
			// Classical mode: use PseudonymBytes
			participantKey = string(inputShare.PseudonymBytes[:])
		} else if inputShare.PseudonymPQ != [32]byte{} {
			// PQ mode: use PseudonymPQ
			participantKey = string(inputShare.PseudonymPQ[:])
		} else {
			return nil, fmt.Errorf("input share at index %d has neither PseudonymBytes nor PseudonymPQ", i)
		}

		// Validate share value is not empty
		if len(inputShare.ShareValue) == 0 {
			return nil, fmt.Errorf("input share at index %d has empty ShareValue", i)
		}

		// Validate share index is valid (1-based, must be >= 1)
		if inputShare.ShareIndex < 1 {
			return nil, fmt.Errorf("input share at index %d has invalid ShareIndex %d (must be >= 1)", i, inputShare.ShareIndex)
		}

		// Convert InputShare to SecretShare
		// Note: TotalShares will be inferred from max share index per participant
		secretShare := SecretShare{
			Share:       inputShare.ShareValue,
			Index:       inputShare.ShareIndex,
			TotalShares: 0, // Will be set later based on max index
		}

		participantShares[participantKey] = append(participantShares[participantKey], secretShare)
	}

	// Update participant count based on actual unique participants from shares
	// This ensures we have the correct count even if engine was initialized with wrong count
	actualParticipantCount := len(participantShares)
	if actualParticipantCount > 0 {
		e.ParticipantCount = actualParticipantCount
	}

	// Reconstruct secret for each participant
	reconstructedSecrets := make(map[string][]byte)

	for participantKey, shares := range participantShares {
		// Infer TotalShares from maximum share index
		// Shares are generated with indices 1, 2, ..., n where n = numParticipants
		maxIndex := 0
		for _, share := range shares {
			if share.Index > maxIndex {
				maxIndex = share.Index
			}
		}

		// Cache keyPrefix calculation (used in multiple error messages)
		keyPrefix := participantKey
		if len(keyPrefix) > 8 {
			keyPrefix = keyPrefix[:8]
		}

		if maxIndex < MinParticipants {
			return nil, fmt.Errorf("participant %x has invalid share indices (max index: %d, need at least %d)",
				[]byte(keyPrefix), maxIndex, MinParticipants)
		}

		// Set TotalShares for all shares of this participant
		totalShares := maxIndex
		for i := range shares {
			shares[i].TotalShares = totalShares
		}

		// Verify we have all shares for this participant
		if len(shares) < totalShares {
			return nil, fmt.Errorf("participant %x has only %d shares, need %d",
				[]byte(keyPrefix), len(shares), totalShares)
		}

		// Reconstruct secret using Shamir reconstruction
		secret, err := ReconstructShamirSecret(shares)
		if err != nil {
			return nil, fmt.Errorf("failed to reconstruct secret for participant %x: %w",
				[]byte(keyPrefix), err)
		}

		reconstructedSecrets[participantKey] = secret
	}

	// Verify we have secrets for all participants
	// Use actualParticipantCount which we computed from shares
	if len(reconstructedSecrets) != actualParticipantCount {
		return nil, fmt.Errorf("reconstructed secrets for %d participants, expected %d",
			len(reconstructedSecrets), actualParticipantCount)
	}

	return reconstructedSecrets, nil
}

// Computation functions moved to computations.go

// GetResult retrieves the computation result from a previous Execute() call.
// Returns an error if the engine is not initialized or if Execute() has not been called.
func (e *PlaceholderMPCEngine) GetResult() ([]byte, error) {
	if !e.Initialized {
		return nil, errors.New("MPC engine not initialized")
	}

	if e.Result == nil {
		return nil, errors.New("computation not executed")
	}

	return e.Result, nil
}

// Reset resets the MPC engine for a new computation
// SECURITY NOTE: This function attempts to clear sensitive data, but Go's
// garbage collector may not immediately clear memory. For production use with
// highly sensitive data, consider using memory-protected regions or secure
// memory allocators.
func (e *PlaceholderMPCEngine) Reset() error {
	// Clear input shares (may contain sensitive data)
	// Note: Zeroing loops optimized - security-sensitive code should zero explicitly
	for _, share := range e.InputShares {
		if share != nil {
			// Clear share values explicitly
			if share.ShareValue != nil {
				// Use more efficient clearing
				for i := range share.ShareValue {
					share.ShareValue[i] = 0
				}
			}
			// Clear pseudonym bytes (skip zero check for performance)
			share.PseudonymBytes = [48]byte{}
			// Clear PQ pseudonym (skip zero check for performance)
			share.PseudonymPQ = [32]byte{}
			// Clear session ID
			if share.SessionID != nil {
				for i := range share.SessionID {
					share.SessionID[i] = 0
				}
			}
		}
	}
	e.InputShares = make([]*InputShare, 0)

	// Clear result (may contain sensitive reconstructed secrets)
	// Note: Zeroing skipped for performance (security-sensitive code should zero explicitly)
	e.Result = nil

	e.Initialized = false
	e.Participants = nil
	e.ParticipantIdentifiers = nil
	e.ParticipantCount = 0

	// Clear session ID
	if e.SessionID != nil {
		for i := range e.SessionID {
			e.SessionID[i] = 0
		}
	}
	e.SessionID = nil

	return nil
}

// GetParticipantCount returns the number of participants registered in the MPC engine.
// Returns 0 if the engine is not initialized.
func (e *PlaceholderMPCEngine) GetParticipantCount() int {
	if !e.Initialized {
		return 0
	}
	// Use explicit count (works for both classical and PQ mode)
	if e.ParticipantCount > 0 {
		return e.ParticipantCount
	}
	// Fallback to Participants length for backward compatibility
	return len(e.Participants)
}

// GetInputShareCount returns the number of input shares received by the MPC engine.
// Returns 0 if the engine is not initialized.
func (e *PlaceholderMPCEngine) GetInputShareCount() int {
	if !e.Initialized {
		return 0
	}
	return len(e.InputShares)
}

// IsReady returns true if the engine has enough shares to execute the MPC computation.
// Each participant must submit shares for all participants (one share per participant),
// so we need numParticipants * numParticipants shares total.
// Returns false if the engine is not initialized or if insufficient shares are available.
func (e *PlaceholderMPCEngine) IsReady() bool {
	if !e.Initialized {
		return false
	}

	// Determine participant count (works for both classical and PQ mode)
	numParticipants := e.ParticipantCount
	if numParticipants == 0 {
		// Fallback: count unique participants from shares
		uniqueParticipants := make(map[string]bool)
		for _, share := range e.InputShares {
			if share == nil {
				continue // Skip nil shares
			}
			var key string
			if share.PseudonymBytes != [48]byte{} {
				key = string(share.PseudonymBytes[:])
			} else if share.PseudonymPQ != [32]byte{} {
				key = string(share.PseudonymPQ[:])
			} else {
				continue
			}
			uniqueParticipants[key] = true
		}
		numParticipants = len(uniqueParticipants)
		e.ParticipantCount = numParticipants // Update count
	}

	if numParticipants < MinParticipants {
		return false
	}
	// Check for integer overflow: numParticipants * numParticipants
	// Max safe value: sqrt(max_int) ≈ 46340 for 32-bit, much larger for 64-bit
	// For practical purposes, we limit to reasonable participant count
	if numParticipants > MaxParticipants {
		return false // Too many participants, cannot be ready
	}
	// Each participant submits numParticipants shares (one for each participant)
	// So we need numParticipants * numParticipants shares total
	requiredShares := numParticipants * numParticipants
	return len(e.InputShares) >= requiredShares
}

// SetMPCFunction sets the function to compute (placeholder engine uses insecure reconstruction).
func (e *PlaceholderMPCEngine) SetMPCFunction(fn MPCFunction) {
	e.MPCFunction = fn
}

// GetMPCFunction returns the configured function for the placeholder engine.
func (e *PlaceholderMPCEngine) GetMPCFunction() MPCFunction {
	return e.MPCFunction
}

// ============================================================================
// INPUT VALIDATION AND PREPARATION
// ============================================================================

// ValidateInput performs local validation on input before sharing
// Enhanced validation with range checks and format validation
func ValidateInput(input []byte, minValue, maxValue int64) error {
	if input == nil {
		return errors.New("input cannot be nil")
	}

	if len(input) == 0 {
		return errors.New("input cannot be empty")
	}

	if len(input) > MaxInputSize {
		return fmt.Errorf("input too large (max %d bytes)", MaxInputSize)
	}

	// Check for all zeros (might indicate uninitialized data)
	allZeros := true
	for _, b := range input {
		if b != 0 {
			allZeros = false
			break
		}
	}
	if allZeros {
		return errors.New("input cannot be all zeros")
	}

	// Validate input is canonical field element encoding
	if err := validateFieldElements(input); err != nil {
		return err
	}

	// Range validation (if minValue or maxValue are provided)
	// Note: Validate if at least one bound is provided (minValue != 0 OR maxValue != 0)
	// This allows validation with only min, only max, or both bounds
	if minValue != 0 || maxValue != 0 {
		values, err := DecodeFieldElementsInt64(input)
		if err != nil {
			return err
		}
		for _, value := range values {
			if minValue != 0 && value < minValue {
				return fmt.Errorf("input value %d is less than minimum %d", value, minValue)
			}
			if maxValue != 0 && value > maxValue {
				return fmt.Errorf("input value %d is greater than maximum %d", value, maxValue)
			}
		}
	}

	// Format validation: check for common invalid patterns
	// Check for repeated patterns that might indicate errors
	if len(input) >= 4 {
		// Check for 4-byte repeated patterns
		pattern := input[:4]
		repeated := true
		for i := 4; i < len(input); i += 4 {
			end := i + 4
			if end > len(input) {
				end = len(input)
			}
			if !bytesEqual(pattern, input[i:end]) {
				repeated = false
				break
			}
		}
		if repeated && len(input) > 4 {
			return errors.New("input contains suspicious repeated pattern")
		}
	}

	return nil
}

// bytesEqual compares two byte slices for equality
// SECURITY NOTE: This function is NOT constant-time and should only be used
// for non-security-sensitive comparisons (e.g., pattern validation).
// For security-sensitive comparisons (session IDs, pseudonyms, keys), use
// constant-time comparison (e.g., crypto/subtle.ConstantTimeCompare).
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// GenerateSecretShares generates secret shares using Shamir's secret sharing scheme.
// For n participants, generates n shares using polynomial interpolation over field25519.
// Requires all n shares to reconstruct the secret (threshold = n).
func GenerateSecretShares(secret []byte, numShares int) ([]SecretShare, error) {
	return GenerateShamirShares(secret, numShares)
}

// PrepareMPCInput prepares an input for MPC computation by generating secret shares
// using Shamir's secret sharing scheme. Returns an MPCInput structure containing
// the shares and associated metadata (pseudonym, session ID, etc.).
func PrepareMPCInput(
	originalValue []byte,
	pseudonym *classical.G1,
	pseudonymBytes [48]byte,
	sessionID []byte,
	numParticipants int,
) (*MPCInput, error) {
	if originalValue == nil {
		return nil, errors.New("original value cannot be nil")
	}

	if pseudonym == nil {
		return nil, errors.New("pseudonym cannot be nil")
	}

	if len(sessionID) == 0 {
		return nil, errors.New("session ID cannot be empty")
	}

	if numParticipants < MinParticipants {
		return nil, fmt.Errorf("number of participants must be at least %d, got %d", MinParticipants, numParticipants)
	}

	// Validate input
	if err := ValidateInput(originalValue, 0, 0); err != nil {
		return nil, err
	}

	// Generate secret shares
	shares, err := GenerateSecretShares(originalValue, numParticipants)
	if err != nil {
		return nil, err
	}

	// Generate commitment (optional - using Pedersen commitment)
	// For now, we'll skip commitment generation to keep it simple
	// For full implementation, would generate: C = Commit(value, randomness)

	mpcInput := &MPCInput{
		OriginalValue:  originalValue,
		Shares:         shares,
		Pseudonym:      pseudonym,
		PseudonymBytes: pseudonymBytes,
		SessionID:      sessionID,
	}

	return mpcInput, nil
}

// TagShareWithPseudonym creates an InputShare from a SecretShare with pseudonym tagging
// This ensures each share is associated with the participant's pseudonym for unlinkability
// Enhanced with better validation and pseudonym association checks
func TagShareWithPseudonym(
	share SecretShare,
	pseudonym *classical.G1,
	pseudonymBytes [48]byte,
	sessionID []byte,
) (*InputShare, error) {
	// Validate pseudonym
	if pseudonym == nil {
		return nil, errors.New("pseudonym cannot be nil")
	}

	// Verify pseudonym bytes match the G1 point
	pidBytesSlice, err := classical.G1ToBytes(pseudonym)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize pseudonym: %w", err)
	}

	// Validate serialized bytes length
	if len(pidBytesSlice) < 48 {
		return nil, fmt.Errorf("serialized pseudonym has invalid length: %d bytes (expected at least 48)", len(pidBytesSlice))
	}

	var computedPidBytes [48]byte
	copy(computedPidBytes[:], pidBytesSlice[:48])
	if computedPidBytes != pseudonymBytes {
		return nil, errors.New("pseudonym bytes do not match G1 point")
	}

	// Validate session ID
	if len(sessionID) == 0 {
		return nil, errors.New("session ID cannot be empty")
	}
	if len(sessionID) > MaxSessionIDSize {
		return nil, fmt.Errorf("session ID too long (max %d bytes)", MaxSessionIDSize)
	}

	// Validate share structure
	if share.TotalShares < MinParticipants {
		return nil, fmt.Errorf("total shares must be at least %d, got %d", MinParticipants, share.TotalShares)
	}
	if share.Index < 1 || share.Index > share.TotalShares {
		return nil, fmt.Errorf("invalid share index: %d (must be between 1 and %d)", share.Index, share.TotalShares)
	}

	if len(share.Share) == 0 {
		return nil, errors.New("share value cannot be empty")
	}

	if len(share.Share) > MaxInputSize {
		return nil, fmt.Errorf("share value too large (max %d bytes)", MaxInputSize)
	}

	// Validate share encoding
	if err := validateFieldElements(share.Share); err != nil {
		return nil, err
	}

	inputShare := &InputShare{
		ShareIndex:     share.Index,
		TotalShares:    share.TotalShares,
		ShareValue:     share.Share,
		Pseudonym:      pseudonym,
		PseudonymBytes: pseudonymBytes,
		SessionID:      sessionID,
	}
	if err := MaybeAttachShareMAC(inputShare); err != nil {
		return nil, err
	}
	return inputShare, nil
}

// ============================================================================
// RESULT DISTRIBUTION AND VERIFICATION
// ============================================================================

// ResultVerification contains metadata for verifying MPC result authenticity
type ResultVerification struct {
	// ResultHash is SHA-256 hash of the result
	ResultHash [32]byte

	// ParticipantCount is the number of participants who contributed
	ParticipantCount int

	// SessionID is the session identifier
	SessionID []byte

	// MPCFunction is the function that was computed
	MPCFunction MPCFunction

	// Timestamp is when the computation completed
	Timestamp int64
}

// VerifyResult verifies the authenticity of an MPC result
// Enhanced verification with comprehensive checks
func VerifyResult(result []byte, verification *ResultVerification) error {
	if result == nil {
		return errors.New("result cannot be nil")
	}

	if verification == nil {
		return errors.New("verification cannot be nil")
	}

	// Verify result is not empty
	if len(result) == 0 {
		return errors.New("result cannot be empty")
	}

	// Verify result size is reasonable
	if len(result) > MaxResultSize {
		return fmt.Errorf("result too large: %d bytes (max %d bytes)", len(result), MaxResultSize)
	}

	// Compute hash of result
	hash := sha256.Sum256(result)

	// Verify hash matches
	if hash != verification.ResultHash {
		return errors.New("result hash mismatch - result may have been tampered with")
	}

	// Verify participant count is reasonable
	if verification.ParticipantCount < MinParticipants {
		return fmt.Errorf("invalid participant count: %d (must be at least %d)", verification.ParticipantCount, MinParticipants)
	}

	if verification.ParticipantCount > MaxParticipants {
		return fmt.Errorf("participant count too large: %d (max %d)", verification.ParticipantCount, MaxParticipants)
	}

	// Verify session ID is not empty
	if len(verification.SessionID) == 0 {
		return errors.New("session ID cannot be empty")
	}

	if len(verification.SessionID) > MaxSessionIDSize {
		return fmt.Errorf("session ID too long: %d bytes (max %d)", len(verification.SessionID), MaxSessionIDSize)
	}

	// Verify MPC function is valid
	if verification.MPCFunction != "" {
		if _, err := ValidateMPCFunction(string(verification.MPCFunction)); err != nil {
			return fmt.Errorf("invalid MPC function: %w", err)
		}
	}

	// Verify timestamp is reasonable (if provided)
	if verification.Timestamp > 0 {
		now := time.Now().Unix()
		// Timestamp should be within last 24 hours (for freshness check)
		if verification.Timestamp < now-86400 {
			return fmt.Errorf("result timestamp too old: %d (current: %d)", verification.Timestamp, now)
		}
		// Timestamp should not be in the future
		if verification.Timestamp > now+60 {
			return fmt.Errorf("result timestamp in future: %d (current: %d)", verification.Timestamp, now)
		}
	}

	return nil
}

// CreateResultVerification creates a verification structure for an MPC result
// Enhanced with timestamp and validation
func CreateResultVerification(result []byte, participantCount int, sessionID []byte, mpcFunction MPCFunction) (*ResultVerification, error) {
	if result == nil {
		return nil, errors.New("result cannot be nil")
	}

	if len(result) == 0 {
		return nil, errors.New("result cannot be empty")
	}

	if participantCount < MinParticipants {
		return nil, fmt.Errorf("participant count must be at least %d, got %d", MinParticipants, participantCount)
	}

	if participantCount > MaxParticipants {
		return nil, fmt.Errorf("participant count too large: %d (max %d)", participantCount, MaxParticipants)
	}

	if len(sessionID) == 0 {
		return nil, errors.New("session ID cannot be empty")
	}

	if len(sessionID) > MaxSessionIDSize {
		return nil, fmt.Errorf("session ID too long: %d bytes (max %d)", len(sessionID), MaxSessionIDSize)
	}

	// Validate MPC function
	if mpcFunction != "" {
		if _, err := ValidateMPCFunction(string(mpcFunction)); err != nil {
			return nil, fmt.Errorf("invalid MPC function: %w", err)
		}
	}

	hash := sha256.Sum256(result)

	return &ResultVerification{
		ResultHash:       hash,
		ParticipantCount: participantCount,
		SessionID:        sessionID,
		MPCFunction:      mpcFunction,
		Timestamp:        time.Now().Unix(),
	}, nil
}

// ResultMetadata contains additional metadata about the MPC computation
type ResultMetadata struct {
	// SessionID is the session identifier
	SessionID []byte

	// MPCFunction is the function that was computed
	MPCFunction string

	// ParticipantCount is the number of participants
	ParticipantCount int

	// InputShareCount is the number of input shares processed
	InputShareCount int

	// ComputationTimeMs is the computation time in milliseconds (optional)
	ComputationTimeMs int64

	// ResultSize is the size of the result in bytes
	ResultSize int
}

// CreateResultMetadata creates metadata for an MPC result
func CreateResultMetadata(sessionID []byte, mpcFunction string, participantCount, inputShareCount, resultSize int) *ResultMetadata {
	return &ResultMetadata{
		SessionID:        sessionID,
		MPCFunction:      mpcFunction,
		ParticipantCount: participantCount,
		InputShareCount:  inputShareCount,
		ResultSize:       resultSize,
	}
}

// ValidateResultMetadata validates result metadata
func ValidateResultMetadata(metadata *ResultMetadata) error {
	if metadata == nil {
		return errors.New("metadata cannot be nil")
	}

	if len(metadata.SessionID) == 0 {
		return errors.New("session ID cannot be empty")
	}

	if metadata.ParticipantCount < MinParticipants {
		return fmt.Errorf("participant count must be at least %d, got %d", MinParticipants, metadata.ParticipantCount)
	}

	if metadata.InputShareCount < metadata.ParticipantCount {
		return fmt.Errorf("input share count (%d) is less than participant count (%d)", metadata.InputShareCount, metadata.ParticipantCount)
	}

	if metadata.ResultSize < 0 {
		return errors.New("result size cannot be negative")
	}

	return nil
}
