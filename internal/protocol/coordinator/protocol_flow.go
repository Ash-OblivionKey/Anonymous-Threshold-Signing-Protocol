package coordinator

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol/messages"
	"umpc/internal/protocol/mpc"
)

// ============================================================================
// PROTOCOL FLOW
// ============================================================================

// NewProtocolFlow creates a new protocol flow instance (classical)
func NewProtocolFlow(issuerKeyPair *classical.PSKeyPair) *ProtocolFlow {
	return &ProtocolFlow{
		MPCEngine:         &mpc.SecureMPCEngine{},
		IssuerKeyPair:     issuerKeyPair,
		CryptographicMode: messages.CryptographicModeClassical,
	}
}

// InitializeSession initializes a new MPC session
func (pf *ProtocolFlow) InitializeSession(
	sessionID []byte,
	minParticipants, maxParticipants int,
	mpcFunction string,
) error {
	return pf.InitializeSessionWithModeAndDeadline(sessionID, minParticipants, maxParticipants, mpcFunction, messages.CryptographicModeClassical, 0)
}

// InitializeSessionWithMode initializes a new MPC session with specified cryptographic mode
func (pf *ProtocolFlow) InitializeSessionWithMode(
	sessionID []byte,
	minParticipants, maxParticipants int,
	mpcFunction string,
	cryptoMode messages.CryptographicMode,
) error {
	return pf.InitializeSessionWithModeAndDeadline(sessionID, minParticipants, maxParticipants, mpcFunction, cryptoMode, 0)
}

// InitializeSessionWithModeAndDeadline initializes a new MPC session with specified cryptographic mode and deadline
func (pf *ProtocolFlow) InitializeSessionWithModeAndDeadline(
	sessionID []byte,
	minParticipants, maxParticipants int,
	mpcFunction string,
	cryptoMode messages.CryptographicMode,
	deadline int64,
) error {
	session, err := NewSession(sessionID, minParticipants, maxParticipants, mpcFunction, deadline)
	if err != nil {
		return err
	}

	if pf.RevocationList != nil {
		session.RevocationList = pf.RevocationList
	}

	pf.Coordinator = session
	pf.CryptographicMode = cryptoMode

	return nil
}

// convertAdmissionResponse converts coordinator.AdmissionResponse to messages.AdmissionResponse
func convertAdmissionResponse(resp *AdmissionResponse) *messages.AdmissionResponse {
	if resp == nil {
		return nil
	}
	return &messages.AdmissionResponse{
		Accepted:            resp.Accepted,
		Reason:              resp.Reason,
		SessionStatus:       int(resp.SessionStatus),
		CurrentParticipants: resp.CurrentParticipants,
	}
}

// ProcessPseudonymSubmission processes a pseudonym submission and returns admission response
func (pf *ProtocolFlow) ProcessPseudonymSubmission(sub *messages.PseudonymSubmission) (*messages.AdmissionResponse, error) {
	if pf.Coordinator == nil {
		return nil, ErrSessionNotInitialized
	}

	return pf.processClassicalPseudonymSubmission(sub)
}

// processClassicalPseudonymSubmission processes a classical (BLS12-381) pseudonym submission
func (pf *ProtocolFlow) processClassicalPseudonymSubmission(sub *messages.PseudonymSubmission) (*messages.AdmissionResponse, error) {
	// Deserialize and validate ZK proof
	zkProof, err := pf.deserializeAndValidateZKProof(sub.ZKProof)
	if err != nil {
		return convertAdmissionResponse(&AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}), nil
	}

	// Validate pseudonym structure and consistency
	if err := pf.validateClassicalPseudonym(sub); err != nil {
		return convertAdmissionResponse(&AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}), nil
	}

	// Create admission request
	req := &AdmissionRequest{
		Pseudonym:      sub.Pseudonym,
		PseudonymBytes: sub.PseudonymBytes,
		SessionID:      sub.SessionID,
		Attributes:     sub.Attributes,
		ExpiryTime:     sub.ExpiryTime,
		ZKProof:        zkProof,
	}

	// Verify and process admission
	if pf.IssuerKeyPair == nil {
		return nil, ErrInvalidValue("issuer key pair", "nil for classical mode")
	}
	coordResp, err := VerifyAdmissionRequest(req, pf.Coordinator, pf.IssuerKeyPair)
	if err != nil {
		return nil, err
	}

	// Convert coordinator response to protocol response
	resp := convertAdmissionResponse(coordResp)

	// If admitted, update MPC engine participant list
	if resp.Accepted {
		if err := pf.updateMPCEngineForClassical(sub.SessionID); err != nil {
			log.Printf("WARN ProcessPseudonymSubmission: Failed to update MPC engine: %v", err)
			// Don't fail admission if MPC engine update fails
		}
	}

	return resp, nil
}

// deserializeAndValidateZKProof deserializes and validates a ZK proof from bytes
func (pf *ProtocolFlow) deserializeAndValidateZKProof(zkProofBytes []byte) (*zkproof.ZKProof, error) {
	if len(zkProofBytes) == 0 {
		return nil, ErrEmptyValue("ZK proof")
	}

	zkProof, err := messages.DeserializeZKProof(zkProofBytes)
	if err != nil {
		log.Printf("ERROR ProcessPseudonymSubmission: Failed to deserialize ZK proof: %v", err)
		return nil, ErrOperationFailed("deserialize ZK proof", err)
	}

	if zkProof == nil {
		log.Printf("ERROR ProcessPseudonymSubmission: Deserialized ZK proof is nil")
		return nil, ErrInvalidValue("ZK proof", "deserialization returned nil")
	}

	return zkProof, nil
}

// validateClassicalPseudonym validates a classical pseudonym structure and consistency
func (pf *ProtocolFlow) validateClassicalPseudonym(sub *messages.PseudonymSubmission) error {
	// Check pseudonym is not nil
	if sub.Pseudonym == nil {
		return ErrInvalidValue("pseudonym", "nil after deserialization - indicates deserialization error")
	}

	// Validate PseudonymBytes is not all zeros
	if isAllZeros(sub.PseudonymBytes) {
		return ErrInvalidValue("pseudonym_bytes", "all zeros")
	}

	// Verify PseudonymBytes matches the deserialized Pseudonym G1 point
	expectedBytes, err := classical.G1ToBytes(sub.Pseudonym)
	if err != nil {
		return ErrOperationFailed("serialize pseudonym for validation", err)
	}
	if len(expectedBytes) < 48 {
		return ErrTooSmall("pseudonym serialization bytes", len(expectedBytes), 48)
	}

	var expectedBytesArray [48]byte
	copy(expectedBytesArray[:], expectedBytes[:48])
	if expectedBytesArray != sub.PseudonymBytes {
		return ErrMismatch("pseudonym_bytes", "deserialized G1 point", "provided bytes")
	}

	return nil
}

// isAllZeros checks if a byte array is all zeros
func isAllZeros(bytes [48]byte) bool {
	for i := range bytes {
		if bytes[i] != 0 {
			return false
		}
	}
	return true
}

// updateMPCEngineForClassical updates the MPC engine with classical mode participants
func (pf *ProtocolFlow) updateMPCEngineForClassical(sessionID []byte) error {
	// Collect participants with valid G1 pseudonyms
	participants := pf.collectClassicalParticipants()
	if len(participants) < mpc.MinParticipants {
		// Not enough participants yet, will initialize later
		return nil
	}

	mpcFunc, err := mpc.ValidateMPCFunction(pf.Coordinator.MPCFunction)
	if err != nil {
		mpcFunc = mpc.MPCFunctionSum
	}

	// Max/min are not implemented in SecureMPCEngine; use the reconstructing
	// PlaceholderMPCEngine when explicitly allowed (research / integration tests).
	if (mpcFunc == mpc.MPCFunctionMax || mpcFunc == mpc.MPCFunctionMin) && os.Getenv(mpc.EnvAllowInsecureMPC) == "1" {
		pf.MPCEngine = &mpc.PlaceholderMPCEngine{}
	} else {
		pf.MPCEngine = &mpc.SecureMPCEngine{}
	}

	pf.MPCEngine.Reset()
	if err := pf.MPCEngine.Initialize(participants, sessionID); err != nil {
		return fmt.Errorf("failed to initialize MPC engine: %w", err)
	}

	// Set MPC function if engine supports it
	if setter, ok := pf.MPCEngine.(interface{ SetMPCFunction(mpc.MPCFunction) }); ok {
		setter.SetMPCFunction(mpcFunc)
	}

	if err := pf.configureMACKey(); err != nil {
		return err
	}

	return nil
}

func (pf *ProtocolFlow) configureMACKey() error {
	if !mpc.MaliciousModeEnabled() {
		return nil
	}

	// Try to load MAC key from environment
	envKey, envErr := mpc.LoadMACKeyFromEnv()
	if envErr != nil {
		// Environment variable is missing or invalid
		if len(pf.MACKey) == 0 {
			// No fallback key configured
			return fmt.Errorf("malicious mode enabled but MAC key not configured: environment variable %s is missing or invalid (%w). Set %s to a hex-encoded 32-byte field element", mpc.EnvMaliciousMPCKey, envErr, mpc.EnvMaliciousMPCKey)
		}
		// Use configured key as fallback, but log warning
		log.Printf("WARNING: Failed to load MAC key from environment (%s): %v. Using configured key as fallback.", mpc.EnvMaliciousMPCKey, envErr)
	} else {
		// Environment key loaded successfully
		if len(pf.MACKey) > 0 && !bytes.Equal(pf.MACKey, envKey) {
			return fmt.Errorf("MAC key mismatch: the key configured on ProtocolFlow does not match %s. "+
				"Ensure both sources use the same 32-byte key", mpc.EnvMaliciousMPCKey)
		}
		pf.MACKey = envKey
	}

	// Final validation
	if len(pf.MACKey) == 0 {
		return errors.New("MAC key is empty after configuration - malicious mode requires a valid 32-byte MAC key")
	}

	if len(pf.MACKey) != 32 {
		return fmt.Errorf("MAC key has invalid length: expected 32 bytes, got %d bytes", len(pf.MACKey))
	}

	// Configure engine if it supports MAC keys
	if engine, ok := pf.MPCEngine.(*mpc.SecureMPCEngine); ok && engine != nil {
		if err := engine.SetMACKey(pf.MACKey); err != nil {
			return fmt.Errorf("failed to set MAC key on MPC engine: %w", err)
		}
	} else {
		// Engine doesn't support MAC keys - log warning but don't fail
		log.Printf("WARNING: MPC engine does not support MAC key configuration (type: %T). Malicious mode may not work correctly.", pf.MPCEngine)
	}

	return nil
}

// collectClassicalParticipants collects all participants with valid G1 pseudonyms
// and returns them sorted by their compressed byte representation.
//
// Sorting is required for correctness: ProductParticipantEngine assigns the d·e
// term only to participant at index 0, so every party must agree on the same
// canonical ordering. Go map iteration is non-deterministic, so without an
// explicit sort the index assignments would differ across processes and runs.
func (pf *ProtocolFlow) collectClassicalParticipants() []*classical.G1 {
	participants := make([]*classical.G1, 0)
	pf.Coordinator.ParticipantMutex.RLock()
	defer pf.Coordinator.ParticipantMutex.RUnlock()

	for _, p := range pf.Coordinator.Participants {
		if p.Pseudonym != nil {
			participants = append(participants, p.Pseudonym)
		}
	}

	// Sort deterministically by compressed G1 bytes so all parties share the
	// same canonical participant ordering regardless of map iteration order.
	sort.Slice(participants, func(i, j int) bool {
		bi := participants[i].BytesCompressed()
		bj := participants[j].BytesCompressed()
		return bytes.Compare(bi, bj) < 0
	})

	return participants
}

// ProcessInputSubmission processes an input share submission
func (pf *ProtocolFlow) ProcessInputSubmission(sub *messages.InputSubmission) error {
	if pf.Coordinator == nil {
		return errors.New("protocol flow coordinator session is not initialized - call InitializeSession first")
	}

	participantKey := string(sub.PseudonymBytes[:])
	if participantKey == "" {
		return errors.New("invalid participant identifier")
	}

	if !pf.isParticipantAdmitted(participantKey) {
		keyPrefix := participantKey
		if len(keyPrefix) > 8 {
			keyPrefix = keyPrefix[:8]
		}
		sidPrefix := sub.SessionID
		if len(sidPrefix) > 8 {
			sidPrefix = sidPrefix[:8]
		}
		return fmt.Errorf("participant with key %x (first 8 bytes) is not admitted to session %x", []byte(keyPrefix), sidPrefix)
	}

	// Get participant
	participant, exists := pf.getParticipantByKey(participantKey)
	if !exists {
		keyPrefix := participantKey
		if len(keyPrefix) > 8 {
			keyPrefix = keyPrefix[:8]
		}
		return fmt.Errorf("participant with key %x (first 8 bytes) not found in session participants", []byte(keyPrefix))
	}

	totalShares := sub.TotalShares
	if totalShares == 0 {
		totalShares = pf.Coordinator.GetParticipantCount()
	}
	if totalShares < mpc.MinParticipants {
		return fmt.Errorf("total shares (participant count) must be at least %d, got %d", mpc.MinParticipants, totalShares)
	}

	// Create input share
	inputShare := &mpc.InputShare{
		ShareIndex:     sub.ShareIndex,
		TotalShares:    totalShares,
		ShareValue:     sub.ShareValue,
		ShareMAC:       sub.ShareMAC,
		Pseudonym:      participant.Pseudonym,
		PseudonymBytes: sub.PseudonymBytes,
		SessionID:      sub.SessionID,
	}

	// Add to MPC engine
	if pf.MPCEngine == nil {
		return errors.New("MPC engine is not initialized - engine must be initialized before adding input shares")
	}

	err := pf.MPCEngine.AddInputShare(inputShare)
	if err != nil {
		return err
	}

	// Check if MPC engine is ready for execution
	// If ready, automatically trigger execution and distribution
	if pf.MPCEngine.IsReady() {
		// Execute MPC asynchronously to avoid blocking input submission
		// This allows the participant to receive immediate confirmation
		// Use mutex to prevent concurrent executions
		go func() {
			pf.ExecutionMutex.Lock()
			// Double-check if already executing or if engine is no longer ready
			if pf.ExecutingMPC || !pf.MPCEngine.IsReady() {
				pf.ExecutionMutex.Unlock()
				return
			}
			pf.ExecutingMPC = true
			pf.ExecutionError = nil // Clear previous error
			pf.ExecutionMutex.Unlock()

			defer func() {
				pf.ExecutionMutex.Lock()
				pf.ExecutingMPC = false
				pf.ExecutionMutex.Unlock()
			}()

			// Execute and handle errors properly
			if err := pf.triggerAutomaticExecution(); err != nil {
				// Store error for later retrieval
				pf.ExecutionMutex.Lock()
				pf.ExecutionError = fmt.Errorf("automatic MPC execution failed: %w", err)
				pf.ExecutionErrorTime = time.Now()
				pf.ExecutionMutex.Unlock()

				// Log error with context
				log.Printf("ERROR: Automatic MPC execution failed for session %x: %v", sub.SessionID, err)

				// Update session status to indicate failure
				if pf.Coordinator != nil {
					pf.Coordinator.ParticipantMutex.Lock()
					// Only update status if still in a state that allows it
					if pf.Coordinator.Status == SessionStatusReady || pf.Coordinator.Status == SessionStatusRunning {
						// Don't change status to cancelled - allow retry
						// Status will be updated on next successful execution
					}
					pf.Coordinator.ParticipantMutex.Unlock()
				}
			} else {
				// Clear error on success
				pf.ExecutionMutex.Lock()
				pf.ExecutionError = nil
				pf.ExecutionMutex.Unlock()
			}
		}()
	}

	return nil
}

// triggerAutomaticExecution automatically executes MPC and distributes results
// This is called when the MPC engine becomes ready after receiving all input shares
func (pf *ProtocolFlow) triggerAutomaticExecution() error {
	if pf.Coordinator == nil {
		return errors.New("protocol flow coordinator session is not initialized - call InitializeSession first")
	}

	// Execute MPC
	result, err := pf.ExecuteMPC()
	if err != nil {
		log.Printf("ERROR: Failed to execute MPC automatically: %v", err)
		return err
	}

	if result == nil {
		return errors.New("MPC execution returned nil result")
	}

	// Only distribute if execution was successful
	if result.Success {
		// Distribute result to all participants
		distResult, err := DistributeResult(result, pf.Coordinator)
		if err != nil {
			log.Printf("ERROR: Failed to distribute result automatically: %v", err)
			return err
		}

		if distResult != nil {
			log.Printf("INFO: MPC result distributed: %d delivered, %d failed out of %d total recipients",
				distResult.DeliveredCount, distResult.FailedCount, distResult.TotalRecipients)
		}
	} else {
		log.Printf("WARNING: MPC execution failed: %s", result.Error)
	}

	return nil
}

// isParticipantAdmitted checks if a participant is admitted
func (pf *ProtocolFlow) isParticipantAdmitted(participantKey string) bool {
	pf.Coordinator.ParticipantMutex.RLock()
	defer pf.Coordinator.ParticipantMutex.RUnlock()
	_, exists := pf.Coordinator.Participants[participantKey]
	return exists
}

// getParticipantByKey retrieves a participant by key
func (pf *ProtocolFlow) getParticipantByKey(participantKey string) (*Participant, bool) {
	pf.Coordinator.ParticipantMutex.RLock()
	defer pf.Coordinator.ParticipantMutex.RUnlock()
	participant, exists := pf.Coordinator.Participants[participantKey]
	return participant, exists
}

// ExecuteMPC executes the MPC computation and prepares result for distribution
func (pf *ProtocolFlow) ExecuteMPC() (*messages.ResultDistribution, error) {
	if pf.Coordinator == nil {
		return nil, errors.New("session not initialized")
	}

	// Check if session has expired (deadline enforcement)
	if pf.Coordinator.IsExpired() {
		pf.Coordinator.ParticipantMutex.Lock()
		pf.Coordinator.Status = SessionStatusCancelled
		pf.Coordinator.ParticipantMutex.Unlock()
		return &messages.ResultDistribution{
			SessionID: pf.Coordinator.SessionID,
			Success:   false,
			Error:     "session deadline has passed",
		}, errors.New("session deadline has passed")
	}

	// Check if session is ready
	if !pf.Coordinator.HasMinimumParticipants() {
		return nil, errors.New("session does not have minimum participants")
	}

	// Check if MPC engine is ready
	if pf.MPCEngine == nil {
		return nil, errors.New("MPC engine is not initialized")
	}
	if !pf.MPCEngine.IsReady() {
		return nil, fmt.Errorf("MPC engine not ready: have %d shares, need %d participants",
			pf.MPCEngine.GetInputShareCount(), pf.MPCEngine.GetParticipantCount())
	}

	// Execute MPC
	result, err := pf.MPCEngine.Execute()
	if err != nil {
		return &messages.ResultDistribution{
			SessionID: pf.Coordinator.SessionID,
			Success:   false,
			Error:     err.Error(),
		}, err
	}

	// Verify result is not empty
	if len(result) == 0 {
		return &messages.ResultDistribution{
			SessionID: pf.Coordinator.SessionID,
			Success:   false,
			Error:     "MPC computation returned empty result",
		}, errors.New("empty result")
	}

	// Create result verification
	participantCount := pf.Coordinator.GetParticipantCount()
	mpcFuncStr := pf.Coordinator.MPCFunction
	mpcFunc := mpc.MPCFunctionSum // Default
	if getter, ok := pf.MPCEngine.(interface{ GetMPCFunction() mpc.MPCFunction }); ok {
		if fn := getter.GetMPCFunction(); fn != "" {
			mpcFunc = fn
		}
	}
	if mpcFuncStr == "" {
		mpcFuncStr = string(mpcFunc)
	}

	// Create result verification for integrity checking
	// Note: Verification is a sanity check, not a security-critical operation.
	// If verification creation fails, we log a warning but continue execution
	// (verification is optional for research purposes).
	// If verification succeeds but verification check fails, we return an error
	// (this indicates a potential computation error that should be investigated).
	verification, err := mpc.CreateResultVerification(result, participantCount, pf.Coordinator.SessionID, mpcFunc)
	if err != nil {
		log.Printf("WARN ExecuteMPC: Failed to create result verification: %v", err)
		// Continue without verification - verification is optional for research code
	} else {
		// Verify the result ourselves (sanity check)
		if err := mpc.VerifyResult(result, verification); err != nil {
			log.Printf("ERROR ExecuteMPC: Result verification failed: %v", err)
			return &messages.ResultDistribution{
				SessionID: pf.Coordinator.SessionID,
				Success:   false,
				Error:     fmt.Sprintf("result verification failed: %v", err),
			}, err
		}
	}

	// Mark session as completed
	pf.Coordinator.Complete()

	// Create result distribution with verification
	dist := &messages.ResultDistribution{
		SessionID:        pf.Coordinator.SessionID,
		Result:           result,
		Success:          true,
		ParticipantCount: participantCount,
		MPCFunction:      mpcFuncStr,
	}

	// Add verification hash if available
	if verification != nil {
		dist.VerificationHash = verification.ResultHash[:]
	}

	pf.Coordinator.ResultMutex.Lock()
	pf.Coordinator.LastResult = dist
	pf.Coordinator.ResultMutex.Unlock()

	return dist, nil
}

// GeneratePseudonymAndProof generates pseudonym and ZK proof for a participant
func GeneratePseudonymAndProof(
	secretKey [32]byte,
	sessionID []byte,
	cred *credential.Credential,
	issuerKeyPair *classical.PSKeyPair,
	revocationList *credential.RevocationList,
) (*messages.PseudonymSubmission, error) {
	if cred == nil {
		return nil, errors.New("credential cannot be nil")
	}
	if issuerKeyPair == nil || issuerKeyPair.PublicX == nil {
		return nil, errors.New("issuer key pair cannot be nil")
	}

	// Derive pseudonym
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		return nil, err
	}

	// Convert pseudonym to G1
	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		return nil, errors.New("failed to get pseudonym G1 point")
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(pidG1)
	if err != nil {
		return nil, err
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	// Generate real ZK proofs using actual credential
	// Generate π_cred: proof of credential possession
	credProof, err := zkproof.GenerateCredProof(cred, pidG1, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate credential proof: %w", err)
	}

	// Generate π_deriv: proof of correct pseudonym derivation
	derivProof, err := zkproof.GenerateDerivProof(secretKey, pidG1, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate derivation proof: %w", err)
	}

	// Generate π_unique: proof of uniqueness
	uniqueProof, err := zkproof.GenerateUniqueProof(secretKey, pidG1, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate uniqueness proof: %w", err)
	}

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, revocationList)
	if err != nil {
		return nil, fmt.Errorf("failed to generate non-revocation proof: %w", err)
	}

	// Bundle proofs
	zkProof := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
		NonRevProof: nonRevProof,
	}

	// Serialize ZK proof
	zkProofBytes, err := messages.SerializeZKProof(zkProof)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize ZK proof: %w", err)
	}

	return &messages.PseudonymSubmission{
		Pseudonym:         pidG1,
		PseudonymBytes:    pidBytes,
		SessionID:         sessionID,
		Attributes:        cred.Attributes,
		ExpiryTime:        cred.ExpiryTime,
		ZKProof:           zkProofBytes,
		CryptographicMode: messages.CryptographicModeClassical,
	}, nil
}

