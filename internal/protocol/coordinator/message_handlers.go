package coordinator

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/protocol/messages"
)

// ============================================================================
// MESSAGE HANDLERS
// ============================================================================

// NewMessageHandlers creates a new message handlers instance
func NewMessageHandlers(flow *ProtocolFlow) *MessageHandlers {
	return &MessageHandlers{
		Flow:        flow,
		Issuer:      &IssuerService{},
		RelayRouter: NewRelayRouter(),
	}
}

// createErrorMessage creates an error message response
func createErrorMessage(sessionID []byte, message, details string) *messages.Message {
	errorMsg := &ErrorMessage{
		Code:    1,
		Message: message,
		Details: details,
	}

	errorData, err := json.Marshal(errorMsg)
	if err != nil {
		// Fallback: JSON marshaling of a struct with only string/int fields cannot
		// actually fail, but if it ever does, produce safe output via a second
		// marshal of a plain map (avoids unescaped characters from raw interpolation).
		fallback, _ := json.Marshal(map[string]interface{}{
			"code":    1,
			"message": message,
			"details": details,
		})
		errorData = fallback
	}

	return &messages.Message{
		Type:      messages.MessageTypeError,
		SessionID: sessionID,
		Payload:   errorData,
		Timestamp: time.Now().UnixNano(),
	}
}

// HandlePseudonymSubmission handles pseudonym submission messages
func (h *MessageHandlers) HandlePseudonymSubmission(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}

	// Deserialize pseudonym submission from payload
	sub, err := messages.DeserializePseudonymSubmission(msg.Payload)
	if err != nil {
		return createErrorMessage(msg.SessionID, "Failed to deserialize pseudonym submission", err.Error()), nil
	}

	// Verify session ID matches (if both are provided)
	// Use sub.SessionID as source of truth since it's in the payload
	if len(msg.SessionID) > 0 && len(sub.SessionID) > 0 {
		if subtle.ConstantTimeCompare(msg.SessionID, sub.SessionID) != 1 {
			return createErrorMessage(msg.SessionID, "Session ID mismatch", ""), nil
		}
	}

	// Use sub.SessionID as the canonical session ID
	sessionID := sub.SessionID
	if len(sessionID) == 0 && len(msg.SessionID) > 0 {
		sessionID = msg.SessionID
	}

	// Update submission with canonical session ID
	sub.SessionID = sessionID

	// Process pseudonym submission
	admissionResp, err := h.Flow.ProcessPseudonymSubmission(sub)
	if err != nil {
		return createErrorMessage(msg.SessionID, "Failed to process pseudonym submission", err.Error()), nil
	}

	// Serialize admission response
	respData, err := messages.SerializeAdmissionResponse(admissionResp)
	if err != nil {
		return createErrorMessage(msg.SessionID, "Failed to serialize admission response", err.Error()), nil
	}

	// Create response message
	return &messages.Message{
		Type:      messages.MessageTypeAdmissionResponse,
		SessionID: msg.SessionID,
		Payload:   respData,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// HandleInputSubmission handles input submission messages
func (h *MessageHandlers) HandleInputSubmission(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}
	if h.Flow == nil || h.Flow.Coordinator == nil {
		return createErrorMessage(msg.SessionID, "Session not initialized", ""), nil
	}

	// Deserialize input submission from payload
	var sub messages.InputSubmission
	if err := json.Unmarshal(msg.Payload, &sub); err != nil {
		return createErrorMessage(msg.SessionID, "Failed to deserialize input submission", err.Error()), nil
	}

	// Verify session ID matches
	if len(msg.SessionID) > 0 && len(sub.SessionID) > 0 {
		if subtle.ConstantTimeCompare(msg.SessionID, sub.SessionID) != 1 {
			return createErrorMessage(msg.SessionID, "Session ID mismatch", ""), nil
		}
	}

	// Verify submitter is an admitted participant
	if sub.PseudonymBytes == [48]byte{} {
		return createErrorMessage(msg.SessionID, "Missing pseudonym in input submission", ""), nil
	}
	participantKey := string(sub.PseudonymBytes[:])
	h.Flow.Coordinator.ParticipantMutex.RLock()
	_, admitted := h.Flow.Coordinator.Participants[participantKey]
	h.Flow.Coordinator.ParticipantMutex.RUnlock()
	if !admitted {
		return createErrorMessage(msg.SessionID, "Participant not admitted for session", ""), nil
	}

	// Process input submission
	err := h.Flow.ProcessInputSubmission(&sub)
	if err != nil {
		return createErrorMessage(msg.SessionID, "Failed to process input submission", err.Error()), nil
	}

	// Create success response
	successData, _ := json.Marshal(map[string]interface{}{
		"success": true,
		"message": "Input submission accepted",
	})

	return &messages.Message{
		Type:      messages.MessageTypeInputSubmissionResponse,
		SessionID: msg.SessionID,
		Payload:   successData,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// HandleSessionAnnouncement handles session announcement messages
func (h *MessageHandlers) HandleSessionAnnouncement(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}

	// Deserialize session announcement from payload
	ann, err := messages.DeserializeSessionAnnouncement(msg.Payload)
	if err != nil {
		return createErrorMessage(msg.SessionID, "Failed to deserialize session announcement", err.Error()), nil
	}

	// Verify session ID matches (if both are provided)
	// Use ann.SessionID as source of truth since it's in the payload
	if len(msg.SessionID) > 0 && len(ann.SessionID) > 0 {
		if subtle.ConstantTimeCompare(msg.SessionID, ann.SessionID) != 1 {
			return createErrorMessage(msg.SessionID, "Session ID mismatch", ""), nil
		}
	}

	// Use ann.SessionID as the canonical session ID
	sessionID := ann.SessionID
	if len(sessionID) == 0 && len(msg.SessionID) > 0 {
		sessionID = msg.SessionID
	}

	// Initialize session with deadline from announcement
	deadline := int64(0)
	if ann.Deadline > 0 {
		deadline = ann.Deadline
	}

	// Get cryptographic mode from flow (default to classical)
	cryptoMode := h.Flow.CryptographicMode
	if cryptoMode == 0 {
		cryptoMode = messages.CryptographicModeClassical
	}

	err = h.Flow.InitializeSessionWithModeAndDeadline(
		sessionID,
		ann.MinParticipants,
		ann.MaxParticipants,
		ann.MPCFunction,
		cryptoMode,
		deadline,
	)
	if err != nil {
		return createErrorMessage(sessionID, "Failed to initialize session", err.Error()), nil
	}
	if err := h.Flow.configureMACKey(); err != nil {
		return createErrorMessage(sessionID, "Failed to configure MAC key", err.Error()), nil
	}
	if h.Flow.Coordinator != nil {
		h.Flow.Coordinator.RequiredAttributes = ann.RequiredAttributes
	}

	// Create success response
	successData, _ := json.Marshal(map[string]interface{}{
		"success":    true,
		"message":    "Session initialized",
		"session_id": ann.SessionID,
	})

	return &messages.Message{
		Type:      messages.MessageTypeSessionAnnouncement,
		SessionID: msg.SessionID,
		Payload:   successData,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// HandleCredentialRequest handles credential request messages
func (h *MessageHandlers) HandleCredentialRequest(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}

	// Deserialize credential request from payload
	var req messages.CredentialRequest
	if err := json.Unmarshal(msg.Payload, &req); err != nil {
		return createErrorMessage(msg.SessionID, "Failed to deserialize credential request", err.Error()), nil
	}

	// Check if issuer service is available
	if h.Issuer == nil {
		errorResp := &messages.CredentialResponse{
			Credential: nil,
			Success:    false,
			Error:      "Issuer service not configured",
		}
		respData, err := json.Marshal(errorResp)
		if err != nil {
			// Fallback: if JSON marshaling fails, return error message
			return createErrorMessage(msg.SessionID, "Failed to serialize error response", err.Error()), nil
		}
		return &messages.Message{
			Type:      messages.MessageTypeCredentialResponse,
			SessionID: msg.SessionID,
			Payload:   respData,
			Timestamp: time.Now().UnixNano(),
		}, nil
	}

	// Determine cryptographic mode (default to classical)
	mode := req.CryptographicMode
	if mode == 0 {
		mode = messages.CryptographicModeClassical
	}

	// Get issuer key pair
	if !h.Issuer.HasClassicalKeyPair() {
		errorResp := &messages.CredentialResponse{
			Credential:        nil,
			Success:           false,
			Error:             "Classical issuer key pair not configured",
			CryptographicMode: mode,
		}
		respData, err := json.Marshal(errorResp)
		if err != nil {
			return createErrorMessage(msg.SessionID, "Failed to serialize error response", err.Error()), nil
		}
		return &messages.Message{
			Type:      messages.MessageTypeCredentialResponse,
			SessionID: msg.SessionID,
			Payload:   respData,
			Timestamp: time.Now().UnixNano(),
		}, nil
	}
	var issuerKeyPair interface{} = h.Issuer.ClassicalKeyPair

	// Issue credential using the real implementation
	credResp, err := h.HandleCredentialRequestWithIssuer(&req, issuerKeyPair)
	if err != nil {
		errorResp := &messages.CredentialResponse{
			Credential:        nil,
			Success:           false,
			Error:             fmt.Sprintf("Failed to issue credential: %v", err),
			CryptographicMode: mode,
		}
		respData, marshalErr := json.Marshal(errorResp)
		if marshalErr != nil {
			// Fallback: if JSON marshaling fails, return error message
			return createErrorMessage(msg.SessionID, "Failed to serialize error response", marshalErr.Error()), nil
		}
		return &messages.Message{
			Type:      messages.MessageTypeCredentialResponse,
			SessionID: msg.SessionID,
			Payload:   respData,
			Timestamp: time.Now().UnixNano(),
		}, nil
	}

	// Serialize response
	respData, marshalErr := json.Marshal(credResp)
	if marshalErr != nil {
		return createErrorMessage(msg.SessionID, "Failed to serialize credential response", marshalErr.Error()), nil
	}

	return &messages.Message{
		Type:      messages.MessageTypeCredentialResponse,
		SessionID: msg.SessionID,
		Payload:   respData,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// HandleExecuteMPC handles MPC execution requests
func (h *MessageHandlers) HandleExecuteMPC(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}

	// Execute MPC
	result, err := h.Flow.ExecuteMPC()
	if err != nil {
		return createErrorMessage(msg.SessionID, "Failed to execute MPC", err.Error()), nil
	}

	// Serialize result distribution
	resultData, err := json.Marshal(result)
	if err != nil {
		return createErrorMessage(msg.SessionID, "Failed to serialize result", err.Error()), nil
	}

	return &messages.Message{
		Type:      messages.MessageTypeResultDistribution,
		SessionID: msg.SessionID,
		Payload:   resultData,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// HandleResultQuery handles result query messages
func (h *MessageHandlers) HandleResultQuery(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}
	if h.Flow == nil || h.Flow.Coordinator == nil {
		return createErrorMessage(msg.SessionID, "Session not initialized", ""), nil
	}

	query, err := messages.DeserializeResultQuery(msg.Payload)
	if err != nil {
		return createErrorMessage(msg.SessionID, "Failed to deserialize result query", err.Error()), nil
	}

	sessionID := query.SessionID
	if len(sessionID) == 0 && len(msg.SessionID) > 0 {
		sessionID = msg.SessionID
	}
	if len(sessionID) == 0 {
		return createErrorMessage(msg.SessionID, "Session ID cannot be empty", ""), nil
	}

	if subtle.ConstantTimeCompare(sessionID, h.Flow.Coordinator.SessionID) != 1 {
		return createErrorMessage(sessionID, "Session ID mismatch", ""), nil
	}

	if query.PseudonymBytes == [48]byte{} {
		return createErrorMessage(sessionID, "Missing pseudonym", ""), nil
	}
	participantKey := string(query.PseudonymBytes[:])

	h.Flow.Coordinator.ParticipantMutex.RLock()
	_, exists := h.Flow.Coordinator.Participants[participantKey]
	h.Flow.Coordinator.ParticipantMutex.RUnlock()
	if !exists {
		return createErrorMessage(sessionID, "Participant not admitted for session", ""), nil
	}

	h.Flow.Coordinator.ResultMutex.RLock()
	result := h.Flow.Coordinator.LastResult
	h.Flow.Coordinator.ResultMutex.RUnlock()
	if result == nil {
		resp := &messages.ResultDistribution{
			SessionID: sessionID,
			Success:   false,
			Error:     "result not available",
		}
		payload, err := json.Marshal(resp)
		if err != nil {
			return createErrorMessage(sessionID, "Failed to serialize result", err.Error()), nil
		}
		return &messages.Message{
			Type:      messages.MessageTypeResultDistribution,
			SessionID: sessionID,
			Payload:   payload,
			Timestamp: time.Now().UnixNano(),
		}, nil
	}

	resultCopy := *result
	if result.Result != nil {
		resultCopy.Result = append([]byte(nil), result.Result...)
	}
	if result.VerificationHash != nil {
		resultCopy.VerificationHash = append([]byte(nil), result.VerificationHash...)
	}

	payload, err := json.Marshal(&resultCopy)
	if err != nil {
		return createErrorMessage(sessionID, "Failed to serialize result", err.Error()), nil
	}

	return &messages.Message{
		Type:      messages.MessageTypeResultDistribution,
		SessionID: sessionID,
		Payload:   payload,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// HandleRelayForward handles MessageTypeRelayForward — a participant sends a
// relay message to be forwarded to one or more other participants.
func (h *MessageHandlers) HandleRelayForward(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}
	var relay messages.MPCRelayMessage
	if err := json.Unmarshal(msg.Payload, &relay); err != nil {
		return createErrorMessage(msg.SessionID, "failed to decode relay message", err.Error()), nil
	}
	// Envelope consistency: outer session ID must match inner relay session ID
	// when both are present.  Mismatch would allow a participant to route into
	// a session they are not part of.
	if len(msg.SessionID) > 0 && len(relay.SessionID) > 0 {
		if subtle.ConstantTimeCompare(msg.SessionID, relay.SessionID) != 1 {
			return createErrorMessage(msg.SessionID, "relay session ID mismatch", ""), nil
		}
	}
	if err := h.RelayRouter.Forward(relay); err != nil {
		return createErrorMessage(msg.SessionID, "relay forward rejected", err.Error()), nil
	}
	ack, _ := json.Marshal(map[string]bool{"ok": true})
	return &messages.Message{
		Type:      messages.MessageTypeRelayForward,
		SessionID: msg.SessionID,
		Payload:   ack,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// HandleRelayPoll handles MessageTypeRelayPoll — a participant drains its
// pending relay message queue and optionally receives an abort signal.
func (h *MessageHandlers) HandleRelayPoll(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}
	var req messages.MPCRelayPollRequest
	if err := json.Unmarshal(msg.Payload, &req); err != nil {
		return createErrorMessage(msg.SessionID, "failed to decode poll request", err.Error()), nil
	}
	resp, err := h.RelayRouter.Poll(req.SessionID, req.PseudonymBytes)
	if err != nil {
		return createErrorMessage(msg.SessionID, "relay poll rejected", err.Error()), nil
	}
	respData, _ := json.Marshal(resp)
	return &messages.Message{
		Type:      messages.MessageTypeRelayPoll,
		SessionID: msg.SessionID,
		Payload:   respData,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// RegisterAllHandlers registers all handlers with the transport layer
func (h *MessageHandlers) RegisterAllHandlers(transport *Transport) {
	if transport == nil {
		return
	}

	// Register all message type handlers
	transport.RegisterHandler(messages.MessageTypeCredentialRequest, h.HandleCredentialRequest)
	transport.RegisterHandler(messages.MessageTypeSessionAnnouncement, h.HandleSessionAnnouncement)
	transport.RegisterHandler(messages.MessageTypePseudonymSubmission, h.HandlePseudonymSubmission)
	transport.RegisterHandler(messages.MessageTypeInputSubmission, h.HandleInputSubmission)
	transport.RegisterHandler(messages.MessageTypeExecuteMPC, h.HandleExecuteMPC)
	transport.RegisterHandler(messages.MessageTypeResultQuery, h.HandleResultQuery)
	// Phase 2 relay handlers
	transport.RegisterHandler(messages.MessageTypeRelayForward, h.HandleRelayForward)
	transport.RegisterHandler(messages.MessageTypeRelayPoll, h.HandleRelayPoll)
}

// HandleCredentialRequestWithIssuer handles credential requests with actual issuer integration
func (h *MessageHandlers) HandleCredentialRequestWithIssuer(
	req *messages.CredentialRequest,
	issuerKeyPair interface{},
) (*messages.CredentialResponse, error) {
	if req == nil {
		return &messages.CredentialResponse{
			Success: false,
			Error:   "credential request cannot be nil",
		}, errors.New("credential request cannot be nil")
	}

	// Determine cryptographic mode (default to classical)
	mode := req.CryptographicMode
	if mode == 0 {
		mode = messages.CryptographicModeClassical
	}

	// Classical credential issuance
	classicalKeyPair, ok := issuerKeyPair.(*classical.PSKeyPair)
	if !ok {
		return &messages.CredentialResponse{
			Success:           false,
			Error:             "invalid classical issuer key pair type",
			CryptographicMode: mode,
		}, errors.New("invalid classical issuer key pair type")
	}

	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
	cred, err := credential.IssueCredential(classicalKeyPair, req.UserID, req.Attributes, expiryTime)
	if err != nil {
		return &messages.CredentialResponse{
			Success:           false,
			Error:             fmt.Sprintf("failed to issue credential: %v", err),
			CryptographicMode: mode,
		}, fmt.Errorf("failed to issue credential: %w", err)
	}

	credBytes, err := json.Marshal(cred)
	if err != nil {
		return &messages.CredentialResponse{
			Success:           false,
			Error:             fmt.Sprintf("failed to serialize credential: %v", err),
			CryptographicMode: mode,
		}, fmt.Errorf("failed to serialize credential: %w", err)
	}

	return &messages.CredentialResponse{
		Credential:        credBytes,
		Success:           true,
		CryptographicMode: mode,
	}, nil
}

// IssueCredential issues a classical credential to a user
// This is a helper function that uses the real credential issuance implementation
func IssueCredential(
	userID []byte,
	attributes []byte,
	issuerKeyPair *classical.PSKeyPair,
) (*credential.Credential, error) {
	if issuerKeyPair == nil {
		return nil, errors.New("issuer key pair cannot be nil")
	}

	// Issue credential using the real implementation
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix() // 1 year expiry
	return credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
}

