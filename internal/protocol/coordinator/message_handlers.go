package coordinator

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
	"tsig/internal/identity/credential"
	"tsig/internal/protocol/frost"
	"tsig/internal/protocol/messages"
)

const (
	maxRelayPayloadBytes      = 512 * 1024 // per message
	maxRelayQueuePerRecipient = 256
)

// ============================================================================
// MESSAGE HANDLERS
// ============================================================================

// NewMessageHandlers creates a new message handlers instance
func NewMessageHandlers(flow *ProtocolFlow) *MessageHandlers {
	return &MessageHandlers{
		Flow:   flow,
		Issuer: &IssuerService{},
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
		if !sessionIDEqual(msg.SessionID, sub.SessionID) {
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
		if !sessionIDEqual(msg.SessionID, sub.SessionID) {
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

	// Legacy input-submission path removed (distributed FROST uses /frost/* only).
	err := h.Flow.ProcessInputSubmission(&sub)
	return createErrorMessage(msg.SessionID, "Input submission not supported", err.Error()), nil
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
		if !sessionIDEqual(msg.SessionID, ann.SessionID) {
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

	err = h.Flow.InitializeSessionWithDeadline(
		sessionID,
		ann.MinParticipants,
		ann.MaxParticipants,
		ann.MPCFunction,
		deadline,
	)
	if err != nil {
		return createErrorMessage(sessionID, "Failed to initialize session", err.Error()), nil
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

	// Get issuer key pair
	if !h.Issuer.HasClassicalKeyPair() {
		errorResp := &messages.CredentialResponse{
			Credential: nil,
			Success:    false,
			Error:      "Classical issuer key pair not configured",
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
			Credential: nil,
			Success:    false,
			Error:      fmt.Sprintf("Failed to issue credential: %v", err),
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

	if !sessionIDEqual(sessionID, h.Flow.Coordinator.SessionID) {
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

// HandleRelayForward handles MessageTypeRelayForward.
func (h *MessageHandlers) HandleRelayForward(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}
	var relay messages.MPCRelayMessage
	if err := json.Unmarshal(msg.Payload, &relay); err != nil {
		return createErrorMessage(msg.SessionID, "failed to decode relay message", err.Error()), nil
	}
	if len(msg.SessionID) > 0 && len(relay.SessionID) > 0 {
		if !sessionIDEqual(msg.SessionID, relay.SessionID) {
			return createErrorMessage(msg.SessionID, "relay session ID mismatch", ""), nil
		}
	}
	if h.Flow == nil || h.Flow.Coordinator == nil {
		return createErrorMessage(msg.SessionID, "Session not initialized", ""), nil
	}
	s := h.Flow.Coordinator
	if len(relay.SessionID) == 0 {
		return createErrorMessage(msg.SessionID, "missing relay session ID", ""), nil
	}
	if !sessionIDEqual(relay.SessionID, s.SessionID) {
		return createErrorMessage(msg.SessionID, "session not found", ""), nil
	}
	if len(relay.Payload) > maxRelayPayloadBytes {
		return createErrorMessage(msg.SessionID, "relay payload too large", ""), nil
	}

	fromKey := string(relay.From[:])
	s.ParticipantMutex.RLock()
	if _, ok := s.Participants[fromKey]; !ok {
		s.ParticipantMutex.RUnlock()
		return createErrorMessage(msg.SessionID, "relay sender not admitted", ""), nil
	}
	peerKeys := make([]string, 0, len(s.Participants))
	for k := range s.Participants {
		if k != fromKey {
			peerKeys = append(peerKeys, k)
		}
	}
	s.ParticipantMutex.RUnlock()

	var toKey string
	if relay.To != [48]byte{} {
		toKey = string(relay.To[:])
		s.ParticipantMutex.RLock()
		_, ok := s.Participants[toKey]
		s.ParticipantMutex.RUnlock()
		if !ok {
			return createErrorMessage(msg.SessionID, "relay recipient not admitted", ""), nil
		}
	}

	s.RelayMu.Lock()
	defer s.RelayMu.Unlock()

	if relay.To == [48]byte{} {
		for _, k := range peerKeys {
			if len(s.RelayQueues[k]) >= maxRelayQueuePerRecipient {
				return createErrorMessage(msg.SessionID, "relay queue full", ""), nil
			}
		}
		for _, k := range peerKeys {
			s.RelayQueues[k] = append(s.RelayQueues[k], relay)
		}
	} else {
		if len(s.RelayQueues[toKey]) >= maxRelayQueuePerRecipient {
			return createErrorMessage(msg.SessionID, "relay queue full", ""), nil
		}
		s.RelayQueues[toKey] = append(s.RelayQueues[toKey], relay)
	}

	okPayload, _ := json.Marshal(map[string]bool{"ok": true})
	return &messages.Message{
		Type:      messages.MessageTypeRelayForward,
		SessionID: relay.SessionID,
		Payload:   okPayload,
		Timestamp: time.Now().UnixNano(),
	}, nil
}

// HandleRelayPoll handles MessageTypeRelayPoll.
func (h *MessageHandlers) HandleRelayPoll(msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}
	var req messages.MPCRelayPollRequest
	if err := json.Unmarshal(msg.Payload, &req); err != nil {
		return createErrorMessage(msg.SessionID, "failed to decode poll request", err.Error()), nil
	}
	if h.Flow == nil || h.Flow.Coordinator == nil {
		return createErrorMessage(msg.SessionID, "Session not initialized", ""), nil
	}
	s := h.Flow.Coordinator
	if len(req.SessionID) == 0 {
		return createErrorMessage(msg.SessionID, "missing session ID", ""), nil
	}
	if !sessionIDEqual(req.SessionID, s.SessionID) {
		return createErrorMessage(msg.SessionID, "session not found", ""), nil
	}
	recvKey := string(req.PseudonymBytes[:])
	s.ParticipantMutex.RLock()
	_, admitted := s.Participants[recvKey]
	s.ParticipantMutex.RUnlock()
	if !admitted {
		return createErrorMessage(msg.SessionID, "participant not admitted", ""), nil
	}

	s.RelayMu.Lock()
	q := s.RelayQueues[recvKey]
	s.RelayQueues[recvKey] = nil
	s.RelayMu.Unlock()
	if q == nil {
		q = []messages.MPCRelayMessage{}
	}
	resp := messages.MPCRelayPollResponse{Messages: q}
	out, err := json.Marshal(resp)
	if err != nil {
		return createErrorMessage(msg.SessionID, "serialize relay poll", err.Error()), nil
	}
	return &messages.Message{
		Type:      messages.MessageTypeRelayPoll,
		SessionID: req.SessionID,
		Payload:   out,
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
	// MessageTypeInputSubmission is intentionally not registered: the legacy
	// centralized input-submission path was removed when distributed FROST was
	// introduced.  Senders receive a MessageTypeError "no handler registered"
	// response, which correctly signals the deprecation.
	transport.RegisterHandler(messages.MessageTypeResultQuery, h.HandleResultQuery)
	// Phase 2 relay handlers
	transport.RegisterHandler(messages.MessageTypeRelayForward, h.HandleRelayForward)
	transport.RegisterHandler(messages.MessageTypeRelayPoll, h.HandleRelayPoll)

	transport.RegisterHTTPHandler("/frost/key-share", h.handleKeyShareHTTP)
	transport.RegisterHTTPHandler("/frost/commitment", h.handleFrostCommitmentHTTP)
	transport.RegisterHTTPHandler("/frost/commitment-list", h.handleFrostCommitmentListHTTP)
	transport.RegisterHTTPHandler("/frost/partial-sig", h.handleFrostPartialSigHTTP)
}

// handleKeyShareHTTP implements POST /frost/key-share for distributed FROST key distribution.
// The handler refuses requests that arrive over plain HTTP (r.TLS == nil) because
// FROST key share material is sensitive secret data that must not transit in
// cleartext.  In lab/test environments TLS is still required — use a self-signed
// CA and set TSIG_TLS_CA_FILE on the signer side, or use -tls-insecure (dev only).
func (h *MessageHandlers) handleKeyShareHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Refuse to serve key shares over unencrypted connections.
	// r.TLS is non-nil only when the underlying net.Conn was established via TLS.
	// X-Forwarded-Proto is explicitly ignored: a reverse proxy could be misconfigured.
	if r.TLS == nil {
		http.Error(w, "key-share endpoint requires HTTPS; refusing to serve key material over plain HTTP", http.StatusForbidden)
		return
	}
	if h.Flow == nil || h.Flow.Coordinator == nil {
		http.Error(w, "session not initialized", http.StatusServiceUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body", http.StatusRequestEntityTooLarge)
		return
	}
	_ = r.Body.Close()

	var req struct {
		SessionID      string `json:"session_id"`
		PseudonymBytes string `json:"pseudonym_bytes"`
		// ProofR and ProofS carry the non-interactive Schnorr proof of key ownership:
		// R = r·H_sid (commitment), s = r + c·k (response),
		// where c = HashToScalar(pid ‖ R ‖ sessionID, DST_KEYSHARE_AUTH).
		// Both are base64-encoded; required unless the session has no admitted participants.
		ProofR string `json:"proof_r"`
		ProofS string `json:"proof_s"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	sid, err := base64.StdEncoding.DecodeString(req.SessionID)
	if err != nil || len(sid) == 0 {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}
	pseudo, err := base64.StdEncoding.DecodeString(req.PseudonymBytes)
	if err != nil || len(pseudo) != 48 {
		http.Error(w, "invalid pseudonym_bytes", http.StatusBadRequest)
		return
	}

	// Verify the Schnorr proof-of-key-ownership before releasing the key share.
	// The signer must prove knowledge of k s.t. pid = k·H_sid.
	// Verification: s·H_sid == R + c·pid
	//   where c = HashToScalar(pid_bytes ‖ R_bytes ‖ sessionID, DST_KEYSHARE_AUTH)
	if req.ProofR == "" || req.ProofS == "" {
		http.Error(w, "key-share request missing proof_r/proof_s (Schnorr proof of key ownership required)", http.StatusBadRequest)
		return
	}
	proofRBytes, err := base64.StdEncoding.DecodeString(req.ProofR)
	if err != nil || len(proofRBytes) != 48 {
		http.Error(w, "invalid proof_r", http.StatusBadRequest)
		return
	}
	proofSBytes, err := base64.StdEncoding.DecodeString(req.ProofS)
	if err != nil || len(proofSBytes) != 32 {
		http.Error(w, "invalid proof_s", http.StatusBadRequest)
		return
	}
	proofR, err := classical.G1FromBytes(proofRBytes)
	if err != nil {
		http.Error(w, "invalid proof_r point", http.StatusBadRequest)
		return
	}
	// An identity commitment (R = ∞) makes the Schnorr proof trivially forgeable:
	// any s satisfies s·H_sid == ∞ + c·pid when both sides reduce to c·pid.
	if classical.G1IsIdentity(proofR) {
		http.Error(w, "proof_r must not be the identity point", http.StatusBadRequest)
		return
	}
	proofS, err := classical.ScalarFromBytesStrict(proofSBytes)
	if err != nil {
		http.Error(w, "invalid proof_s scalar", http.StatusBadRequest)
		return
	}
	pid, err := classical.G1FromBytes(pseudo)
	if err != nil {
		http.Error(w, "invalid pseudonym_bytes point", http.StatusBadRequest)
		return
	}
	// An identity pseudonym would mean k = 0, which is rejected during credential
	// issuance. Verify here as a defence-in-depth check at this trust boundary.
	if classical.G1IsIdentity(pid) {
		http.Error(w, "pseudonym_bytes must not be the identity point", http.StatusBadRequest)
		return
	}
	hSid, err := classical.HashToG1(sid, []byte(common.DST_TSIG_PSEUDONYM))
	if err != nil {
		http.Error(w, "key-share: H_sid derivation failed", http.StatusInternalServerError)
		return
	}
	// Build challenge input: pid_bytes ‖ R_bytes ‖ sessionID
	challengeInput := make([]byte, 0, 48+48+len(sid))
	challengeInput = append(challengeInput, pseudo...)
	challengeInput = append(challengeInput, proofRBytes...)
	challengeInput = append(challengeInput, sid...)
	c, err := classical.HashToScalar(challengeInput, []byte(common.DST_KEYSHARE_AUTH))
	if err != nil {
		http.Error(w, "key-share: challenge derivation failed", http.StatusInternalServerError)
		return
	}
	// LHS = s·H_sid
	lhs := classical.ScalarMult(proofS, hSid)
	// RHS = R + c·pid
	cPid := classical.ScalarMult(c, pid)
	rhs := classical.G1Add(proofR, cPid)
	lhsBytes, err1 := classical.G1ToBytes(lhs)
	rhsBytes, err2 := classical.G1ToBytes(rhs)
	if err1 != nil || err2 != nil || len(lhsBytes) != len(rhsBytes) {
		http.Error(w, "key-share proof verification error", http.StatusInternalServerError)
		return
	}
	if subtle.ConstantTimeCompare(lhsBytes, rhsBytes) != 1 {
		http.Error(w, "key-share proof-of-key-ownership failed", http.StatusForbidden)
		return
	}

	s := h.Flow.Coordinator
	if !sessionIDEqual(sid, s.SessionID) {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}

	var pseudoArr [48]byte
	copy(pseudoArr[:], pseudo)
	pseudonymKey := string(pseudoArr[:])

	s.ParticipantMutex.Lock()
	if _, ok := s.Participants[pseudonymKey]; !ok {
		s.ParticipantMutex.Unlock()
		http.Error(w, "participant not admitted", http.StatusForbidden)
		return
	}
	s.FROSTMu.Lock()
	shareWire, ok := s.FROSTKeyShares[pseudonymKey]
	if !ok {
		s.FROSTMu.Unlock()
		s.ParticipantMutex.Unlock()
		http.Error(w, "key share not available", http.StatusNotFound)
		return
	}
	delete(s.FROSTKeyShares, pseudonymKey)
	allDistributed := len(s.FROSTKeyShares) == 0
	gpkWire := append([]byte(nil), s.FROSTGroupPK...)
	msgToSign := append([]byte(nil), s.FROSTMessageToSign...)
	if allDistributed && s.FROSTCommitments == nil {
		s.FROSTCommitments = make(map[uint16]*messages.FROSTCommitment)
	}
	s.FROSTMu.Unlock()

	if allDistributed {
		s.Status = SessionStatusFROSTRound1
	}
	s.ParticipantMutex.Unlock()

	ks, err := frost.UnmarshalKeyShareWire(shareWire)
	if err != nil {
		http.Error(w, "corrupt key share", http.StatusInternalServerError)
		return
	}
	gpk, err := frost.UnmarshalGroupPublicKeyWire(gpkWire)
	if err != nil {
		http.Error(w, "corrupt group public key", http.StatusInternalServerError)
		return
	}

	secBytes, err := ks.Secret.MarshalBinary()
	if err != nil {
		http.Error(w, "marshal secret", http.StatusInternalServerError)
		return
	}
	pkBytes, err := gpk.PublicKey.MarshalBinary()
	if err != nil {
		http.Error(w, "marshal group PK", http.StatusInternalServerError)
		return
	}
	vss := make([][]byte, len(gpk.VSSCommitments))
	for i, c := range gpk.VSSCommitments {
		b, err := c.MarshalBinary()
		if err != nil {
			http.Error(w, "marshal VSS", http.StatusInternalServerError)
			return
		}
		vss[i] = b
	}

	s.FROSTMu.Lock()
	signingGroupID := append([]byte(nil), s.FROSTSigningGroupID[:]...)
	s.FROSTMu.Unlock()

	resp := &messages.KeyShareResponse{
		SessionID:      append([]byte(nil), sid...),
		Index:          ks.Index,
		SecretShare:    secBytes,
		GroupPublicKey: pkBytes,
		VSSCommitments: vss,
		MessageToSign:  msgToSign,
		SigningGroupID: signingGroupID,
	}
	out, err := messages.SerializeKeyShareResponse(resp)
	if err != nil {
		http.Error(w, "serialize response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

// handleFrostCommitmentHTTP implements POST /frost/commitment (FROST Round 1).
func (h *MessageHandlers) handleFrostCommitmentHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.Flow == nil || h.Flow.Coordinator == nil {
		http.Error(w, "session not initialized", http.StatusServiceUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body", http.StatusRequestEntityTooLarge)
		return
	}
	_ = r.Body.Close()

	msg, err := messages.DeserializeFROSTCommitment(body)
	if err != nil {
		http.Error(w, "invalid commitment payload", http.StatusBadRequest)
		return
	}

	s := h.Flow.Coordinator
	if !sessionIDEqual(msg.SessionID, s.SessionID) {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	if len(msg.Hiding) == 0 || len(msg.Binding) == 0 {
		http.Error(w, "invalid commitment fields", http.StatusBadRequest)
		return
	}

	s.ParticipantMutex.Lock()
	if s.IsExpired() {
		s.Status = SessionStatusCancelled
		s.ParticipantMutex.Unlock()
		http.Error(w, "session deadline exceeded", http.StatusGone)
		return
	}
	if s.Status != SessionStatusFROSTRound1 {
		s.ParticipantMutex.Unlock()
		http.Error(w, "session not collecting commitments", http.StatusConflict)
		return
	}

	// Authenticate the submitter: pseudonym_bytes must identify an admitted participant
	// whose coordinator-assigned FROST index matches msg.Index.
	if len(msg.PseudonymBytes) != 48 {
		s.ParticipantMutex.Unlock()
		http.Error(w, "missing or invalid pseudonym_bytes (must be 48 bytes)", http.StatusBadRequest)
		return
	}
	pseudonymKey := string(msg.PseudonymBytes)
	submitter, ok := s.Participants[pseudonymKey]
	if !ok {
		s.ParticipantMutex.Unlock()
		http.Error(w, "participant not admitted", http.StatusForbidden)
		return
	}
	if submitter.AssignedFROSTIndex != msg.Index {
		s.ParticipantMutex.Unlock()
		http.Error(w, "signer index does not match assigned index for this participant", http.StatusForbidden)
		return
	}

	s.FROSTMu.Lock()
	if s.FROSTCommitments == nil {
		s.FROSTCommitments = make(map[uint16]*messages.FROSTCommitment)
	}
	if _, exists := s.FROSTCommitments[msg.Index]; exists {
		s.FROSTMu.Unlock()
		s.ParticipantMutex.Unlock()
		http.Error(w, "duplicate commitment index", http.StatusConflict)
		return
	}
	if msg.Index < 1 || int(msg.Index) > s.MinParticipants {
		s.FROSTMu.Unlock()
		s.ParticipantMutex.Unlock()
		http.Error(w, "invalid signer index", http.StatusBadRequest)
		return
	}
	cm := *msg
	s.FROSTCommitments[msg.Index] = &cm

	threshold := s.MinParticipants
	round1Done := len(s.FROSTCommitments) == threshold
	var readyList *messages.FROSTCommitmentList
	if round1Done {
		indices := make([]uint16, 0, len(s.FROSTCommitments))
		for idx := range s.FROSTCommitments {
			indices = append(indices, idx)
		}
		sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })
		comms := make([]messages.FROSTCommitment, len(indices))
		for i, idx := range indices {
			comms[i] = *s.FROSTCommitments[idx]
		}
		readyList = &messages.FROSTCommitmentList{
			SessionID:   append([]byte(nil), s.SessionID...),
			Commitments: comms,
		}
		s.FROSTCommitmentListReady = readyList
		if s.FROSTPartialSigs == nil {
			s.FROSTPartialSigs = make(map[uint16]*messages.FROSTPartialSig)
		}
	}
	s.FROSTMu.Unlock()
	if round1Done {
		s.Status = SessionStatusFROSTRound2
	}
	s.ParticipantMutex.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// handleFrostPartialSigHTTP implements POST /frost/partial-sig (FROST Round 2).
func (h *MessageHandlers) handleFrostPartialSigHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.Flow == nil || h.Flow.Coordinator == nil {
		http.Error(w, "session not initialized", http.StatusServiceUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body", http.StatusRequestEntityTooLarge)
		return
	}
	_ = r.Body.Close()

	msg, err := messages.DeserializeFROSTPartialSig(body)
	if err != nil {
		http.Error(w, "invalid partial signature payload", http.StatusBadRequest)
		return
	}

	s := h.Flow.Coordinator
	if !sessionIDEqual(msg.SessionID, s.SessionID) {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	if len(msg.ZI) == 0 {
		http.Error(w, "invalid z_i", http.StatusBadRequest)
		return
	}

	s.ParticipantMutex.Lock()
	if s.Status == SessionStatusCompleted {
		s.ParticipantMutex.Unlock()
		http.Error(w, "session signing already completed", http.StatusConflict)
		return
	}
	if s.IsExpired() {
		s.Status = SessionStatusCancelled
		s.ParticipantMutex.Unlock()
		http.Error(w, "session deadline exceeded", http.StatusGone)
		return
	}
	if s.Status != SessionStatusFROSTRound2 {
		s.ParticipantMutex.Unlock()
		http.Error(w, "session not collecting partial signatures", http.StatusConflict)
		return
	}

	// Authenticate the submitter: pseudonym_bytes must identify an admitted participant
	// whose coordinator-assigned FROST index matches msg.Index.
	if len(msg.PseudonymBytes) != 48 {
		s.ParticipantMutex.Unlock()
		http.Error(w, "missing or invalid pseudonym_bytes (must be 48 bytes)", http.StatusBadRequest)
		return
	}
	pseudonymKey := string(msg.PseudonymBytes)
	submitter, ok := s.Participants[pseudonymKey]
	if !ok {
		s.ParticipantMutex.Unlock()
		http.Error(w, "participant not admitted", http.StatusForbidden)
		return
	}
	if submitter.AssignedFROSTIndex != msg.Index {
		s.ParticipantMutex.Unlock()
		http.Error(w, "signer index does not match assigned index for this participant", http.StatusForbidden)
		return
	}

	s.FROSTMu.Lock()
	if s.FROSTPartialSigs == nil {
		s.FROSTPartialSigs = make(map[uint16]*messages.FROSTPartialSig)
	}
	if _, exists := s.FROSTPartialSigs[msg.Index]; exists {
		s.FROSTMu.Unlock()
		s.ParticipantMutex.Unlock()
		http.Error(w, "duplicate partial signature index", http.StatusConflict)
		return
	}
	if msg.Index < 1 || int(msg.Index) > s.MinParticipants {
		s.FROSTMu.Unlock()
		s.ParticipantMutex.Unlock()
		http.Error(w, "invalid signer index", http.StatusBadRequest)
		return
	}
	cm := *msg
	s.FROSTPartialSigs[msg.Index] = &cm

	threshold := s.MinParticipants
	round2Done := len(s.FROSTPartialSigs) == threshold
	s.FROSTMu.Unlock()
	s.ParticipantMutex.Unlock()

	if round2Done {
		if err := FinalizeDistributedFROSTSigning(s); err != nil {
			// Aggregation failed: cancel the session and record the error so
			// participants polling for the result receive a clear failure response.
			errMsg := fmt.Sprintf("FROST aggregation failed: %v", err)
			s.ResultMutex.Lock()
			s.LastResult = &messages.ResultDistribution{
				SessionID:   s.SessionID,
				Success:     false,
				Error:       errMsg,
				MPCFunction: "FROST-ristretto255-SHA512",
			}
			s.ResultMutex.Unlock()
			s.ParticipantMutex.Lock()
			s.Status = SessionStatusCancelled
			s.ParticipantMutex.Unlock()
			http.Error(w, errMsg, http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// handleFrostCommitmentListHTTP implements GET /frost/commitment-list?session_id=base64.
func (h *MessageHandlers) handleFrostCommitmentListHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.Flow == nil || h.Flow.Coordinator == nil {
		http.Error(w, "session not initialized", http.StatusServiceUnavailable)
		return
	}

	raw := r.URL.Query().Get("session_id")
	if raw == "" {
		http.Error(w, "missing session_id query parameter", http.StatusBadRequest)
		return
	}
	sid, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(sid) == 0 {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}

	s := h.Flow.Coordinator
	if !sessionIDEqual(sid, s.SessionID) {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}

	s.ParticipantMutex.RLock()
	st := s.Status
	s.ParticipantMutex.RUnlock()

	if st < SessionStatusFROSTRound2 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"waiting"}`))
		return
	}

	s.FROSTMu.Lock()
	list := s.FROSTCommitmentListReady
	s.FROSTMu.Unlock()
	if list == nil {
		http.Error(w, "commitment list unavailable", http.StatusInternalServerError)
		return
	}
	out, err := messages.SerializeFROSTCommitmentList(list)
	if err != nil {
		http.Error(w, "serialize commitment list", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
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

	// Classical credential issuance
	classicalKeyPair, ok := issuerKeyPair.(*classical.PSKeyPair)
	if !ok {
		return &messages.CredentialResponse{
			Success: false,
			Error:   "invalid classical issuer key pair type",
		}, errors.New("invalid classical issuer key pair type")
	}

	// Use the caller-supplied expiry when non-zero; otherwise fall back to a
	// 90-day default.  The old hardcoded 365-day value was policy, not protocol,
	// and must not be baked into the coordinator.
	expiryTime := req.ExpiryTime
	if expiryTime == 0 {
		expiryTime = time.Now().Add(90 * 24 * time.Hour).Unix()
	}
	cred, err := credential.IssueCredential(classicalKeyPair, req.UserID, req.Attributes, expiryTime, req.KeyShareIndex, req.SigningGroupID)
	if err != nil {
		return &messages.CredentialResponse{
			Success: false,
			Error:   fmt.Sprintf("failed to issue credential: %v", err),
		}, fmt.Errorf("failed to issue credential: %w", err)
	}

	credBytes, err := json.Marshal(cred)
	if err != nil {
		return &messages.CredentialResponse{
			Success: false,
			Error:   fmt.Sprintf("failed to serialize credential: %v", err),
		}, fmt.Errorf("failed to serialize credential: %w", err)
	}

	return &messages.CredentialResponse{
		Credential: credBytes,
		Success:    true,
	}, nil
}

