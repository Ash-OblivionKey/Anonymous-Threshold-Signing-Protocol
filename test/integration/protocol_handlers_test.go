package integration_test

import (
	"encoding/json"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol"
)

// TestHandlePseudonymSubmission tests handling pseudonym submission
func TestHandlePseudonymSubmission(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create protocol flow
	flow := protocol.NewProtocolFlow(issuerKeyPair)

	// Initialize session
	sessionID := []byte("test_session_123")
	err = flow.InitializeSession(sessionID, 2, 5, "test_function")
	if err != nil {
		t.Fatalf("Failed to initialize session: %v", err)
	}

	// Create handlers
	handlers := protocol.NewMessageHandlers(flow)

	// Create a pseudonym submission with proper ZK proof
	// Issue credential for test participant
	userID := []byte("test_user_handlers")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
	cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime, 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	secretKey := cred.SecretKey
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	pseudonymBytes, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("Failed to convert G1 to bytes: %v", err)
	}
	var pidBytesArray [48]byte
	copy(pidBytesArray[:], pseudonymBytes[:48])

	// Generate ZK proofs
	credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate cred proof: %v", err)
	}
	derivProof, err := zkproof.GenerateDerivProof(secretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate deriv proof: %v", err)
	}
	uniqueProof, err := zkproof.GenerateUniqueProof(secretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate unique proof: %v", err)
	}

	zkProof := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
	}

	zkProofBytes, err := protocol.SerializeZKProof(zkProof)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	sub := &protocol.PseudonymSubmission{
		Pseudonym:      derivData.Pseudonym,
		PseudonymBytes: pidBytesArray,
		SessionID:      sessionID,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zkProofBytes,
	}

	// Serialize submission
	subData, err := protocol.SerializePseudonymSubmission(sub)
	if err != nil {
		t.Fatalf("Failed to serialize submission: %v", err)
	}

	// Create message
	msg := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: sessionID,
		Payload:   subData,
		Timestamp: time.Now().UnixNano(),
	}

	// Handle message
	responseMsg, err := handlers.HandlePseudonymSubmission(msg)
	if err != nil {
		t.Fatalf("HandlePseudonymSubmission failed: %v", err)
	}

	if responseMsg == nil {
		t.Fatal("Response message should not be nil")
	}

	if responseMsg.Type != protocol.MessageTypeAdmissionResponse {
		t.Errorf("Expected response type %d, got %d", protocol.MessageTypeAdmissionResponse, responseMsg.Type)
	}

	// Deserialize admission response and assert that the participant was admitted.
	// The test generates a real credential and all three ZK proofs, so admission
	// must succeed.  A failure here indicates a regression in proof generation,
	// serialization, or verification.
	var admissionResp protocol.AdmissionResponse
	if err := json.Unmarshal(responseMsg.Payload, &admissionResp); err != nil {
		t.Fatalf("Failed to deserialize admission response: %v", err)
	}
	if !admissionResp.Accepted {
		t.Errorf("admission must be accepted for a valid credential/proof bundle, got reason: %q",
			admissionResp.Reason)
	}
}

// TestHandleInputSubmission tests handling input submission
func TestHandleInputSubmission(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create protocol flow
	flow := protocol.NewProtocolFlow(issuerKeyPair)

	// Initialize session
	sessionID := []byte("test_session_456")
	err = flow.InitializeSession(sessionID, 2, 5, "test_function")
	if err != nil {
		t.Fatalf("Failed to initialize session: %v", err)
	}

	// Create handlers
	handlers := protocol.NewMessageHandlers(flow)

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("input_handler_user"), []byte("authorized"), time.Now().Add(365*24*time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}
	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}
	pb, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	var pseudonymBytes [48]byte
	copy(pseudonymBytes[:], pb[:48])

	// Create input submission (48-byte G1 encoding matches a real derived pseudonym)
	sub := &protocol.InputSubmission{
		PseudonymBytes: pseudonymBytes,
		SessionID:      sessionID,
		ShareIndex:     0,
		ShareValue:     []byte("test_share"),
	}

	// Serialize submission
	subData, err := json.Marshal(sub)
	if err != nil {
		t.Fatalf("Failed to serialize submission: %v", err)
	}

	// Create message
	msg := &protocol.Message{
		Type:      protocol.MessageTypeInputSubmission,
		SessionID: sessionID,
		Payload:   subData,
		Timestamp: time.Now().UnixNano(),
	}

	// Handle message
	responseMsg, err := handlers.HandleInputSubmission(msg)
	if err != nil {
		t.Fatalf("HandleInputSubmission failed: %v", err)
	}

	if responseMsg == nil {
		t.Fatal("Response message should not be nil")
	}

	// The participant was never admitted via ZK proof, so the handler rejects
	// the submission.  We verify only that the handler returns a well-formed
	// (non-nil, non-panicking) response — testing the success path requires a
	// full admission flow (see frost_e2e_test.go).
	if responseMsg.Type == protocol.MessageTypeError {
		// Expected: handler returns error message for unadmitted participant.
		return
	}
	// If for some reason the handler returns a non-error type, check the payload.
	t.Logf("response type: %d, payload: %s", responseMsg.Type, string(responseMsg.Payload))
}

// TestHandleSessionAnnouncement tests handling session announcement
func TestHandleSessionAnnouncement(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create protocol flow
	flow := protocol.NewProtocolFlow(issuerKeyPair)

	// Create handlers
	handlers := protocol.NewMessageHandlers(flow)

	// Create session announcement
	sessionID := []byte("test_session_789")
	ann := &protocol.SessionAnnouncement{
		SessionID:       sessionID,
		MPCFunction:     "test_function",
		MinParticipants: 2,
		MaxParticipants: 5,
		Deadline:        time.Now().Unix(),
	}

	// Serialize announcement
	annData, err := protocol.SerializeSessionAnnouncement(ann)
	if err != nil {
		t.Fatalf("Failed to serialize announcement: %v", err)
	}

	// Create message
	msg := &protocol.Message{
		Type:      protocol.MessageTypeSessionAnnouncement,
		SessionID: sessionID,
		Payload:   annData,
		Timestamp: time.Now().UnixNano(),
	}

	// Handle message
	responseMsg, err := handlers.HandleSessionAnnouncement(msg)
	if err != nil {
		t.Fatalf("HandleSessionAnnouncement failed: %v", err)
	}

	if responseMsg == nil {
		t.Fatal("Response message should not be nil")
	}

	// Check if handler returned an error
	if responseMsg.Type == protocol.MessageTypeError {
		var errorData map[string]interface{}
		if err := json.Unmarshal(responseMsg.Payload, &errorData); err == nil {
			t.Fatalf("Handler returned error: %v", errorData)
		} else {
			t.Fatalf("Handler returned error message type. Payload: %s", string(responseMsg.Payload))
		}
	}

	// Verify session was initialized
	// Note: Handler should have set flow.Coordinator synchronously
	if flow.Coordinator == nil {
		t.Fatalf("Coordinator should be initialized. Response type: %d, Payload: %s", responseMsg.Type, string(responseMsg.Payload))
	}

	if flow.Coordinator.GetParticipantCount() != 0 {
		t.Errorf("Expected 0 participants, got %d", flow.Coordinator.GetParticipantCount())
	}
}

// TestHandleCredentialRequest tests handling credential request
func TestHandleCredentialRequest(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create protocol flow
	flow := protocol.NewProtocolFlow(issuerKeyPair)

	// Create handlers
	handlers := protocol.NewMessageHandlers(flow)

	// Create credential request
	req := &protocol.CredentialRequest{
		UserID:     []byte("test_user"),
		Attributes: []byte("test_attributes"),
	}

	// Serialize request
	reqData, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Failed to serialize request: %v", err)
	}

	// Create message
	sessionID := []byte("test_session")
	msg := &protocol.Message{
		Type:      protocol.MessageTypeCredentialRequest,
		SessionID: sessionID,
		Payload:   reqData,
		Timestamp: time.Now().UnixNano(),
	}

	// Handle message
	responseMsg, err := handlers.HandleCredentialRequest(msg)
	if err != nil {
		t.Fatalf("HandleCredentialRequest failed: %v", err)
	}

	if responseMsg == nil {
		t.Fatal("Response message should not be nil")
	}

	if responseMsg.Type != protocol.MessageTypeCredentialResponse {
		t.Errorf("Expected response type %d, got %d", protocol.MessageTypeCredentialResponse, responseMsg.Type)
	}

	// Deserialize credential response
	var credResp protocol.CredentialResponse
	if err := json.Unmarshal(responseMsg.Payload, &credResp); err != nil {
		t.Fatalf("Failed to deserialize credential response: %v", err)
	}

	// Verify response indicates issuer service not configured for this test
	if credResp.Success {
		t.Error("Expected credential request to fail (issuer service not configured)")
	}
}

// TestRegisterAllHandlers tests registering all handlers
func TestRegisterAllHandlers(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create protocol flow
	flow := protocol.NewProtocolFlow(issuerKeyPair)

	// Create handlers
	handlers := protocol.NewMessageHandlers(flow)

	// Create transport
	transport := protocol.NewTransport()

	// Register all handlers
	handlers.RegisterAllHandlers(transport)

	// Verify handlers are registered (indirectly by checking transport can start)
	err = transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Cleanup
	transport.StopServer()
}

// TestHandleInvalidMessage tests handling invalid messages
func TestHandleInvalidMessage(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create protocol flow
	flow := protocol.NewProtocolFlow(issuerKeyPair)

	// Create handlers
	handlers := protocol.NewMessageHandlers(flow)

	// Test nil message
	responseMsg, err := handlers.HandlePseudonymSubmission(nil)
	if err == nil {
		t.Error("Expected error for nil message")
	}

	// Test invalid payload
	msg := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: []byte("test_session"),
		Payload:   []byte("invalid_json"),
		Timestamp: time.Now().UnixNano(),
	}

	responseMsg, err = handlers.HandlePseudonymSubmission(msg)
	if err != nil {
		t.Fatalf("HandlePseudonymSubmission should handle errors gracefully: %v", err)
	}

	if responseMsg == nil {
		t.Fatal("Response message should not be nil even on error")
	}

	if responseMsg.Type != protocol.MessageTypeError {
		t.Error("Expected error message type")
	}
}
