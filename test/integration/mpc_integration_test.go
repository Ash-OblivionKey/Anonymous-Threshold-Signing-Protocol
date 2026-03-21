package integration_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol"
	"umpc/internal/protocol/mpc"
)

// TestMPCIntegrationSum tests end-to-end MPC integration with sum function
func TestMPCIntegrationSum(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create protocol flow
	flow := protocol.NewProtocolFlow(issuerKeyPair)
	handlers := protocol.NewMessageHandlers(flow)
	transport := protocol.NewTransport()
	handlers.RegisterAllHandlers(transport)

	// Start server
	err = transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer transport.StopServer()

	time.Sleep(200 * time.Millisecond)
	port := transport.GetPort()
	if port == 0 {
		t.Fatal("Server port should be set")
	}

	baseURL := fmt.Sprintf("http://localhost:%d", port)
	transport.SetBaseURL(baseURL)

	// Initialize session with sum function
	sessionID := []byte("mpc_sum_test_session")
	announcement := &protocol.SessionAnnouncement{
		SessionID:       sessionID,
		MPCFunction:     string(mpc.MPCFunctionSum),
		MinParticipants: 2,
		MaxParticipants: 5,
		Deadline:        time.Now().Add(1 * time.Hour).Unix(),
	}

	annData, err := protocol.SerializeSessionAnnouncement(announcement)
	if err != nil {
		t.Fatalf("Failed to serialize announcement: %v", err)
	}

	annMsg := &protocol.Message{
		Type:      protocol.MessageTypeSessionAnnouncement,
		SessionID: sessionID,
		Payload:   annData,
		Timestamp: time.Now().UnixNano(),
	}

	_, err = transport.SendMessage(fmt.Sprintf("%s/message", baseURL), annMsg)
	if err != nil {
		t.Fatalf("Failed to send announcement: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	// Prepare participants and their inputs
	numParticipants := 2 // Start with 2 to avoid complexity
	participants := make([]struct {
		cred           *credential.Credential
		secretKey      [32]byte
		pseudonym      *classical.G1
		pseudonymBytes [48]byte
		input          []byte
		inputShares    []mpc.SecretShare
	}, numParticipants)

	// Generate inputs and secret shares
	for i := 0; i < numParticipants; i++ {
		// Issue credential for this participant
		userID := []byte(fmt.Sprintf("test_user_%d", i+1))
		attributes := []byte("authorized")
		expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
		cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
		if err != nil {
			t.Fatalf("Failed to issue credential for participant %d: %v", i+1, err)
		}
		participants[i].cred = cred
		participants[i].secretKey = cred.SecretKey

		// Derive pseudonym using the same sessionID but different secret keys (ensures uniqueness)
		_, derivData, err := pseudonym.DerivePseudonym(participants[i].secretKey, sessionID)
		if err != nil {
			t.Fatalf("Failed to derive pseudonym: %v", err)
		}
		participants[i].pseudonym = derivData.Pseudonym

		pidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
		if err != nil {
			t.Fatalf("Failed to convert pseudonym to bytes: %v", err)
		}
		copy(participants[i].pseudonymBytes[:], pidBytes[:48])

		// Generate input value
		participants[i].input = encodeFieldBytes(t, []byte{byte(i + 10), byte(i + 20), byte(i + 30)}) // Different inputs

		// Generate secret shares
		shares, err := mpc.GenerateSecretShares(participants[i].input, numParticipants)
		if err != nil {
			t.Fatalf("Failed to generate secret shares: %v", err)
		}
		participants[i].inputShares = shares
	}

	// Submit pseudonyms
	for i := 0; i < numParticipants; i++ {
		// Ensure pseudonym is set (not nil)
		if participants[i].pseudonym == nil {
			t.Fatalf("Participant %d pseudonym is nil", i)
		}

		// Re-serialize pseudonym bytes to ensure consistency
		pidBytes, err := classical.G1ToBytes(participants[i].pseudonym)
		if err != nil {
			t.Fatalf("Failed to convert pseudonym to bytes: %v", err)
		}
		copy(participants[i].pseudonymBytes[:], pidBytes[:48])

		if participants[i].cred == nil {
			t.Fatalf("Participant %d credential is nil", i)
		}

		// Generate ZK proofs
		credProof, err := zkproof.GenerateCredProof(participants[i].cred, participants[i].pseudonym, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate cred proof for participant %d: %v", i+1, err)
		}
		derivProof, err := zkproof.GenerateDerivProof(participants[i].secretKey, participants[i].pseudonym, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate deriv proof for participant %d: %v", i+1, err)
		}
		uniqueProof, err := zkproof.GenerateUniqueProof(participants[i].secretKey, participants[i].pseudonym, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate unique proof for participant %d: %v", i+1, err)
		}

		zkProof := &zkproof.ZKProof{
			CredProof:   *credProof,
			DerivProof:  *derivProof,
			UniqueProof: *uniqueProof,
		}

		zkProofBytes, err := protocol.SerializeZKProof(zkProof)
		if err != nil {
			t.Fatalf("Failed to serialize ZK proof for participant %d: %v", i+1, err)
		}

		submission := &protocol.PseudonymSubmission{
			Pseudonym:      participants[i].pseudonym,
			PseudonymBytes: participants[i].pseudonymBytes,
			SessionID:      sessionID, // Use original sessionID for submission
			Attributes:     participants[i].cred.Attributes,
			ExpiryTime:     participants[i].cred.ExpiryTime,
			ZKProof:        zkProofBytes,
		}

		subData, err := protocol.SerializePseudonymSubmission(submission)
		if err != nil {
			t.Fatalf("Failed to serialize submission: %v", err)
		}

		subMsg := &protocol.Message{
			Type:      protocol.MessageTypePseudonymSubmission,
			SessionID: sessionID,
			Payload:   subData,
			Timestamp: time.Now().UnixNano(),
		}

		responseMsg, err := transport.SendMessage(fmt.Sprintf("%s/message", baseURL), subMsg)
		if err != nil {
			t.Fatalf("Failed to send pseudonym submission: %v", err)
		}

		// Check if admission was successful
		if responseMsg != nil && responseMsg.Type == protocol.MessageTypeAdmissionResponse {
			var admissionResp protocol.AdmissionResponse
			if err := json.Unmarshal(responseMsg.Payload, &admissionResp); err == nil {
				if !admissionResp.Accepted {
					t.Logf("Participant %d admission rejected: %s", i, admissionResp.Reason)
				}
			}
		}

		time.Sleep(100 * time.Millisecond) // Increased delay to avoid race conditions
	}

	// Verify participants are admitted
	if flow.Coordinator.GetParticipantCount() < numParticipants {
		t.Errorf("Expected %d participants, got %d", numParticipants, flow.Coordinator.GetParticipantCount())
	}

	// Submit input shares
	for i := 0; i < numParticipants; i++ {
		// Each participant submits their share for each input
		for j := 0; j < numParticipants; j++ {
			// Participant i submits share j of their input
			inputShare, err := mpc.TagShareWithPseudonym(
				participants[j].inputShares[i], // Share i of participant j's input
				participants[j].pseudonym,
				participants[j].pseudonymBytes,
				sessionID,
			)
			if err != nil {
				t.Fatalf("Failed to tag share: %v", err)
			}

			inputSubmission := &protocol.InputSubmission{
				PseudonymBytes:    participants[j].pseudonymBytes,
				SessionID:         sessionID,
				ShareIndex:        inputShare.ShareIndex,
				ShareValue:        inputShare.ShareValue,
				ShareMAC:          inputShare.ShareMAC,
				CryptographicMode: protocol.CryptographicModeClassical,
			}

			inputData, err := json.Marshal(inputSubmission)
			if err != nil {
				t.Fatalf("Failed to serialize input: %v", err)
			}

			inputMsg := &protocol.Message{
				Type:      protocol.MessageTypeInputSubmission,
				SessionID: sessionID,
				Payload:   inputData,
				Timestamp: time.Now().UnixNano(),
			}

			_, err = transport.SendMessage(fmt.Sprintf("%s/message", baseURL), inputMsg)
			if err != nil {
				t.Fatalf("Failed to send input submission: %v", err)
			}

			time.Sleep(20 * time.Millisecond)
		}
	}

	time.Sleep(200 * time.Millisecond)

	// Execute MPC
	result, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}

	if result == nil {
		t.Fatal("MPC result should not be nil")
	}

	if !result.Success {
		t.Errorf("MPC execution should succeed, got error: %s", result.Error)
	}

	// Verify result distribution
	distResult, err := protocol.DistributeResult(result, flow.Coordinator)
	if err != nil {
		t.Errorf("Failed to distribute result: %v", err)
	}
	if distResult != nil && distResult.DeliveredCount == 0 {
		t.Error("No results delivered")
	}

	// Verify result verification hash
	if len(result.VerificationHash) == 0 {
		t.Error("Result should have verification hash")
	}

	// Verify participant count matches
	if result.ParticipantCount != numParticipants {
		t.Errorf("Participant count mismatch: expected %d, got %d", numParticipants, result.ParticipantCount)
	}

	t.Logf("MPC sum execution successful: Result=%v, Participants=%d", result.Result, result.ParticipantCount)
}

// TestMPCIntegrationAverage tests end-to-end MPC integration with average function
func TestMPCIntegrationAverage(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair)
	handlers := protocol.NewMessageHandlers(flow)
	transport := protocol.NewTransport()
	handlers.RegisterAllHandlers(transport)

	err = transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer transport.StopServer()

	time.Sleep(200 * time.Millisecond)
	port := transport.GetPort()
	baseURL := fmt.Sprintf("http://localhost:%d", port)
	transport.SetBaseURL(baseURL)

	// Initialize session with average function
	sessionID := []byte("mpc_avg_test_session")
	announcement := &protocol.SessionAnnouncement{
		SessionID:       sessionID,
		MPCFunction:     string(mpc.MPCFunctionAverage),
		MinParticipants: 2,
		MaxParticipants: 5,
		Deadline:        time.Now().Add(1 * time.Hour).Unix(),
	}

	annData, _ := protocol.SerializeSessionAnnouncement(announcement)
	annMsg := &protocol.Message{
		Type:      protocol.MessageTypeSessionAnnouncement,
		SessionID: sessionID,
		Payload:   annData,
		Timestamp: time.Now().UnixNano(),
	}

	transport.SendMessage(fmt.Sprintf("%s/message", baseURL), annMsg)
	time.Sleep(100 * time.Millisecond)

	// Add 2 participants using helper function
	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

	// Verify participant count
	participantCount := flow.Coordinator.GetParticipantCount()
	if participantCount < 2 {
		t.Fatalf("Expected at least 2 participants, got %d", participantCount)
	}

	// Submit inputs using helper function - each participant submits all shares
	inputs := [][]byte{{10}, {20}}
	submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

	// Execute MPC
	result, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}

	if !result.Success {
		t.Errorf("MPC execution should succeed, got error: %s", result.Error)
	}

	if result.MPCFunction != string(mpc.MPCFunctionAverage) {
		t.Errorf("MPC function mismatch: expected %s, got %s", mpc.MPCFunctionAverage, result.MPCFunction)
	}

	t.Logf("MPC average execution successful: Result=%v", result.Result)
}

// TestMPCResultVerification tests result verification
func TestMPCResultVerification(t *testing.T) {
	result := []byte("test_result_12345")
	participantCount := 5
	sessionID := []byte("test_session")
	mpcFunc := mpc.MPCFunctionSum

	// Create verification
	verification, err := mpc.CreateResultVerification(result, participantCount, sessionID, mpcFunc)
	if err != nil {
		t.Fatalf("Failed to create verification: %v", err)
	}

	// Verify correct result
	err = mpc.VerifyResult(result, verification)
	if err != nil {
		t.Errorf("Verification failed for correct result: %v", err)
	}

	// Verify tampered result fails
	tamperedResult := []byte("tampered_result")
	err = mpc.VerifyResult(tamperedResult, verification)
	if err == nil {
		t.Error("Verification should fail for tampered result")
	}
}

// TestMPCResultDistribution tests result distribution to participants
func TestMPCResultDistribution(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair)
	handlers := protocol.NewMessageHandlers(flow)
	transport := protocol.NewTransport()
	handlers.RegisterAllHandlers(transport)

	err = transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer transport.StopServer()

	time.Sleep(200 * time.Millisecond)
	port := transport.GetPort()
	baseURL := fmt.Sprintf("http://localhost:%d", port)
	transport.SetBaseURL(baseURL)

	sessionID := []byte("distribution_test_session")
	announcement := &protocol.SessionAnnouncement{
		SessionID:       sessionID,
		MPCFunction:     string(mpc.MPCFunctionSum),
		MinParticipants: 2,
		MaxParticipants: 5,
		Deadline:        time.Now().Add(1 * time.Hour).Unix(),
	}

	annData, _ := protocol.SerializeSessionAnnouncement(announcement)
	annMsg := &protocol.Message{
		Type:      protocol.MessageTypeSessionAnnouncement,
		SessionID: sessionID,
		Payload:   annData,
		Timestamp: time.Now().UnixNano(),
	}

	transport.SendMessage(fmt.Sprintf("%s/message", baseURL), annMsg)
	time.Sleep(100 * time.Millisecond)

	// Add 2 participants using helper function
	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

	// Verify participant count
	participantCount := flow.Coordinator.GetParticipantCount()
	if participantCount < 2 {
		t.Fatalf("Expected at least 2 participants, got %d", participantCount)
	}

	// Submit inputs using helper function - each participant submits all shares
	inputs := [][]byte{{10}, {20}}
	submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

	// Execute MPC
	result, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}

	// Test result distribution
	distResult, err := protocol.DistributeResult(result, flow.Coordinator)
	if err != nil {
		t.Errorf("Failed to distribute result: %v", err)
	}

	if distResult != nil {
		if distResult.TotalRecipients != 2 {
			t.Errorf("Expected 2 recipients, got %d", distResult.TotalRecipients)
		}
		if distResult.DeliveredCount != 2 {
			t.Errorf("Expected 2 delivered, got %d", distResult.DeliveredCount)
		}
	}

	// Test getting recipients
	recipients, err := protocol.GetResultRecipients(flow.Coordinator)
	if err != nil {
		t.Errorf("Failed to get recipients: %v", err)
	}

	if len(recipients) != 2 {
		t.Errorf("Expected 2 recipients, got %d", len(recipients))
	}

	// Verify recipients structure
	for i, recipient := range recipients {
		if recipient.CryptographicMode != protocol.CryptographicModeClassical {
			t.Errorf("Recipient %d: Expected classical mode, got %v", i, recipient.CryptographicMode)
		}
		if recipient.PseudonymBytes == [48]byte{} {
			t.Errorf("Recipient %d: PseudonymBytes should not be empty", i)
		}
	}

	t.Logf("Result distribution successful: Recipients=%d, Delivered=%d", len(recipients), distResult.DeliveredCount)
}
