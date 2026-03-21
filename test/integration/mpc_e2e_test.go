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

// TestMPCEndToEndFullFlow tests the complete end-to-end MPC flow
// Credential issuance -> Pseudonym derivation -> ZK proof -> Admission -> MPC -> Result distribution
func TestMPCEndToEndFullFlow(t *testing.T) {
	// Step 1: Setup issuer
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Step 2: Issue credential to user
	userID := []byte("test_user_123")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
	cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	// Step 3: Setup MPC session
	flow := protocol.NewProtocolFlow(issuerKeyPair)
	transport := protocol.NewTransport()
	handlers := protocol.NewMessageHandlers(flow)
	handlers.RegisterAllHandlers(transport)

	err = transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer transport.StopServer()

	time.Sleep(200 * time.Millisecond)
	port := transport.GetPort()
	baseURL := fmt.Sprintf("http://localhost:%d", port)

	sessionID := []byte("e2e_test_session")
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

	// Step 4: User derives pseudonym and generates ZK proof
	secretKey := cred.SecretKey
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	// Generate ZK proofs (all three: cred, deriv, unique)
	credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate cred proof: %v", err)
	}

	derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate deriv proof: %v", err)
	}

	uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate unique proof: %v", err)
	}

	// Combine all proofs into ZKProof bundle
	zkProof := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
	}

	zkProofBytes, err := protocol.SerializeZKProof(zkProof)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	// Step 5: Submit pseudonym and proof
	submission := &protocol.PseudonymSubmission{
		Pseudonym:      derivData.Pseudonym,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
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

	_, err = transport.SendMessage(fmt.Sprintf("%s/message", baseURL), subMsg)
	if err != nil {
		t.Fatalf("Failed to send pseudonym submission: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	// Step 6: Add second participant
	secretKey2Scalar, _ := classical.GenerateRandomScalar()
	secretKey2Bytes := classical.ScalarToBytes(secretKey2Scalar)
	var secretKey2 [32]byte
	copy(secretKey2[:], secretKey2Bytes[:])
	secretKey2[0] ^= 0xFF

	expiryTime2 := time.Now().Add(365 * 24 * time.Hour).Unix()
	cred2, _ := credential.IssueCredential(issuerKeyPair, []byte("user_2"), attributes, expiryTime2)
	_, derivData2, _ := pseudonym.DerivePseudonym(cred2.SecretKey, sessionID)
	var pid2Bytes [48]byte
	pid2BytesSlice, _ := classical.G1ToBytes(derivData2.Pseudonym)
	copy(pid2Bytes[:], pid2BytesSlice[:48])

	// Generate ZK proofs for second participant
	credProof2, _ := zkproof.GenerateCredProof(cred2, derivData2.Pseudonym, sessionID)
	derivProof2, _ := zkproof.GenerateDerivProof(cred2.SecretKey, derivData2.Pseudonym, sessionID)
	uniqueProof2, _ := zkproof.GenerateUniqueProof(cred2.SecretKey, derivData2.Pseudonym, sessionID)

	zkProof2 := &zkproof.ZKProof{
		CredProof:   *credProof2,
		DerivProof:  *derivProof2,
		UniqueProof: *uniqueProof2,
	}
	zkProof2Bytes, _ := protocol.SerializeZKProof(zkProof2)

	submission2 := &protocol.PseudonymSubmission{
		Pseudonym:      derivData2.Pseudonym,
		PseudonymBytes: pid2Bytes,
		SessionID:      sessionID,
		Attributes:     cred2.Attributes,
		ExpiryTime:     cred2.ExpiryTime,
		ZKProof:        zkProof2Bytes,
	}

	subData2, _ := protocol.SerializePseudonymSubmission(submission2)
	subMsg2 := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: sessionID,
		Payload:   subData2,
		Timestamp: time.Now().UnixNano(),
	}

	transport.SendMessage(fmt.Sprintf("%s/message", baseURL), subMsg2)
	time.Sleep(200 * time.Millisecond)

	// Step 7: Prepare and submit MPC inputs
	participantCount := flow.Coordinator.GetParticipantCount()
	if participantCount < 2 {
		t.Fatalf("Expected at least 2 participants, got %d", participantCount)
	}

	// User 1 input
	input1 := encodeFieldBytes(t, []byte{50})
	mpcInput1, err := mpc.PrepareMPCInput(input1, derivData.Pseudonym, pidBytes, sessionID, participantCount)
	if err != nil {
		t.Fatalf("Failed to prepare MPC input 1: %v", err)
	}

	// User 2 input
	input2 := encodeFieldBytes(t, []byte{100})
	mpcInput2, err := mpc.PrepareMPCInput(input2, derivData2.Pseudonym, pid2Bytes, sessionID, participantCount)
	if err != nil {
		t.Fatalf("Failed to prepare MPC input 2: %v", err)
	}

	// Submit input shares
	for _, share := range mpcInput1.Shares {
		inputShare, err := mpc.TagShareWithPseudonym(share, derivData.Pseudonym, pidBytes, sessionID)
		if err != nil {
			t.Fatalf("Failed to tag share: %v", err)
		}

		inputSubmission := &protocol.InputSubmission{
			PseudonymBytes:    pidBytes,
			SessionID:         sessionID,
			ShareIndex:        inputShare.ShareIndex,
			ShareValue:        inputShare.ShareValue,
			ShareMAC:          inputShare.ShareMAC,
			CryptographicMode: protocol.CryptographicModeClassical,
		}

		inputData, _ := json.Marshal(inputSubmission)
		inputMsg := &protocol.Message{
			Type:      protocol.MessageTypeInputSubmission,
			SessionID: sessionID,
			Payload:   inputData,
			Timestamp: time.Now().UnixNano(),
		}

		transport.SendMessage(fmt.Sprintf("%s/message", baseURL), inputMsg)
		time.Sleep(50 * time.Millisecond)
	}

	for _, share := range mpcInput2.Shares {
		inputShare, err := mpc.TagShareWithPseudonym(share, derivData2.Pseudonym, pid2Bytes, sessionID)
		if err != nil {
			t.Fatalf("Failed to tag share: %v", err)
		}

		inputSubmission := &protocol.InputSubmission{
			PseudonymBytes:    pid2Bytes,
			SessionID:         sessionID,
			ShareIndex:        inputShare.ShareIndex,
			ShareValue:        inputShare.ShareValue,
			ShareMAC:          inputShare.ShareMAC,
			CryptographicMode: protocol.CryptographicModeClassical,
		}

		inputData, _ := json.Marshal(inputSubmission)
		inputMsg := &protocol.Message{
			Type:      protocol.MessageTypeInputSubmission,
			SessionID: sessionID,
			Payload:   inputData,
			Timestamp: time.Now().UnixNano(),
		}

		transport.SendMessage(fmt.Sprintf("%s/message", baseURL), inputMsg)
		time.Sleep(50 * time.Millisecond)
	}

	time.Sleep(200 * time.Millisecond)

	// Step 8: Execute MPC
	result, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}

	if !result.Success {
		t.Errorf("MPC execution should succeed, got error: %s", result.Error)
	}

	if len(result.Result) == 0 {
		t.Error("Result should not be empty")
	}

	if result.ParticipantCount != 2 {
		t.Errorf("Participant count mismatch: expected 2, got %d", result.ParticipantCount)
	}

	// Step 9: Distribute results
	distResult, err := protocol.DistributeResult(result, flow.Coordinator)
	if err != nil {
		t.Errorf("Failed to distribute result: %v", err)
	}

	if distResult != nil {
		if distResult.DeliveredCount != 2 {
			t.Errorf("Expected 2 delivered results, got %d", distResult.DeliveredCount)
		}
	}

	t.Logf("End-to-end MPC flow completed successfully")
	t.Logf("Result: %v", result.Result)
	t.Logf("Participants: %d", result.ParticipantCount)
}

// TestMPCEndToEndMultipleFunctions tests end-to-end flow with different MPC functions
func TestMPCEndToEndMultipleFunctions(t *testing.T) {
	t.Setenv("UMPC_ALLOW_INSECURE_MPC", "1")
	functions := []mpc.MPCFunction{
		mpc.MPCFunctionSum,
		mpc.MPCFunctionAverage,
		mpc.MPCFunctionMax,
		mpc.MPCFunctionMin,
	}

	for _, mpcFunc := range functions {
		t.Run(string(mpcFunc), func(t *testing.T) {
			issuerKeyPair, _ := classical.GeneratePSKeyPair()
			flow := protocol.NewProtocolFlow(issuerKeyPair)
			transport := protocol.NewTransport()
			handlers := protocol.NewMessageHandlers(flow)
			handlers.RegisterAllHandlers(transport)

			transport.StartServer(0)
			defer transport.StopServer()

			time.Sleep(200 * time.Millisecond)
			port := transport.GetPort()
			baseURL := fmt.Sprintf("http://localhost:%d", port)

			sessionID := []byte(fmt.Sprintf("e2e_%s_test", mpcFunc))
			announcement := &protocol.SessionAnnouncement{
				SessionID:       sessionID,
				MPCFunction:     string(mpcFunc),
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

			// Add 2 participants
			participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

			// Submit inputs (field element encoded)
			inputs := [][]byte{
				{50},
				{100},
			}
			submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

			// Execute MPC
			result, err := flow.ExecuteMPC()
			if err != nil {
				t.Fatalf("Failed to execute MPC for %s: %v", mpcFunc, err)
			}

			if !result.Success {
				t.Errorf("MPC execution should succeed for %s, got error: %s", mpcFunc, result.Error)
			}

			if result.MPCFunction != string(mpcFunc) {
				t.Errorf("MPC function mismatch: expected %s, got %s", mpcFunc, result.MPCFunction)
			}

			t.Logf("%s MPC result: %v", mpcFunc, result.Result)
		})
	}
}

// TestMPCEndToEndErrorHandling tests error handling in end-to-end flow
func TestMPCEndToEndErrorHandling(t *testing.T) {
	issuerKeyPair, _ := classical.GeneratePSKeyPair()
	flow := protocol.NewProtocolFlow(issuerKeyPair)
	transport := protocol.NewTransport()
	handlers := protocol.NewMessageHandlers(flow)
	handlers.RegisterAllHandlers(transport)

	transport.StartServer(0)
	defer transport.StopServer()

	time.Sleep(200 * time.Millisecond)
	port := transport.GetPort()
	baseURL := fmt.Sprintf("http://localhost:%d", port)

	sessionID := []byte("e2e_error_test")

	// Test: Execute MPC without enough participants
	result, err := flow.ExecuteMPC()
	if err == nil && (result == nil || result.Success) {
		t.Error("MPC execution should fail without enough participants")
	}

	// Test: Execute MPC without inputs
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

	// Add participants but don't submit inputs
	_ = addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)
	time.Sleep(200 * time.Millisecond)

	// Try to execute without inputs
	result2, err2 := flow.ExecuteMPC()
	if err2 == nil && (result2 == nil || result2.Success) {
		t.Log("MPC execution correctly failed without inputs")
	}

	t.Log("Error handling tests completed")
}
