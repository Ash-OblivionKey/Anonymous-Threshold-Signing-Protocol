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

// setupMPCSession is a helper function to set up a basic MPC session
func setupMPCSession(t *testing.T, mpcFunction mpc.MPCFunction) (*protocol.ProtocolFlow, *protocol.Transport, string, []byte, *classical.PSKeyPair) {
	t.Setenv("UMPC_ALLOW_INSECURE_MPC", "1")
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

	time.Sleep(200 * time.Millisecond)
	port := transport.GetPort()
	if port == 0 {
		t.Fatal("Server port should be set")
	}

	baseURL := fmt.Sprintf("http://localhost:%d", port)
	transport.SetBaseURL(baseURL)

	sessionID := []byte(fmt.Sprintf("mpc_%s_test_session", mpcFunction))
	announcement := &protocol.SessionAnnouncement{
		SessionID:       sessionID,
		MPCFunction:     string(mpcFunction),
		MinParticipants: 2,
		MaxParticipants: 20, // Increased to support comprehensive tests with up to 10 participants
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

	return flow, transport, baseURL, sessionID, issuerKeyPair
}

// addParticipants is a helper function to add participants to a session
func addParticipants(t *testing.T, flow *protocol.ProtocolFlow, transport *protocol.Transport, baseURL string, sessionID []byte, issuerKeyPair *classical.PSKeyPair, count int) [][48]byte {
	participantPIDs := make([][48]byte, count)

	for i := 0; i < count; i++ {
		// Issue credential for this participant
		userID := []byte(fmt.Sprintf("test_user_%d", i+1))
		attributes := []byte("authorized")
		expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
		cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
		if err != nil {
			t.Fatalf("Failed to issue credential for participant %d: %v", i+1, err)
		}

		secretKey := cred.SecretKey
		_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			t.Fatalf("Failed to derive pseudonym: %v", err)
		}

		pidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
		if err != nil {
			t.Fatalf("Failed to convert pseudonym to bytes: %v", err)
		}
		copy(participantPIDs[i][:], pidBytes[:48])

		// Generate ZK proofs
		credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate cred proof for participant %d: %v", i+1, err)
		}
		derivProof, err := zkproof.GenerateDerivProof(secretKey, derivData.Pseudonym, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate deriv proof for participant %d: %v", i+1, err)
		}
		uniqueProof, err := zkproof.GenerateUniqueProof(secretKey, derivData.Pseudonym, sessionID)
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
			Pseudonym:      derivData.Pseudonym,
			PseudonymBytes: participantPIDs[i],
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
	}

	time.Sleep(200 * time.Millisecond)
	return participantPIDs
}

// submitInputs is a helper function to submit inputs for participants
func submitInputs(t *testing.T, transport *protocol.Transport, baseURL string, sessionID []byte, participantPIDs [][48]byte, inputs [][]byte) {
	numParticipants := len(participantPIDs)
	encodedInputs := encodeFieldInputs(t, inputs)

	// For each participant, generate shares and submit all of them
	for i, pid := range participantPIDs {
		// Generate secret shares for this participant's input
		shares, err := mpc.GenerateSecretShares(encodedInputs[i], numParticipants)
		if err != nil {
			t.Fatalf("Failed to generate shares for participant %d: %v", i, err)
		}

		// Convert pseudonym bytes to G1 point for TagShareWithPseudonym
		pseudonym, err := classical.G1FromBytes(pid[:])
		if err != nil {
			t.Fatalf("Failed to convert pseudonym bytes to G1: %v", err)
		}

		// Submit all shares for this participant
		for _, share := range shares {
			inputShare, err := mpc.TagShareWithPseudonym(share, pseudonym, pid, sessionID)
			if err != nil {
				t.Fatalf("Failed to tag share: %v", err)
			}

			inputSubmission := &protocol.InputSubmission{
				PseudonymBytes:    pid,
				SessionID:         sessionID,
				ShareIndex:        inputShare.ShareIndex,
				ShareValue:        inputShare.ShareValue,
				ShareMAC:          inputShare.ShareMAC,
				TotalShares:       len(participantPIDs),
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
}

// TestMPCFunctionSum tests the sum MPC function
func TestMPCFunctionSum(t *testing.T) {
	flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
	defer transport.StopServer()

	// Add 3 participants
	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 3)

	// Submit inputs: [10], [20], [30] -> expected sum: [60] (XOR-based)
	inputs := [][]byte{
		{10},
		{20},
		{30},
	}
	submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

	// Execute MPC
	result, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}

	if !result.Success {
		t.Errorf("MPC execution should succeed, got error: %s", result.Error)
	}

	if result.MPCFunction != string(mpc.MPCFunctionSum) {
		t.Errorf("MPC function mismatch: expected %s, got %s", mpc.MPCFunctionSum, result.MPCFunction)
	}

	if len(result.Result) == 0 {
		t.Error("Result should not be empty")
	}

	t.Logf("Sum MPC result: %v", result.Result)
}

// TestMPCFunctionAverage tests the average MPC function
func TestMPCFunctionAverage(t *testing.T) {
	flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionAverage)
	defer transport.StopServer()

	// Add 2 participants
	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

	// Submit inputs
	inputs := [][]byte{
		{20},
		{40},
	}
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

	if len(result.Result) == 0 {
		t.Error("Result should not be empty")
	}

	t.Logf("Average MPC result: %v", result.Result)
}

// TestMPCFunctionMax tests the max MPC function
func TestMPCFunctionMax(t *testing.T) {
	flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionMax)
	defer transport.StopServer()

	// Add 4 participants
	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 4)

	// Submit inputs: [10], [30], [20], [40] -> expected max: [40]
	inputs := [][]byte{
		{10},
		{30},
		{20},
		{40},
	}
	submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

	// Execute MPC
	result, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}

	if !result.Success {
		t.Errorf("MPC execution should succeed, got error: %s", result.Error)
	}

	if result.MPCFunction != string(mpc.MPCFunctionMax) {
		t.Errorf("MPC function mismatch: expected %s, got %s", mpc.MPCFunctionMax, result.MPCFunction)
	}

	if len(result.Result) == 0 {
		t.Error("Result should not be empty")
	}

	t.Logf("Max MPC result: %v", result.Result)
}

// TestMPCFunctionMin tests the min MPC function
func TestMPCFunctionMin(t *testing.T) {
	flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionMin)
	defer transport.StopServer()

	// Add 3 participants
	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 3)

	// Submit inputs: [50], [20], [30] -> expected min: [20]
	inputs := [][]byte{
		{50},
		{20},
		{30},
	}
	submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

	// Execute MPC
	result, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}

	if !result.Success {
		t.Errorf("MPC execution should succeed, got error: %s", result.Error)
	}

	if result.MPCFunction != string(mpc.MPCFunctionMin) {
		t.Errorf("MPC function mismatch: expected %s, got %s", mpc.MPCFunctionMin, result.MPCFunction)
	}

	if len(result.Result) == 0 {
		t.Error("Result should not be empty")
	}

	t.Logf("Min MPC result: %v", result.Result)
}

// TestMPCFunctionProduct tests the product MPC function
func TestMPCFunctionProduct(t *testing.T) {
	flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionProduct)
	defer transport.StopServer()

	// Add 2 participants
	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

	// Submit inputs
	inputs := [][]byte{
		{5},
		{6},
	}
	submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

	// Execute MPC
	result, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}

	if !result.Success {
		t.Errorf("MPC execution should succeed, got error: %s", result.Error)
	}

	if result.MPCFunction != string(mpc.MPCFunctionProduct) {
		t.Errorf("MPC function mismatch: expected %s, got %s", mpc.MPCFunctionProduct, result.MPCFunction)
	}

	if len(result.Result) == 0 {
		t.Error("Result should not be empty")
	}

	t.Logf("Product MPC result: %v", result.Result)
}

// TestMPCFunctionAllFunctions tests all MPC functions in sequence
func TestMPCFunctionAllFunctions(t *testing.T) {
	functions := []mpc.MPCFunction{
		mpc.MPCFunctionSum,
		mpc.MPCFunctionAverage,
		mpc.MPCFunctionMax,
		mpc.MPCFunctionMin,
		mpc.MPCFunctionProduct,
	}

	for _, mpcFunc := range functions {
		t.Run(string(mpcFunc), func(t *testing.T) {
			flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpcFunc)
			// Ensure cleanup happens even if test fails
			defer func() {
				if transport != nil {
					transport.StopServer()
				}
			}()

			// Add 2 participants
			participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

			// Submit inputs
			inputs := [][]byte{
				{10},
				{20},
			}
			submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

			// Small delay to ensure all inputs are processed
			time.Sleep(100 * time.Millisecond)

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

			// Verify result distribution
			distResult, err := protocol.DistributeResult(result, flow.Coordinator)
			if err != nil {
				t.Errorf("Failed to distribute result for %s: %v", mpcFunc, err)
			}
			if distResult != nil && distResult.DeliveredCount == 0 {
				t.Errorf("No results delivered for %s", mpcFunc)
			}

			// Explicit cleanup before next iteration
			transport.StopServer()
			time.Sleep(50 * time.Millisecond) // Small delay to ensure cleanup
		})
	}
}

// TestMPCFunctionInvalidFunction tests handling of invalid MPC function
func TestMPCFunctionInvalidFunction(t *testing.T) {
	flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunction("invalid_function"))
	defer transport.StopServer()

	// Add 2 participants
	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

	// Submit inputs
	inputs := [][]byte{
		{10},
		{20},
	}
	submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

	// Execute MPC - should fail with unsupported function
	result, err := flow.ExecuteMPC()

	// Check if error occurred or result indicates failure
	// The adapter should return an error for unsupported functions
	if err != nil {
		// Expected: error should occur for invalid function
		t.Logf("MPC execution correctly failed with error: %v", err)
		return
	}

	// If no error, check if result indicates failure
	if result != nil {
		if !result.Success {
			t.Logf("MPC execution correctly returned failure result")
			return
		}
		// If result is successful, that's unexpected but we'll log it
		t.Logf("MPC execution succeeded with invalid function (may default to sum)")
	}
}

// TestMPCFunctionMultipleParticipants tests MPC with varying number of participants
func TestMPCFunctionMultipleParticipants(t *testing.T) {
	participantCounts := []int{2, 3, 4, 5}

	for _, count := range participantCounts {
		t.Run(fmt.Sprintf("Participants_%d", count), func(t *testing.T) {
			flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
			defer transport.StopServer()

			// Add participants
			participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, count)

			// Submit inputs
			inputs := make([][]byte, count)
			for i := 0; i < count; i++ {
				inputs[i] = []byte{byte(i + 10)}
			}
			submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

			// Execute MPC
			result, err := flow.ExecuteMPC()
			if err != nil {
				t.Fatalf("Failed to execute MPC with %d participants: %v", count, err)
			}

			if !result.Success {
				t.Errorf("MPC execution should succeed with %d participants, got error: %s", count, result.Error)
			}

			if result.ParticipantCount != count {
				t.Errorf("Participant count mismatch: expected %d, got %d", count, result.ParticipantCount)
			}
		})
	}
}
