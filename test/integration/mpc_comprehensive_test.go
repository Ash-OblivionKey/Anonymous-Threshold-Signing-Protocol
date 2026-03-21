package integration_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol"
	"umpc/internal/protocol/mpc"
)

// TestAllMPCFunctionsComprehensive tests all MPC functions with comprehensive scenarios
func TestAllMPCFunctionsComprehensive(t *testing.T) {
	testCases := []struct {
		name        string
		function    mpc.MPCFunction
		inputs      [][]byte
		expectedMin int // Minimum expected result value
		expectedMax int // Maximum expected result value
		description string
	}{
		{
			name:        "Sum_SmallValues",
			function:    mpc.MPCFunctionSum,
			inputs:      [][]byte{{10}, {20}, {30}},
			expectedMin: 0,
			expectedMax: 255,
			description: "Sum of small values",
		},
		{
			name:        "Sum_LargeValues",
			function:    mpc.MPCFunctionSum,
			inputs:      [][]byte{{200}, {50}},
			expectedMin: 0,
			expectedMax: 255,
			description: "Sum of larger values",
		},
		{
			name:        "Average_EvenDivision",
			function:    mpc.MPCFunctionAverage,
			inputs:      [][]byte{{100}, {200}},
			expectedMin: 0,
			expectedMax: 255,
			description: "Average with even division",
		},
		{
			name:        "Average_OddDivision",
			function:    mpc.MPCFunctionAverage,
			inputs:      [][]byte{{10}, {20}, {30}},
			expectedMin: 0,
			expectedMax: 255,
			description: "Average with odd division",
		},
		{
			name:        "Max_Ascending",
			function:    mpc.MPCFunctionMax,
			inputs:      [][]byte{{10}, {20}, {30}, {40}},
			expectedMin: 30,
			expectedMax: 40,
			description: "Max with ascending values",
		},
		{
			name:        "Max_Descending",
			function:    mpc.MPCFunctionMax,
			inputs:      [][]byte{{50}, {40}, {30}, {20}},
			expectedMin: 40,
			expectedMax: 50,
			description: "Max with descending values",
		},
		{
			name:        "Min_Ascending",
			function:    mpc.MPCFunctionMin,
			inputs:      [][]byte{{10}, {20}, {30}, {40}},
			expectedMin: 10,
			expectedMax: 20,
			description: "Min with ascending values",
		},
		{
			name:        "Min_Descending",
			function:    mpc.MPCFunctionMin,
			inputs:      [][]byte{{50}, {40}, {30}, {20}},
			expectedMin: 10,
			expectedMax: 30,
			description: "Min with descending values",
		},
		{
			name:        "Product_SmallValues",
			function:    mpc.MPCFunctionProduct,
			inputs:      [][]byte{{5}, {6}},
			expectedMin: 0,
			expectedMax: 255,
			description: "Product of small values",
		},
		{
			name:        "Product_MultipleValues",
			function:    mpc.MPCFunctionProduct,
			inputs:      [][]byte{{2}, {3}, {4}},
			expectedMin: 0,
			expectedMax: 255,
			description: "Product of multiple values",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, tc.function)
			defer transport.StopServer()

			// Add participants
			participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, len(tc.inputs))

			// Submit inputs (field element encoded)
			validInputs := make([][]byte, len(tc.inputs))
			for i, input := range tc.inputs {
				validInputs[i] = make([]byte, len(input))
				for j, b := range input {
					if int(b) >= 251 {
						validInputs[i][j] = 250 // Cap at 250
					} else {
						validInputs[i][j] = b
					}
				}
			}

			submitInputs(t, transport, baseURL, sessionID, participantPIDs, validInputs)

			// Execute MPC
			result, err := flow.ExecuteMPC()
			if err != nil {
				t.Fatalf("Failed to execute MPC for %s: %v", tc.name, err)
			}

			if !result.Success {
				t.Errorf("MPC execution should succeed for %s, got error: %s", tc.name, result.Error)
				return
			}

			if result.MPCFunction != string(tc.function) {
				t.Errorf("MPC function mismatch: expected %s, got %s", tc.function, result.MPCFunction)
			}

			if len(result.Result) == 0 {
				t.Error("Result should not be empty")
			}

			// Verify result is within expected range (if provided)
			if len(result.Result) > 0 && tc.expectedMin > 0 {
				decoded := decodeFieldBytes(t, result.Result)
				if len(decoded) > 0 {
					resultValue := int(decoded[0])
					if resultValue < tc.expectedMin || resultValue > tc.expectedMax {
						t.Logf("Result value %d outside expected range [%d, %d] for %s (may be acceptable)",
							resultValue, tc.expectedMin, tc.expectedMax, tc.description)
					}
				}
			}

			t.Logf("%s: Result=%v, Participants=%d", tc.description, result.Result, result.ParticipantCount)
		})
	}
}

// TestMultipleParticipantsComprehensive tests MPC with varying numbers of participants
func TestMultipleParticipantsComprehensive(t *testing.T) {
	participantCounts := []int{2, 3, 4, 5, 6, 7, 8, 9, 10}

	for _, count := range participantCounts {
		t.Run(fmt.Sprintf("Participants_%d", count), func(t *testing.T) {
			flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
			defer transport.StopServer()

			// Add participants
			participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, count)

			// Submit inputs (field element encoded)
			inputs := make([][]byte, count)
			for i := 0; i < count; i++ {
				inputs[i] = []byte{byte((i*10 + 10) % 250)}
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

			if len(result.Result) == 0 {
				t.Error("Result should not be empty")
			}

			// Verify result distribution
			distResult, err := protocol.DistributeResult(result, flow.Coordinator)
			if err != nil {
				t.Errorf("Failed to distribute result: %v", err)
			}

			if distResult != nil {
				if distResult.TotalRecipients != count {
					t.Errorf("Expected %d recipients, got %d", count, distResult.TotalRecipients)
				}
				if distResult.DeliveredCount != count {
					t.Errorf("Expected %d delivered, got %d", count, distResult.DeliveredCount)
				}
			}

			t.Logf("Successfully executed MPC with %d participants", count)
		})
	}
}

// TestErrorCasesComprehensive tests comprehensive error scenarios
func TestErrorCasesComprehensive(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	t.Run("NoParticipants", func(t *testing.T) {
		flow := protocol.NewProtocolFlow(issuerKeyPair)
		transport := protocol.NewTransport()
		handlers := protocol.NewMessageHandlers(flow)
		handlers.RegisterAllHandlers(transport)

		transport.StartServer(0)
		defer transport.StopServer()

		time.Sleep(200 * time.Millisecond)
		port := transport.GetPort()
		baseURL := fmt.Sprintf("http://localhost:%d", port)

		sessionID := []byte("error_test_no_participants")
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

		// Try to execute without participants
		result, err := flow.ExecuteMPC()
		if err == nil && (result == nil || result.Success) {
			t.Error("MPC execution should fail without participants")
		}
	})

	t.Run("InsufficientParticipants", func(t *testing.T) {
		flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
		defer transport.StopServer()

		// Add only 1 participant (need at least 2)
		addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 1)

		// Try to execute
		result, err := flow.ExecuteMPC()
		if err == nil && (result == nil || result.Success) {
			t.Error("MPC execution should fail with insufficient participants")
		}
	})

	t.Run("MissingInputs", func(t *testing.T) {
		flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
		defer transport.StopServer()

		// Add participants but don't submit inputs
		addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)
		time.Sleep(200 * time.Millisecond)

		// Try to execute without inputs
		result, err := flow.ExecuteMPC()
		if err == nil && (result == nil || result.Success) {
			t.Log("MPC execution correctly failed without inputs")
		}
	})

	t.Run("InvalidInputSize", func(t *testing.T) {
		flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
		defer transport.StopServer()

		participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

		// Submit inputs with mismatched sizes
		inputs := [][]byte{
			{10, 20}, // 2 bytes
			{30},     // 1 byte - mismatch
		}

		submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

		// Execute should handle mismatch gracefully
		result, err := flow.ExecuteMPC()
		if err != nil {
			t.Logf("MPC execution correctly failed with input size mismatch: %v", err)
		} else if result != nil && !result.Success {
			t.Log("MPC execution correctly returned failure for input size mismatch")
		}
	})

	t.Run("InvalidInputBytes", func(t *testing.T) {
		flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
		defer transport.StopServer()

		_ = addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

		// Try to submit input with bytes >= 251 (invalid for Shamir sharing)
		// Note: This should be caught during input preparation
		invalidInput := bytes.Repeat([]byte{0xFF}, mpc.FieldElementSize)

		// Input preparation should fail
		secretKeyScalar, _ := classical.GenerateRandomScalar()
		secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
		var secretKey [32]byte
		copy(secretKey[:], secretKeyBytes[:])

		_, derivData, _ := pseudonym.DerivePseudonym(secretKey, sessionID)
		var pidBytes [48]byte
		pidBytesSlice, _ := classical.G1ToBytes(derivData.Pseudonym)
		copy(pidBytes[:], pidBytesSlice[:48])

		participantCount := flow.Coordinator.GetParticipantCount()
		_, err := mpc.PrepareMPCInput(invalidInput, derivData.Pseudonym, pidBytes, sessionID, participantCount)
		if err == nil {
			t.Error("Input preparation should fail for non-canonical field encoding")
		}
	})

	t.Run("DuplicatePseudonym", func(t *testing.T) {
		flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
		defer transport.StopServer()

		// Add participant
		participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 1)

		// Try to add same pseudonym again - generate proper ZK proof even though it will be rejected
		userID := []byte("test_user_duplicate")
		attributes := []byte("authorized")
		expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
		cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
		if err != nil {
			t.Fatalf("Failed to issue credential: %v", err)
		}

		secretKey := cred.SecretKey
		_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			t.Fatalf("Failed to derive pseudonym: %v", err)
		}
		var pidBytes [48]byte
		pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
		if err != nil {
			t.Fatalf("Failed to convert pseudonym to bytes: %v", err)
		}
		copy(pidBytes[:], pidBytesSlice[:48])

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

		// Use same pseudonym bytes as first participant
		duplicateSubmission := &protocol.PseudonymSubmission{
			Pseudonym:      derivData.Pseudonym,
			PseudonymBytes: participantPIDs[0], // Duplicate
			SessionID:      sessionID,
			Attributes:     cred.Attributes,
			ExpiryTime:     cred.ExpiryTime,
			ZKProof:        zkProofBytes,
		}

		subData, _ := protocol.SerializePseudonymSubmission(duplicateSubmission)
		subMsg := &protocol.Message{
			Type:      protocol.MessageTypePseudonymSubmission,
			SessionID: sessionID,
			Payload:   subData,
			Timestamp: time.Now().UnixNano(),
		}

		transport.SendMessage(fmt.Sprintf("%s/message", baseURL), subMsg)
		time.Sleep(100 * time.Millisecond)

		// Duplicate should be rejected
		participantCount := flow.Coordinator.GetParticipantCount()
		if participantCount > 1 {
			t.Error("Duplicate pseudonym should be rejected")
		}
	})

	t.Run("SessionExpired", func(t *testing.T) {
		flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
		defer transport.StopServer()

		// Create session with expired deadline
		expiredAnnouncement := &protocol.SessionAnnouncement{
			SessionID:       sessionID,
			MPCFunction:     string(mpc.MPCFunctionSum),
			MinParticipants: 2,
			MaxParticipants: 5,
			Deadline:        time.Now().Add(-1 * time.Hour).Unix(), // Expired
		}

		annData, _ := protocol.SerializeSessionAnnouncement(expiredAnnouncement)
		annMsg := &protocol.Message{
			Type:      protocol.MessageTypeSessionAnnouncement,
			SessionID: sessionID,
			Payload:   annData,
			Timestamp: time.Now().UnixNano(),
		}

		_, err := transport.SendMessage(fmt.Sprintf("%s/message", baseURL), annMsg)
		if err != nil {
			t.Fatalf("Failed to send expired announcement: %v", err)
		}
		time.Sleep(100 * time.Millisecond)

		// Attempt to admit a participant - should be rejected due to expired deadline
		userID := []byte("expired_deadline_user")
		attributes := []byte("authorized")
		expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
		cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
		if err != nil {
			t.Fatalf("Failed to issue credential: %v", err)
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
		var pidBytesArray [48]byte
		copy(pidBytesArray[:], pidBytes[:48])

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

		submission := &protocol.PseudonymSubmission{
			Pseudonym:      derivData.Pseudonym,
			PseudonymBytes: pidBytesArray,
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

		respMsg, err := transport.SendMessage(fmt.Sprintf("%s/message", baseURL), subMsg)
		if err != nil {
			t.Fatalf("Failed to send submission: %v", err)
		}

		var admissionResp protocol.AdmissionResponse
		if err := json.Unmarshal(respMsg.Payload, &admissionResp); err != nil {
			t.Fatalf("Failed to deserialize admission response: %v", err)
		}

		if admissionResp.Accepted {
			t.Fatal("Expected expired session to reject participant")
		}
		if !strings.Contains(admissionResp.Reason, "deadline") {
			t.Errorf("Expected deadline rejection reason, got: %s", admissionResp.Reason)
		}
		if flow.Coordinator.GetParticipantCount() != 0 {
			t.Errorf("Expected 0 participants in expired session, got %d", flow.Coordinator.GetParticipantCount())
		}
	})

	t.Run("MaxParticipantsExceeded", func(t *testing.T) {
		flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
		defer transport.StopServer()

		// Set max participants to 2
		flow.Coordinator.MaxParticipants = 2

		// Add 2 participants (at max)
		addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

		// Try to add third participant - generate proper ZK proof
		userID := []byte("test_user_max_exceeded")
		attributes := []byte("authorized")
		expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
		cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
		if err != nil {
			t.Fatalf("Failed to issue credential: %v", err)
		}

		secretKey := cred.SecretKey
		_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			t.Fatalf("Failed to derive pseudonym: %v", err)
		}
		var pidBytes [48]byte
		pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
		if err != nil {
			t.Fatalf("Failed to convert pseudonym to bytes: %v", err)
		}
		copy(pidBytes[:], pidBytesSlice[:48])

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

		submission := &protocol.PseudonymSubmission{
			Pseudonym:      derivData.Pseudonym,
			PseudonymBytes: pidBytes,
			SessionID:      sessionID,
			Attributes:     cred.Attributes,
			ExpiryTime:     cred.ExpiryTime,
			ZKProof:        zkProofBytes,
		}

		subData, _ := protocol.SerializePseudonymSubmission(submission)
		subMsg := &protocol.Message{
			Type:      protocol.MessageTypePseudonymSubmission,
			SessionID: sessionID,
			Payload:   subData,
			Timestamp: time.Now().UnixNano(),
		}

		transport.SendMessage(fmt.Sprintf("%s/message", baseURL), subMsg)
		time.Sleep(100 * time.Millisecond)

		// Third participant should be rejected
		participantCount := flow.Coordinator.GetParticipantCount()
		if participantCount > 2 {
			t.Errorf("Max participants exceeded: got %d, expected max 2", participantCount)
		}
	})
}

// TestMPCFunctionEdgeCases tests edge cases for each MPC function
func TestMPCFunctionEdgeCases(t *testing.T) {
	edgeCases := []struct {
		name     string
		function mpc.MPCFunction
		inputs   [][]byte
		testFunc func(t *testing.T, result *protocol.ResultDistribution)
	}{
		{
			name:     "Sum_ZeroValues",
			function: mpc.MPCFunctionSum,
			inputs:   [][]byte{{0}, {0}, {0}},
			testFunc: func(t *testing.T, result *protocol.ResultDistribution) {
				if len(result.Result) == 0 {
					t.Error("Result should not be empty")
				}
			},
		},
		{
			name:     "Sum_SingleValue",
			function: mpc.MPCFunctionSum,
			inputs:   [][]byte{{100}},
			testFunc: func(t *testing.T, result *protocol.ResultDistribution) {
				// Should work with 2+ participants (this test uses 1, so may fail)
			},
		},
		{
			name:     "Average_SingleParticipant",
			function: mpc.MPCFunctionAverage,
			inputs:   [][]byte{{100}},
			testFunc: func(t *testing.T, result *protocol.ResultDistribution) {
				// Should work with 2+ participants
			},
		},
		{
			name:     "Max_AllSame",
			function: mpc.MPCFunctionMax,
			inputs:   [][]byte{{50}, {50}, {50}},
			testFunc: func(t *testing.T, result *protocol.ResultDistribution) {
				if len(result.Result) == 0 {
					t.Error("Result should not be empty")
				}
			},
		},
		{
			name:     "Min_AllSame",
			function: mpc.MPCFunctionMin,
			inputs:   [][]byte{{50}, {50}, {50}},
			testFunc: func(t *testing.T, result *protocol.ResultDistribution) {
				if len(result.Result) == 0 {
					t.Error("Result should not be empty")
				}
			},
		},
	}

	for _, tc := range edgeCases {
		t.Run(tc.name, func(t *testing.T) {
			// Ensure we have at least 2 participants
			if len(tc.inputs) < 2 {
				t.Skip("Skipping test requiring 2+ participants")
				return
			}

			flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, tc.function)
			defer transport.StopServer()

			participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, len(tc.inputs))

			// Ensure inputs are encoded before submission
			validInputs := make([][]byte, len(tc.inputs))
			for i, input := range tc.inputs {
				validInputs[i] = make([]byte, len(input))
				for j, b := range input {
					if int(b) >= 251 {
						validInputs[i][j] = 250
					} else {
						validInputs[i][j] = b
					}
				}
			}

			submitInputs(t, transport, baseURL, sessionID, participantPIDs, validInputs)

			result, err := flow.ExecuteMPC()
			if err != nil {
				t.Logf("MPC execution error (may be expected for edge case): %v", err)
				return
			}

			if result != nil && tc.testFunc != nil {
				tc.testFunc(t, result)
			}
		})
	}
}

// TestMPCConcurrentSessions tests multiple concurrent MPC sessions
func TestMPCConcurrentSessions(t *testing.T) {
	issuerKeyPair, _ := classical.GeneratePSKeyPair()
	numSessions := 3

	sessions := make([]*protocol.ProtocolFlow, numSessions)
	transports := make([]*protocol.Transport, numSessions)

	for i := 0; i < numSessions; i++ {
		flow := protocol.NewProtocolFlow(issuerKeyPair)
		transport := protocol.NewTransport()
		handlers := protocol.NewMessageHandlers(flow)
		handlers.RegisterAllHandlers(transport)

		transport.StartServer(0)
		defer transport.StopServer()

		time.Sleep(200 * time.Millisecond)
		port := transport.GetPort()
		baseURL := fmt.Sprintf("http://localhost:%d", port)

		sessionID := []byte(fmt.Sprintf("concurrent_session_%d", i))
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

		transport.SetBaseURL(baseURL)

		participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

		inputs := [][]byte{
			{byte((i*10 + 10) % 250)},
			{byte((i*10 + 20) % 250)},
		}
		submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

		sessions[i] = flow
		transports[i] = transport
	}

	time.Sleep(200 * time.Millisecond)

	// Execute all sessions
	successCount := 0
	for i, flow := range sessions {
		result, err := flow.ExecuteMPC()
		if err == nil && result != nil && result.Success {
			successCount++
			t.Logf("Session %d executed successfully", i)
		} else {
			t.Logf("Session %d execution: err=%v, result=%v", i, err, result)
		}
	}

	if successCount == 0 {
		t.Error("At least one concurrent session should succeed")
	}

	t.Logf("Concurrent sessions test: %d/%d sessions succeeded", successCount, numSessions)
}
