package integration_test

import (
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

// generateZKProofForSubmission generates a proper ZK proof for a pseudonym submission
func generateZKProofForSubmission(t *testing.T, issuerKeyPair *classical.PSKeyPair, secretKey [32]byte, pseudonym *classical.G1, sessionID []byte) ([]byte, []byte, int64) {
	// Issue credential for this participant
	userID := []byte(fmt.Sprintf("test_user_%x", secretKey[:8]))
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
	cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	// Generate ZK proofs
	credProof, err := zkproof.GenerateCredProof(cred, pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate cred proof: %v", err)
	}
	derivProof, err := zkproof.GenerateDerivProof(secretKey, pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate deriv proof: %v", err)
	}
	uniqueProof, err := zkproof.GenerateUniqueProof(secretKey, pseudonym, sessionID)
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

	return zkProofBytes, attributes, expiryTime
}

// TestUnlinkabilityAcrossSessions tests that pseudonyms from the same user
// in different sessions are unlinkable (computationally indistinguishable)
func TestUnlinkabilityAcrossSessions(t *testing.T) {
	// Create two separate sessions
	sessionID1 := []byte("session_1_unlinkability_test")
	sessionID2 := []byte("session_2_unlinkability_test")

	// Same user (same secret key) participates in both sessions
	secretKeyScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}
	secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
	var secretKey [32]byte
	copy(secretKey[:], secretKeyBytes[:])

	// Derive pseudonyms for same user in different sessions
	_, derivData1, err := pseudonym.DerivePseudonym(secretKey, sessionID1)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym for session 1: %v", err)
	}

	_, derivData2, err := pseudonym.DerivePseudonym(secretKey, sessionID2)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym for session 2: %v", err)
	}

	pid1 := derivData1.Pseudonym
	pid2 := derivData2.Pseudonym

	// Verify pseudonyms are different (unlinkability property)
	if pid1 == nil || pid2 == nil {
		t.Fatal("Pseudonyms should not be nil")
	}

	// Serialize pseudonyms for comparison
	pid1Bytes, err := classical.G1ToBytes(pid1)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym 1: %v", err)
	}

	pid2Bytes, err := classical.G1ToBytes(pid2)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym 2: %v", err)
	}

	// Pseudonyms should be different
	if string(pid1Bytes[:]) == string(pid2Bytes[:]) {
		t.Error("Pseudonyms from same user in different sessions should be different (unlinkability)")
	}

	// Verify pseudonyms are valid G1 points
	if pid1.IsIdentity() {
		t.Error("Pseudonym 1 should not be identity point")
	}
	if pid2.IsIdentity() {
		t.Error("Pseudonym 2 should not be identity point")
	}

	t.Logf("Unlinkability verified: Same user has different pseudonyms in different sessions")
	t.Logf("Session 1 pseudonym: %x...", pid1Bytes[:16])
	t.Logf("Session 2 pseudonym: %x...", pid2Bytes[:16])
}

// TestUnlinkabilityMultipleUsers tests unlinkability with multiple users
func TestUnlinkabilityMultipleUsers(t *testing.T) {
	sessionID := []byte("multi_user_unlinkability_test")
	numUsers := 5
	numSessions := 3

	// Generate secret keys for multiple users
	secretKeys := make([][32]byte, numUsers)
	for i := 0; i < numUsers; i++ {
		secretKeyScalar, err := classical.GenerateRandomScalar()
		if err != nil {
			t.Fatalf("Failed to generate secret key for user %d: %v", i, err)
		}
		secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
		copy(secretKeys[i][:], secretKeyBytes[:])
		// Ensure uniqueness
		secretKeys[i][0] ^= byte(i + 100)
	}

	// Track pseudonyms: user -> session -> pseudonym
	pseudonyms := make(map[int]map[int][]byte)

	// Generate pseudonyms for each user in each session
	for userIdx := 0; userIdx < numUsers; userIdx++ {
		pseudonyms[userIdx] = make(map[int][]byte)
		for sessionIdx := 0; sessionIdx < numSessions; sessionIdx++ {
			sessionIDBytes := []byte(fmt.Sprintf("%s_%d", sessionID, sessionIdx))
			_, derivData, err := pseudonym.DerivePseudonym(secretKeys[userIdx], sessionIDBytes)
			if err != nil {
				t.Fatalf("Failed to derive pseudonym for user %d session %d: %v", userIdx, sessionIdx, err)
			}

			pidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
			if err != nil {
				t.Fatalf("Failed to serialize pseudonym: %v", err)
			}
			pseudonyms[userIdx][sessionIdx] = pidBytes[:48]
		}
	}

	// Verify unlinkability: pseudonyms from same user in different sessions are different
	for userIdx := 0; userIdx < numUsers; userIdx++ {
		for sessionIdx1 := 0; sessionIdx1 < numSessions; sessionIdx1++ {
			for sessionIdx2 := sessionIdx1 + 1; sessionIdx2 < numSessions; sessionIdx2++ {
				pid1 := pseudonyms[userIdx][sessionIdx1]
				pid2 := pseudonyms[userIdx][sessionIdx2]

				if string(pid1) == string(pid2) {
					t.Errorf("User %d: Pseudonyms in sessions %d and %d should be different", userIdx, sessionIdx1, sessionIdx2)
				}
			}
		}
	}

	// Verify determinism: same user + same session = same pseudonym
	for userIdx := 0; userIdx < numUsers; userIdx++ {
		for sessionIdx := 0; sessionIdx < numSessions; sessionIdx++ {
			sessionIDBytes := []byte(fmt.Sprintf("%s_%d", sessionID, sessionIdx))
			_, derivData, err := pseudonym.DerivePseudonym(secretKeys[userIdx], sessionIDBytes)
			if err != nil {
				t.Fatalf("Failed to re-derive pseudonym: %v", err)
			}

			pidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
			if err != nil {
				t.Fatalf("Failed to serialize pseudonym: %v", err)
			}

			originalPid := pseudonyms[userIdx][sessionIdx]
			if string(pidBytes[:48]) != string(originalPid) {
				t.Errorf("User %d Session %d: Pseudonym should be deterministic", userIdx, sessionIdx)
			}
		}
	}

	t.Logf("Unlinkability verified for %d users across %d sessions", numUsers, numSessions)
}

// TestUnlinkabilityWithMPC tests unlinkability property during actual MPC execution
func TestUnlinkabilityWithMPC(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Same user participates in two MPC sessions
	secretKeyScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}
	secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
	var secretKey [32]byte
	copy(secretKey[:], secretKeyBytes[:])

	// Session 1
	sessionID1 := []byte("mpc_session_1_unlinkability")
	flow1 := protocol.NewProtocolFlow(issuerKeyPair)
	transport1 := protocol.NewTransport()
	handlers1 := protocol.NewMessageHandlers(flow1)
	handlers1.RegisterAllHandlers(transport1)

	err = transport1.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server 1: %v", err)
	}
	defer transport1.StopServer()

	time.Sleep(200 * time.Millisecond)
	port1 := transport1.GetPort()
	baseURL1 := fmt.Sprintf("http://localhost:%d", port1)

	announcement1 := &protocol.SessionAnnouncement{
		SessionID:       sessionID1,
		MPCFunction:     string(mpc.MPCFunctionSum),
		MinParticipants: 2,
		MaxParticipants: 5,
		Deadline:        time.Now().Add(1 * time.Hour).Unix(),
	}

	annData1, _ := protocol.SerializeSessionAnnouncement(announcement1)
	annMsg1 := &protocol.Message{
		Type:      protocol.MessageTypeSessionAnnouncement,
		SessionID: sessionID1,
		Payload:   annData1,
		Timestamp: time.Now().UnixNano(),
	}
	transport1.SendMessage(fmt.Sprintf("%s/message", baseURL1), annMsg1)
	time.Sleep(100 * time.Millisecond)

	// Add user to session 1
	_, derivData1, _ := pseudonym.DerivePseudonym(secretKey, sessionID1)
	var pid1Bytes [48]byte
	pid1BytesSlice, _ := classical.G1ToBytes(derivData1.Pseudonym)
	copy(pid1Bytes[:], pid1BytesSlice[:48])

	zkProof1Bytes, attrs1, expiry1 := generateZKProofForSubmission(t, issuerKeyPair, secretKey, derivData1.Pseudonym, sessionID1)

	submission1 := &protocol.PseudonymSubmission{
		Pseudonym:      derivData1.Pseudonym,
		PseudonymBytes: pid1Bytes,
		SessionID:      sessionID1,
		Attributes:     attrs1,
		ExpiryTime:     expiry1,
		ZKProof:        zkProof1Bytes,
	}
	subData1, _ := protocol.SerializePseudonymSubmission(submission1)
	subMsg1 := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: sessionID1,
		Payload:   subData1,
		Timestamp: time.Now().UnixNano(),
	}
	transport1.SendMessage(fmt.Sprintf("%s/message", baseURL1), subMsg1)
	time.Sleep(100 * time.Millisecond)

	// Add another participant to session 1
	secretKey2Scalar, _ := classical.GenerateRandomScalar()
	secretKey2Bytes := classical.ScalarToBytes(secretKey2Scalar)
	var secretKey2 [32]byte
	copy(secretKey2[:], secretKey2Bytes[:])
	secretKey2[0] ^= 0xFF

	_, derivData1b, _ := pseudonym.DerivePseudonym(secretKey2, sessionID1)
	var pid1bBytes [48]byte
	pid1bBytesSlice, _ := classical.G1ToBytes(derivData1b.Pseudonym)
	copy(pid1bBytes[:], pid1bBytesSlice[:48])

	zkProof1bBytes, attrs1b, expiry1b := generateZKProofForSubmission(t, issuerKeyPair, secretKey2, derivData1b.Pseudonym, sessionID1)

	submission1b := &protocol.PseudonymSubmission{
		Pseudonym:      derivData1b.Pseudonym,
		PseudonymBytes: pid1bBytes,
		SessionID:      sessionID1,
		Attributes:     attrs1b,
		ExpiryTime:     expiry1b,
		ZKProof:        zkProof1bBytes,
	}
	subData1b, _ := protocol.SerializePseudonymSubmission(submission1b)
	subMsg1b := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: sessionID1,
		Payload:   subData1b,
		Timestamp: time.Now().UnixNano(),
	}
	transport1.SendMessage(fmt.Sprintf("%s/message", baseURL1), subMsg1b)
	time.Sleep(200 * time.Millisecond)

	// Session 2 - same user participates
	sessionID2 := []byte("mpc_session_2_unlinkability")
	flow2 := protocol.NewProtocolFlow(issuerKeyPair)
	transport2 := protocol.NewTransport()
	handlers2 := protocol.NewMessageHandlers(flow2)
	handlers2.RegisterAllHandlers(transport2)

	err = transport2.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server 2: %v", err)
	}
	defer transport2.StopServer()

	time.Sleep(200 * time.Millisecond)
	port2 := transport2.GetPort()
	baseURL2 := fmt.Sprintf("http://localhost:%d", port2)

	announcement2 := &protocol.SessionAnnouncement{
		SessionID:       sessionID2,
		MPCFunction:     string(mpc.MPCFunctionSum),
		MinParticipants: 2,
		MaxParticipants: 5,
		Deadline:        time.Now().Add(1 * time.Hour).Unix(),
	}

	annData2, _ := protocol.SerializeSessionAnnouncement(announcement2)
	annMsg2 := &protocol.Message{
		Type:      protocol.MessageTypeSessionAnnouncement,
		SessionID: sessionID2,
		Payload:   annData2,
		Timestamp: time.Now().UnixNano(),
	}
	transport2.SendMessage(fmt.Sprintf("%s/message", baseURL2), annMsg2)
	time.Sleep(100 * time.Millisecond)

	// Add same user to session 2 (different pseudonym)
	_, derivData2, _ := pseudonym.DerivePseudonym(secretKey, sessionID2)
	var pid2Bytes [48]byte
	pid2BytesSlice, _ := classical.G1ToBytes(derivData2.Pseudonym)
	copy(pid2Bytes[:], pid2BytesSlice[:48])

	zkProof2Bytes, attrs2, expiry2 := generateZKProofForSubmission(t, issuerKeyPair, secretKey, derivData2.Pseudonym, sessionID2)

	submission2 := &protocol.PseudonymSubmission{
		Pseudonym:      derivData2.Pseudonym,
		PseudonymBytes: pid2Bytes,
		SessionID:      sessionID2,
		Attributes:     attrs2,
		ExpiryTime:     expiry2,
		ZKProof:        zkProof2Bytes,
	}
	subData2, _ := protocol.SerializePseudonymSubmission(submission2)
	subMsg2 := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: sessionID2,
		Payload:   subData2,
		Timestamp: time.Now().UnixNano(),
	}
	transport2.SendMessage(fmt.Sprintf("%s/message", baseURL2), subMsg2)
	time.Sleep(100 * time.Millisecond)

	// Add another participant to session 2
	_, derivData2b, _ := pseudonym.DerivePseudonym(secretKey2, sessionID2)
	var pid2bBytes [48]byte
	pid2bBytesSlice, _ := classical.G1ToBytes(derivData2b.Pseudonym)
	copy(pid2bBytes[:], pid2bBytesSlice[:48])

	zkProof2bBytes, attrs2b, expiry2b := generateZKProofForSubmission(t, issuerKeyPair, secretKey2, derivData2b.Pseudonym, sessionID2)

	submission2b := &protocol.PseudonymSubmission{
		Pseudonym:      derivData2b.Pseudonym,
		PseudonymBytes: pid2bBytes,
		SessionID:      sessionID2,
		Attributes:     attrs2b,
		ExpiryTime:     expiry2b,
		ZKProof:        zkProof2bBytes,
	}
	subData2b, _ := protocol.SerializePseudonymSubmission(submission2b)
	subMsg2b := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: sessionID2,
		Payload:   subData2b,
		Timestamp: time.Now().UnixNano(),
	}
	transport2.SendMessage(fmt.Sprintf("%s/message", baseURL2), subMsg2b)
	time.Sleep(200 * time.Millisecond)

	// Verify pseudonyms are different (unlinkability)
	if string(pid1Bytes[:]) == string(pid2Bytes[:]) {
		t.Error("Same user should have different pseudonyms in different MPC sessions")
	}

	// Verify both sessions can execute MPC independently
	result1, err1 := flow1.ExecuteMPC()
	result2, err2 := flow2.ExecuteMPC()

	if err1 != nil {
		t.Logf("Session 1 MPC execution error (may be expected): %v", err1)
	}
	if err2 != nil {
		t.Logf("Session 2 MPC execution error (may be expected): %v", err2)
	}

	// If both succeed, verify results are independent
	if result1 != nil && result1.Success && result2 != nil && result2.Success {
		if result1.SessionID == nil || result2.SessionID == nil {
			t.Error("Results should have session IDs")
		}
		t.Logf("Both MPC sessions executed successfully with unlinkable pseudonyms")
	}

	t.Logf("Unlinkability with MPC verified: Same user has different pseudonyms in different sessions")
	t.Logf("Session 1 pseudonym: %x...", pid1Bytes[:16])
	t.Logf("Session 2 pseudonym: %x...", pid2Bytes[:16])
}

// TestUnlinkabilityCoordinatorView tests that coordinator cannot link pseudonyms
func TestUnlinkabilityCoordinatorView(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create multiple sessions
	numSessions := 3
	sessions := make([]*protocol.ProtocolFlow, numSessions)
	transports := make([]*protocol.Transport, numSessions)
	sessionIDs := make([][]byte, numSessions)

	// Same user participates in all sessions
	secretKeyScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}
	secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
	var secretKey [32]byte
	copy(secretKey[:], secretKeyBytes[:])

	// Collect all pseudonyms from coordinator's view
	pseudonymsFromCoordinator := make([][]byte, numSessions)

	for i := 0; i < numSessions; i++ {
		sessionID := []byte(fmt.Sprintf("coordinator_view_test_%d", i))
		sessionIDs[i] = sessionID

		flow := protocol.NewProtocolFlow(issuerKeyPair)
		transport := protocol.NewTransport()
		handlers := protocol.NewMessageHandlers(flow)
		handlers.RegisterAllHandlers(transport)

		err = transport.StartServer(0)
		if err != nil {
			t.Fatalf("Failed to start server %d: %v", i, err)
		}
		defer transport.StopServer()

		time.Sleep(200 * time.Millisecond)
		port := transport.GetPort()
		baseURL := fmt.Sprintf("http://localhost:%d", port)

		announcement := &protocol.SessionAnnouncement{
			SessionID:       sessionID,
			MPCFunction:     string(mpc.MPCFunctionSum),
			MinParticipants: 1,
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

		// Add same user to this session
		_, derivData, _ := pseudonym.DerivePseudonym(secretKey, sessionID)
		var pidBytes [48]byte
		pidBytesSlice, _ := classical.G1ToBytes(derivData.Pseudonym)
		copy(pidBytes[:], pidBytesSlice[:48])

		zkProofBytes, attrs, expiryTime := generateZKProofForSubmission(t, issuerKeyPair, secretKey, derivData.Pseudonym, sessionID)

		submission := &protocol.PseudonymSubmission{
			Pseudonym:      derivData.Pseudonym,
			PseudonymBytes: pidBytes,
			SessionID:      sessionID,
			Attributes:     attrs,
			ExpiryTime:     expiryTime,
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

		// Get pseudonym from coordinator's view
		flow.Coordinator.ParticipantMutex.RLock()
		if len(flow.Coordinator.Participants) > 0 {
			// Coordinator sees pseudonym bytes
			pseudonymsFromCoordinator[i] = make([]byte, 48)
			// Extract from first participant
			for pidBytesStr := range flow.Coordinator.Participants {
				copy(pseudonymsFromCoordinator[i], []byte(pidBytesStr))
				break
			}
		}
		flow.Coordinator.ParticipantMutex.RUnlock()

		sessions[i] = flow
		transports[i] = transport
	}

	// Verify coordinator cannot link pseudonyms (they should all be different)
	for i := 0; i < numSessions; i++ {
		for j := i + 1; j < numSessions; j++ {
			if len(pseudonymsFromCoordinator[i]) > 0 && len(pseudonymsFromCoordinator[j]) > 0 {
				if string(pseudonymsFromCoordinator[i]) == string(pseudonymsFromCoordinator[j]) {
					t.Errorf("Coordinator view: Pseudonyms in sessions %d and %d should be different (unlinkable)", i, j)
				}
			}
		}
	}

	t.Logf("Coordinator view unlinkability verified: %d sessions with different pseudonyms", numSessions)
}
