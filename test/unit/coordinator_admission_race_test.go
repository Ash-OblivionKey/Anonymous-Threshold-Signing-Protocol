package unit_test

import (
	"sync"
	"testing"
	"time"

	"umpc/internal/protocol/coordinator"
	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
)

// TestConcurrentAdmission tests concurrent admission requests to detect race conditions
func TestConcurrentAdmission(t *testing.T) {
	// Create session with max 5 participants
	sessionID := []byte("race_test_session")
	session, err := coordinator.NewSession(sessionID, 2, 5, "sum", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create multiple concurrent admission requests
	numRequests := 10 // More than maxParticipants to test race condition
	var wg sync.WaitGroup
	results := make([]*coordinator.AdmissionResponse, numRequests)
	errors := make([]error, numRequests)

	for i := 0; i < numRequests; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()

			// Generate unique secret key for each participant
			var secretKey [32]byte
			for j := range secretKey {
				secretKey[j] = byte(index*32 + j)
			}

			// Derive pseudonym (this creates proper G1 point)
			_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
			if err != nil {
				errors[index] = err
				return
			}

			// Get pseudonym bytes
			var pidBytes [48]byte
			pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
			if err != nil {
				errors[index] = err
				return
			}
			copy(pidBytes[:], pidBytesSlice[:48])

			// Create mock ZK proof using same approach as protocol flow
			zkProof := createMockZKProofForTest(derivData.Pseudonym, sessionID)

			req := &coordinator.AdmissionRequest{
				Pseudonym:      derivData.Pseudonym,
				PseudonymBytes: pidBytes,
				SessionID:      sessionID,
				ZKProof:        zkProof,
			}

			// Small delay to increase chance of race condition
			time.Sleep(time.Millisecond * time.Duration(index%10))

			// Verify admission request
			resp, err := coordinator.VerifyAdmissionRequest(req, session, issuerKeyPair)
			results[index] = resp
			if err != nil {
				errors[index] = err
			}
		}(i)
	}

	wg.Wait()

	// Count successful admissions
	acceptedCount := 0
	for i, resp := range results {
		if resp != nil && resp.Accepted {
			acceptedCount++
			t.Logf("Request %d: Accepted, participantCount=%d", i, resp.CurrentParticipants)
		} else if resp != nil {
			t.Logf("Request %d: Rejected, reason=%s", i, resp.Reason)
		} else if errors[i] != nil {
			t.Logf("Request %d: Error=%v", i, errors[i])
		}
	}

	// Verify final participant count
	finalCount := session.GetParticipantCount()
	t.Logf("Final participant count: %d (max: %d)", finalCount, session.MaxParticipants)

	// Check for race condition: should not exceed maxParticipants
	if finalCount > session.MaxParticipants {
		t.Errorf("RACE CONDITION DETECTED: Participant count %d exceeds max %d", finalCount, session.MaxParticipants)
	}

	// Check that accepted count matches final count (allowing for some rejections)
	if acceptedCount != finalCount {
		t.Logf("Accepted count (%d) != final count (%d) - some requests may have been rejected", acceptedCount, finalCount)
	}
}

// TestConcurrentAdmissionWithNilProof tests nil ZKProof handling under concurrent access
func TestConcurrentAdmissionWithNilProof(t *testing.T) {
	sessionID := []byte("nil_proof_test_session")
	session, err := coordinator.NewSession(sessionID, 1, 10, "sum", 0)
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Create pseudonym
	var secretKey [32]byte
	copy(secretKey[:], []byte("test_secret_key_for_nil_proof"))
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("Failed to convert G1 to bytes: %v", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	req := &coordinator.AdmissionRequest{
		Pseudonym:      derivData.Pseudonym,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		ZKProof:        nil, // Nil proof
	}

	// This should not panic
	resp, err := coordinator.VerifyAdmissionRequest(req, session, issuerKeyPair)
	if err != nil {
		t.Fatalf("VerifyAdmissionRequest should not return error for nil proof: %v", err)
	}

	if resp == nil {
		t.Fatal("Response should not be nil")
	}

	if resp.Accepted {
		t.Error("Request with nil ZKProof should be rejected")
	}

	if resp.Reason != "ZK proof is nil" {
		t.Errorf("Expected reason 'ZK proof is nil', got '%s'", resp.Reason)
	}
}

// createMockZKProofForTest creates a mock ZK proof for testing
// Uses same approach as protocol flow's createMockZKProof
func createMockZKProofForTest(pseudonym *classical.G1, sessionID []byte) *zkproof.ZKProof {
	g1Gen := classical.G1Generator()
	g2Gen := classical.G2Generator()
	
	mockScalar1, _ := classical.HashToScalar([]byte("mock_scalar_1"), []byte("DST_MOCK"))
	if mockScalar1 == nil {
		mockScalar1, _ = classical.GenerateRandomScalar()
	}
	
	mockG1_1 := classical.ScalarMult(mockScalar1, g1Gen)
	if mockG1_1 == nil {
		mockG1_1 = g1Gen
	}
	mockG1_2 := classical.ScalarMult(mockScalar1, g1Gen)
	if mockG1_2 == nil {
		mockG1_2 = g1Gen
	}
	
	mockGT := classical.Pairing(g1Gen, g2Gen)
	
	mockRandomizedSig := &zkproof.PSSignatureProof{
		Sigma1: mockG1_1,
		Sigma2: mockG1_2,
	}
	
	credProof := zkproof.Proof{
		Commitment1:   mockG1_1,
		CommitmentGT:  mockGT,
		Response1:     mockScalar1,
		RandomizedSig: mockRandomizedSig,
	}
	
	derivProof := zkproof.Proof{
		Commitment1: mockG1_1,
		Response1:   mockScalar1,
	}
	
	uniqueProof := zkproof.Proof{
		Commitment1: mockG1_1,
		Response1:   mockScalar1,
	}
	
	return &zkproof.ZKProof{
		CredProof:   credProof,
		DerivProof:  derivProof,
		UniqueProof: uniqueProof,
	}
}

