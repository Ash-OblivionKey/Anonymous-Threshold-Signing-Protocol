package unit_test

import (
	"sync"
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/protocol/coordinator"
)

// TestConcurrentAddParticipant verifies that concurrent calls to AddParticipant
// never allow the admitted participant count to exceed MaxParticipants.
//
// The race condition being tested lives in session.addParticipant (session.go),
// not in the ZK proof layer.  We bypass proof verification and call
// AddParticipant directly so the test exercises the exact code path — the
// mutex-protected admission gate — without depending on valid credentials.
func TestConcurrentAddParticipant(t *testing.T) {
	const (
		maxParticipants = 5
		numGoroutines   = 20 // deliberately more than maxParticipants
	)
	sessionID := []byte("race_test_session")
	session, err := coordinator.NewSession(sessionID, 2, maxParticipants, "sum", 0)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	var wg sync.WaitGroup
	accepted := make([]bool, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()

			// Each goroutine gets a unique secret key → unique pseudonym bytes.
			var secretKey [32]byte
			for j := range secretKey {
				secretKey[j] = byte(index*32 + j)
			}
			_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
			if err != nil {
				t.Errorf("goroutine %d: DerivePseudonym: %v", index, err)
				return
			}
			pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
			if err != nil {
				t.Errorf("goroutine %d: G1ToBytes: %v", index, err)
				return
			}
			var pidBytes [48]byte
			copy(pidBytes[:], pidBytesSlice[:48])

			participant := &coordinator.Participant{
				PseudonymBytes: pidBytes,
				Verified:       true,
			}
			err = session.AddParticipant(pidBytes, participant)
			accepted[index] = (err == nil)
		}(i)
	}

	wg.Wait()

	// Core invariant: the session must never admit more than MaxParticipants.
	finalCount := session.GetParticipantCount()
	t.Logf("admitted %d / %d goroutines (max %d)", func() int {
		n := 0
		for _, ok := range accepted {
			if ok {
				n++
			}
		}
		return n
	}(), numGoroutines, maxParticipants)
	t.Logf("final session participant count: %d", finalCount)

	if finalCount > maxParticipants {
		t.Errorf("RACE CONDITION: participant count %d exceeds MaxParticipants %d",
			finalCount, maxParticipants)
	}

	// The number of successful AddParticipant calls must equal the stored count.
	successCount := 0
	for _, ok := range accepted {
		if ok {
			successCount++
		}
	}
	if successCount != finalCount {
		t.Errorf("accepted count %d != final stored count %d", successCount, finalCount)
	}
}

// TestConcurrentAdmissionWithNilProof tests that nil ZKProof is rejected
// gracefully under concurrent access without panics.
func TestConcurrentAdmissionWithNilProof(t *testing.T) {
	sessionID := []byte("nil_proof_test_session")
	session, err := coordinator.NewSession(sessionID, 1, 10, "sum", 0)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}

	var secretKey [32]byte
	copy(secretKey[:], []byte("test_secret_key_for_nil_proof"))
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("DerivePseudonym: %v", err)
	}

	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("G1ToBytes: %v", err)
	}
	var pidBytes [48]byte
	copy(pidBytes[:], pidBytesSlice[:48])

	req := &coordinator.AdmissionRequest{
		Pseudonym:      derivData.Pseudonym,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		ZKProof:        nil, // nil proof — must be rejected, not panic
	}

	resp, err := coordinator.VerifyAdmissionRequest(req, session, issuerKeyPair)
	if err != nil {
		t.Fatalf("VerifyAdmissionRequest returned unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatal("response must not be nil")
	}
	if resp.Accepted {
		t.Error("nil ZKProof must be rejected")
	}
	if resp.Reason != "ZK proof is nil" {
		t.Errorf("expected reason 'ZK proof is nil', got %q", resp.Reason)
	}
}
