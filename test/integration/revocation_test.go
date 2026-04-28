package integration_test

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol"
)

func issuePathBCredential(t *testing.T, issuerKeyPair *classical.PSKeyPair2, attrs []byte, expiry int64) *credential.Credential {
	t.Helper()

	var secretKey [32]byte
	if _, err := rand.Read(secretKey[:]); err != nil {
		t.Fatalf("secret key generation failed: %v", err)
	}
	req, err := credential.IssueCredentialRequest(secretKey, attrs, expiry, 0, [32]byte{})
	if err != nil {
		t.Fatalf("IssueCredentialRequest failed: %v", err)
	}
	sig, err := credential.IssueCredentialSign(issuerKeyPair, req)
	if err != nil {
		t.Fatalf("IssueCredentialSign failed: %v", err)
	}
	cred, err := credential.IssueCredentialFinalize(secretKey, sig, issuerKeyPair.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		t.Fatalf("IssueCredentialFinalize failed: %v", err)
	}
	return cred
}

func TestAdmissionRejectsRevokedCredential(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair.Public())
	sessionID := []byte("revocation_session_classical")
	if err := flow.InitializeSession(sessionID, 1, 3, "sum"); err != nil {
		t.Fatalf("Failed to initialize session: %v", err)
	}
	var epochSalt [32]byte
	for i := range epochSalt {
		epochSalt[i] = byte(i + 1)
	}
	flow.Coordinator.RevocationList.SetEpochSalt(epochSalt)

	cred := issuePathBCredential(t, issuerKeyPair, []byte("attrs"), time.Now().Add(1*time.Hour).Unix())
	zkProof, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate admission bundle: %v", err)
	}
	revTag, err := credential.ComputeRevocationIDFromSecretWithSalt(cred.SecretKey, epochSalt)
	if err != nil {
		t.Fatalf("Failed to compute revocation tag: %v", err)
	}
	otherTag := revTag
	otherTag[0] ^= 0x01
	flow.Coordinator.RevocationList.Add(otherTag)

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, flow.Coordinator.RevocationList)
	if err != nil {
		t.Fatalf("Failed to generate non-revocation proof: %v", err)
	}

	flow.Coordinator.RevocationList.Add(revTag)

	zkProof.NonRevProof = nonRevProof
	zkProofBytes, err := protocol.SerializeZKProof(zkProof)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(pid)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	submission := &protocol.PseudonymSubmission{
		Pseudonym:      pid,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zkProofBytes,
	}

	resp, err := flow.ProcessPseudonymSubmission(submission)
	if err != nil {
		t.Fatalf("ProcessPseudonymSubmission failed: %v", err)
	}
	if resp == nil {
		t.Fatal("Expected admission response")
	}
	if resp.Accepted {
		t.Fatal("Expected revoked credential to be rejected")
	}
	if !strings.Contains(strings.ToLower(resp.Reason), "revocation") {
		t.Fatalf("Expected revocation reason, got: %s", resp.Reason)
	}
}

// TestRevocationListUpdates tests that revocation list updates are handled correctly
func TestRevocationListUpdates(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair.Public())
	sessionID := []byte("revocation_updates_session")
	if err := flow.InitializeSession(sessionID, 1, 3, "sum"); err != nil {
		t.Fatalf("Failed to initialize session: %v", err)
	}

	var epochSalt [32]byte
	for i := range epochSalt {
		epochSalt[i] = byte(i + 1)
	}
	flow.Coordinator.RevocationList.SetEpochSalt(epochSalt)

	// Issue credential
	cred := issuePathBCredential(t, issuerKeyPair, []byte("attrs"), time.Now().Add(1*time.Hour).Unix())
	zkProof, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate admission bundle: %v", err)
	}

	revTag, err := credential.ComputeRevocationIDFromSecretWithSalt(cred.SecretKey, epochSalt)
	if err != nil {
		t.Fatalf("Failed to compute revocation tag: %v", err)
	}

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, flow.Coordinator.RevocationList)
	if err != nil {
		t.Fatalf("Failed to generate non-revocation proof: %v", err)
	}

	zkProof.NonRevProof = nonRevProof
	zkProofBytes, err := protocol.SerializeZKProof(zkProof)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(pid)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	submission := &protocol.PseudonymSubmission{
		Pseudonym:      pid,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zkProofBytes,
	}

	// Should be accepted initially
	resp, err := flow.ProcessPseudonymSubmission(submission)
	if err != nil {
		t.Fatalf("ProcessPseudonymSubmission failed: %v", err)
	}
	if resp == nil {
		t.Fatal("Expected admission response")
	}
	if !resp.Accepted {
		t.Fatalf("Expected credential to be accepted initially, got: %s", resp.Reason)
	}

	// Now revoke the credential
	flow.Coordinator.RevocationList.Add(revTag)

	// Generate new proof with updated revocation list
	nonRevProof2, err := zkproof.GenerateNonRevProof(cred, flow.Coordinator.RevocationList)
	if err == nil && nonRevProof2 != nil {
		// If proof generation succeeds, verification should fail
		valid, err := zkproof.VerifyNonRevProof(nonRevProof2, cred.SecretKey, flow.Coordinator.RevocationList)
		if err == nil && valid {
			t.Fatal("Expected revoked credential proof to fail verification")
		}
	}

	// Try to submit again - should be rejected
	zkProof2 := &zkproof.ZKProof{
		CredProof:   zkProof.CredProof,
		DerivProof:  zkProof.DerivProof,
		UniqueProof: zkProof.UniqueProof,
		NonRevProof: nonRevProof, // Old proof from before revocation
	}
	zkProofBytes2, err := protocol.SerializeZKProof(zkProof2)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	submission2 := &protocol.PseudonymSubmission{
		Pseudonym:      pid,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zkProofBytes2,
	}

	resp2, err := flow.ProcessPseudonymSubmission(submission2)
	if err != nil {
		t.Fatalf("ProcessPseudonymSubmission failed: %v", err)
	}
	if resp2 == nil {
		t.Fatal("Expected admission response")
	}
	if resp2.Accepted {
		t.Fatal("Expected revoked credential to be rejected after revocation list update")
	}
}

// TestMultipleRevocationScenarios tests various revocation scenarios
func TestMultipleRevocationScenarios(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair.Public())
	sessionID := []byte("multiple_revocation_scenarios")
	// minParticipants=2: credential 1 is revoked (skipped), so credentials 0 and 2
	// are the two non-revoked submissions. Using threshold=1 would trigger FROST key
	// distribution after the first admission, closing the session before credential 2
	// can join.
	if err := flow.InitializeSession(sessionID, 2, 5, "sum"); err != nil {
		t.Fatalf("Failed to initialize session: %v", err)
	}

	var epochSalt [32]byte
	for i := range epochSalt {
		epochSalt[i] = byte(i + 1)
	}
	flow.Coordinator.RevocationList.SetEpochSalt(epochSalt)

	// Create multiple credentials
	creds := make([]*credential.Credential, 3)
	for i := 0; i < 3; i++ {
		creds[i] = issuePathBCredential(t, issuerKeyPair, []byte("attrs"), time.Now().Add(1*time.Hour).Unix())
	}

	// Revoke only the middle credential
	revTag1, err := credential.ComputeRevocationIDFromSecretWithSalt(creds[1].SecretKey, epochSalt)
	if err != nil {
		t.Fatalf("Failed to compute revocation tag: %v", err)
	}
	flow.Coordinator.RevocationList.Add(revTag1)

	// Test each credential
	for i, cred := range creds {
		zkProof, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate admission bundle for cred %d: %v", i, err)
		}

		nonRevProof, err := zkproof.GenerateNonRevProof(cred, flow.Coordinator.RevocationList)
		if i == 1 {
			// Credential 1 is revoked - proof generation should fail or verification should fail
			if err == nil && nonRevProof != nil {
				valid, err := zkproof.VerifyNonRevProof(nonRevProof, cred.SecretKey, flow.Coordinator.RevocationList)
				if err == nil && valid {
					t.Fatalf("Expected revoked credential %d to fail verification", i)
				}
			}
			continue // Skip submission for revoked credential
		}

		if err != nil {
			t.Fatalf("Failed to generate non-revocation proof for cred %d: %v", i, err)
		}

		zkProof.NonRevProof = nonRevProof
		zkProofBytes, err := protocol.SerializeZKProof(zkProof)
		if err != nil {
			t.Fatalf("Failed to serialize ZK proof for cred %d: %v", i, err)
		}

		var pidBytes [48]byte
		pidBytesSlice, err := classical.G1ToBytes(pid)
		if err != nil {
			t.Fatalf("Failed to serialize pseudonym for cred %d: %v", i, err)
		}
		copy(pidBytes[:], pidBytesSlice[:48])

		submission := &protocol.PseudonymSubmission{
			Pseudonym:      pid,
			PseudonymBytes: pidBytes,
			SessionID:      sessionID,
			Attributes:     cred.Attributes,
			ExpiryTime:     cred.ExpiryTime,
			ZKProof:        zkProofBytes,
		}

		resp, err := flow.ProcessPseudonymSubmission(submission)
		if err != nil {
			t.Fatalf("ProcessPseudonymSubmission failed for cred %d: %v", i, err)
		}
		if resp == nil {
			t.Fatalf("Expected admission response for cred %d", i)
		}
		if resp.Accepted {
			t.Fatalf("Expected credential %d to be rejected until Path-B non-revocation verification is fully migrated", i)
		}
		if !strings.Contains(strings.ToLower(resp.Reason), "revocation-tag migration") {
			t.Fatalf("Expected Path-B revocation migration rejection for cred %d, got: %s", i, resp.Reason)
		}
	}
}
