package integration_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol"
)

func TestAdmissionRejectsRevokedCredential(t *testing.T) {
	if os.Getenv("UMPC_RUN_SLOW_ZK") != "1" {
		t.Skip("Skipping slow Groth16 non-revocation integration test; set UMPC_RUN_SLOW_ZK=1 to enable")
	}
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair)
	sessionID := []byte("revocation_session_classical")
	if err := flow.InitializeSession(sessionID, 1, 3, "sum"); err != nil {
		t.Fatalf("Failed to initialize session: %v", err)
	}
	var epochSalt [32]byte
	for i := range epochSalt {
		epochSalt[i] = byte(i + 1)
	}
	flow.Coordinator.RevocationList.SetEpochSalt(epochSalt)

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user"), []byte("attrs"), time.Now().Add(1*time.Hour).Unix())
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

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
	revTag, err := credential.ComputeRevocationIDFromKeyCommitmentWithSalt(cred.KeyCommitment, epochSalt)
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

	zkProof := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
		NonRevProof: nonRevProof,
	}
	zkProofBytes, err := protocol.SerializeZKProof(zkProof)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	submission := &protocol.PseudonymSubmission{
		Pseudonym:      derivData.Pseudonym,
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
	if os.Getenv("UMPC_RUN_SLOW_ZK") != "1" {
		t.Skip("Skipping slow Groth16 non-revocation integration test; set UMPC_RUN_SLOW_ZK=1 to enable")
	}
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair)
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
	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user"), []byte("attrs"), time.Now().Add(1*time.Hour).Unix())
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	// Initially, credential should be accepted (not revoked)
	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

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

	revTag, err := credential.ComputeRevocationIDFromKeyCommitmentWithSalt(cred.KeyCommitment, epochSalt)
	if err != nil {
		t.Fatalf("Failed to compute revocation tag: %v", err)
	}

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, flow.Coordinator.RevocationList)
	if err != nil {
		t.Fatalf("Failed to generate non-revocation proof: %v", err)
	}

	zkProof := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
		NonRevProof: nonRevProof,
	}
	zkProofBytes, err := protocol.SerializeZKProof(zkProof)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	submission := &protocol.PseudonymSubmission{
		Pseudonym:      derivData.Pseudonym,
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
		valid, err := zkproof.VerifyNonRevProof(nonRevProof2, cred.KeyCommitment, flow.Coordinator.RevocationList)
		if err == nil && valid {
			t.Fatal("Expected revoked credential proof to fail verification")
		}
	}

	// Try to submit again - should be rejected
	zkProof2 := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
		NonRevProof: nonRevProof, // Old proof from before revocation
	}
	zkProofBytes2, err := protocol.SerializeZKProof(zkProof2)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	submission2 := &protocol.PseudonymSubmission{
		Pseudonym:      derivData.Pseudonym,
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
	if os.Getenv("UMPC_RUN_SLOW_ZK") != "1" {
		t.Skip("Skipping slow Groth16 non-revocation integration test; set UMPC_RUN_SLOW_ZK=1 to enable")
	}
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair)
	sessionID := []byte("multiple_revocation_scenarios")
	if err := flow.InitializeSession(sessionID, 1, 5, "sum"); err != nil {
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
		cred, err := credential.IssueCredential(issuerKeyPair, []byte("user"), []byte("attrs"), time.Now().Add(1*time.Hour).Unix())
		if err != nil {
			t.Fatalf("Failed to issue credential %d: %v", i, err)
		}
		creds[i] = cred
	}

	// Revoke only the middle credential
	revTag1, err := credential.ComputeRevocationIDFromKeyCommitmentWithSalt(creds[1].KeyCommitment, epochSalt)
	if err != nil {
		t.Fatalf("Failed to compute revocation tag: %v", err)
	}
	flow.Coordinator.RevocationList.Add(revTag1)

	// Test each credential
	for i, cred := range creds {
		_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
		if err != nil {
			t.Fatalf("Failed to derive pseudonym for cred %d: %v", i, err)
		}

		credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate cred proof for cred %d: %v", i, err)
		}
		derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate deriv proof for cred %d: %v", i, err)
		}
		uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionID)
		if err != nil {
			t.Fatalf("Failed to generate unique proof for cred %d: %v", i, err)
		}

		nonRevProof, err := zkproof.GenerateNonRevProof(cred, flow.Coordinator.RevocationList)
		if i == 1 {
			// Credential 1 is revoked - proof generation should fail or verification should fail
			if err == nil && nonRevProof != nil {
				valid, err := zkproof.VerifyNonRevProof(nonRevProof, cred.KeyCommitment, flow.Coordinator.RevocationList)
				if err == nil && valid {
					t.Fatalf("Expected revoked credential %d to fail verification", i)
				}
			}
			continue // Skip submission for revoked credential
		}

		if err != nil {
			t.Fatalf("Failed to generate non-revocation proof for cred %d: %v", i, err)
		}

		zkProof := &zkproof.ZKProof{
			CredProof:   *credProof,
			DerivProof:  *derivProof,
			UniqueProof: *uniqueProof,
			NonRevProof: nonRevProof,
		}
		zkProofBytes, err := protocol.SerializeZKProof(zkProof)
		if err != nil {
			t.Fatalf("Failed to serialize ZK proof for cred %d: %v", i, err)
		}

		var pidBytes [48]byte
		pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
		if err != nil {
			t.Fatalf("Failed to serialize pseudonym for cred %d: %v", i, err)
		}
		copy(pidBytes[:], pidBytesSlice[:48])

		submission := &protocol.PseudonymSubmission{
			Pseudonym:      derivData.Pseudonym,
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
		if !resp.Accepted {
			t.Fatalf("Expected non-revoked credential %d to be accepted, got: %s", i, resp.Reason)
		}
	}
}
