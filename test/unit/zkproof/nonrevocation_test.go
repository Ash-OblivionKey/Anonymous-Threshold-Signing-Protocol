package zkproof_test

import (
	"os"
	"testing"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/zkproof"
)

func TestNonRevProofClassical(t *testing.T) {
	if os.Getenv("UMPC_RUN_SLOW_ZK") != "1" {
		t.Skip("Skipping slow Groth16 non-revocation test; set UMPC_RUN_SLOW_ZK=1 to enable")
	}
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user"), []byte("attrs"), 0)
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	var epochSalt [32]byte
	for i := range epochSalt {
		epochSalt[i] = byte(i + 1)
	}

	revTag, err := credential.ComputeRevocationIDFromKeyCommitmentWithSalt(cred.KeyCommitment, epochSalt)
	if err != nil {
		t.Fatalf("Failed to compute revocation tag: %v", err)
	}
	otherTag := revTag
	otherTag[0] ^= 0x01
	revocationList := credential.NewRevocationList()
	revocationList.SetEpochSalt(epochSalt)
	revocationList.Add(otherTag)

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, revocationList)
	if err != nil {
		t.Fatalf("Failed to generate non-revocation proof: %v", err)
	}
	if nonRevProof == nil {
		t.Fatal("Expected non-revocation proof")
	}
	if nonRevProof.EpochSalt != epochSalt {
		t.Fatal("Expected non-revocation proof to carry epoch salt")
	}

	valid, err := zkproof.VerifyNonRevProof(nonRevProof, cred.KeyCommitment, revocationList)
	if err != nil || !valid {
		t.Fatalf("Expected non-revocation proof to verify, err=%v", err)
	}

	revocationList.Add(revTag)
	if valid, err := zkproof.VerifyNonRevProof(nonRevProof, cred.KeyCommitment, revocationList); err == nil || valid {
		t.Fatal("Expected revoked credential to fail non-revocation verification")
	}

	tampered := *nonRevProof
	if len(tampered.ZKProof) > 0 {
		tampered.ZKProof[0] ^= 0x01
	}
	tamperList := credential.NewRevocationList()
	tamperList.SetEpochSalt(epochSalt)
	tamperList.Add(otherTag)
	if valid, err := zkproof.VerifyNonRevProof(&tampered, cred.KeyCommitment, tamperList); err == nil || valid {
		t.Fatal("Expected tampered non-revocation proof to fail verification")
	}
}

// TestNonRevProofWrongRoot tests that wrong Merkle root detection works
func TestNonRevProofWrongRoot(t *testing.T) {
	if os.Getenv("UMPC_RUN_SLOW_ZK") != "1" {
		t.Skip("Skipping slow Groth16 non-revocation test; set UMPC_RUN_SLOW_ZK=1 to enable")
	}
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user"), []byte("attrs"), 0)
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	var epochSalt [32]byte
	for i := range epochSalt {
		epochSalt[i] = byte(i + 1)
	}

	revocationList := credential.NewRevocationList()
	revocationList.SetEpochSalt(epochSalt)
	// Add some other tag, not this credential's tag
	otherTag := [32]byte{0x01, 0x02, 0x03}
	revocationList.Add(otherTag)

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, revocationList)
	if err != nil {
		t.Fatalf("Failed to generate non-revocation proof: %v", err)
	}

	// Create a different revocation list with different root
	differentList := credential.NewRevocationList()
	differentList.SetEpochSalt(epochSalt)
	differentList.Add([32]byte{0xFF, 0xFE, 0xFD})

	// Should fail because root doesn't match
	valid, err := zkproof.VerifyNonRevProof(nonRevProof, cred.KeyCommitment, differentList)
	if err == nil || valid {
		t.Fatal("Expected wrong root to fail verification")
	}
}

// TestNonRevProofEpochSaltMismatch tests epoch salt validation
func TestNonRevProofEpochSaltMismatch(t *testing.T) {
	if os.Getenv("UMPC_RUN_SLOW_ZK") != "1" {
		t.Skip("Skipping slow Groth16 non-revocation test; set UMPC_RUN_SLOW_ZK=1 to enable")
	}
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user"), []byte("attrs"), 0)
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	var epochSalt1 [32]byte
	for i := range epochSalt1 {
		epochSalt1[i] = byte(i + 1)
	}

	revocationList1 := credential.NewRevocationList()
	revocationList1.SetEpochSalt(epochSalt1)
	otherTag := [32]byte{0x01, 0x02, 0x03}
	revocationList1.Add(otherTag)

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, revocationList1)
	if err != nil {
		t.Fatalf("Failed to generate non-revocation proof: %v", err)
	}

	// Create list with different epoch salt
	var epochSalt2 [32]byte
	for i := range epochSalt2 {
		epochSalt2[i] = byte(i + 100)
	}
	revocationList2 := credential.NewRevocationList()
	revocationList2.SetEpochSalt(epochSalt2)
	revocationList2.Add(otherTag)

	// Should fail because epoch salt doesn't match
	valid, err := zkproof.VerifyNonRevProof(nonRevProof, cred.KeyCommitment, revocationList2)
	if err == nil || valid {
		t.Fatal("Expected epoch salt mismatch to fail verification")
	}
}

// TestNonRevProofEmptyList tests behavior with empty revocation list
func TestNonRevProofEmptyList(t *testing.T) {
	if os.Getenv("UMPC_RUN_SLOW_ZK") != "1" {
		t.Skip("Skipping slow Groth16 non-revocation test; set UMPC_RUN_SLOW_ZK=1 to enable")
	}
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user"), []byte("attrs"), 0)
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	// Empty revocation list
	emptyList := credential.NewRevocationList()
	var epochSalt [32]byte
	emptyList.SetEpochSalt(epochSalt)

	// Should return nil proof for empty list (no revocation means no proof needed)
	nonRevProof, err := zkproof.GenerateNonRevProof(cred, emptyList)
	if err != nil {
		t.Fatalf("Failed to generate non-revocation proof for empty list: %v", err)
	}
	if nonRevProof != nil {
		// If proof is generated, it should verify
		valid, err := zkproof.VerifyNonRevProof(nonRevProof, cred.KeyCommitment, emptyList)
		if err != nil || !valid {
			t.Fatalf("Expected empty list proof to verify, err=%v", err)
		}
	}
}

// TestNonRevProofReplayAttack tests that old proofs cannot be replayed
func TestNonRevProofReplayAttack(t *testing.T) {
	if os.Getenv("UMPC_RUN_SLOW_ZK") != "1" {
		t.Skip("Skipping slow Groth16 non-revocation test; set UMPC_RUN_SLOW_ZK=1 to enable")
	}
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user"), []byte("attrs"), 0)
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	var epochSalt1 [32]byte
	for i := range epochSalt1 {
		epochSalt1[i] = byte(i + 1)
	}

	revocationList1 := credential.NewRevocationList()
	revocationList1.SetEpochSalt(epochSalt1)
	otherTag := [32]byte{0x01, 0x02, 0x03}
	revocationList1.Add(otherTag)

	// Generate proof for epoch 1
	proof1, err := zkproof.GenerateNonRevProof(cred, revocationList1)
	if err != nil {
		t.Fatalf("Failed to generate non-revocation proof: %v", err)
	}

	// Update revocation list (simulating new epoch)
	var epochSalt2 [32]byte
	for i := range epochSalt2 {
		epochSalt2[i] = byte(i + 100)
	}
	revocationList2 := credential.NewRevocationList()
	revocationList2.SetEpochSalt(epochSalt2)
	revocationList2.Add(otherTag)

	// Old proof should not verify against new epoch (different salt)
	valid, err := zkproof.VerifyNonRevProof(proof1, cred.KeyCommitment, revocationList2)
	if err == nil || valid {
		t.Fatal("Expected replay attack (old proof with new epoch) to fail")
	}

	// Even if we add the same tags, the epoch salt change should prevent replay
	revocationList2.Add([32]byte{0x04, 0x05, 0x06})
	valid, err = zkproof.VerifyNonRevProof(proof1, cred.KeyCommitment, revocationList2)
	if err == nil || valid {
		t.Fatal("Expected replay attack to fail even with same tags")
	}
}
