package credential_test

import (
	"testing"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
)

// TestRevocationList tests revocation list operations
func TestRevocationList(t *testing.T) {
	rl := credential.NewRevocationList()
	var epochSalt [32]byte
	for i := range epochSalt {
		epochSalt[i] = byte(i + 1)
	}
	rl.SetEpochSalt(epochSalt)

	// Test empty list
	if rl.Size() != 0 {
		t.Errorf("Expected size 0, got %d", rl.Size())
	}
	if rl.EpochSalt() != epochSalt {
		t.Error("Expected epoch salt to be set")
	}

	// Add credential IDs
	var credID1 [32]byte
	var credID2 [32]byte
	copy(credID1[:], []byte("credential_id_1_32_bytes_long_1234"))
	copy(credID2[:], []byte("credential_id_2_32_bytes_long_5678"))

	rl.Add(credID1)
	rl.Add(credID2)

	// Test size
	if rl.Size() != 2 {
		t.Errorf("Expected size 2, got %d", rl.Size())
	}

	// Test contains
	if !rl.Contains(credID1) {
		t.Error("Revocation list should contain credID1")
	}

	if !rl.Contains(credID2) {
		t.Error("Revocation list should contain credID2")
	}

	var credID3 [32]byte
	copy(credID3[:], []byte("credential_id_3_32_bytes_long_9012"))
	if rl.Contains(credID3) {
		t.Error("Revocation list should not contain credID3")
	}

	// Test remove
	rl.Remove(credID1)
	if rl.Size() != 1 {
		t.Errorf("Expected size 1 after removal, got %d", rl.Size())
	}

	if rl.Contains(credID1) {
		t.Error("Revocation list should not contain credID1 after removal")
	}

	// Test getAll
	allCreds := rl.GetAll()
	if len(allCreds) != 1 {
		t.Errorf("Expected 1 credential in GetAll, got %d", len(allCreds))
	}
}

// TestRevocationSparseMerkleRoot tests sparse Merkle root computation.
func TestRevocationSparseMerkleRoot(t *testing.T) {
	rl := credential.NewRevocationList()

	// Test empty list
	root1 := rl.SparseMerkleRoot()

	// Add credentials
	var credID1 [32]byte
	var credID2 [32]byte
	copy(credID1[:], []byte("credential_id_1_32_bytes_long_1234"))
	copy(credID2[:], []byte("credential_id_2_32_bytes_long_5678"))

	rl.Add(credID1)
	root2 := rl.SparseMerkleRoot()

	rl.Add(credID2)
	root3 := rl.SparseMerkleRoot()
	if root2 == root1 {
		t.Error("Sparse Merkle root should change when adding credentials")
	}
	if root3 == root2 {
		t.Error("Sparse Merkle root should change when adding credentials")
	}
}

func TestRevocationSparseMerkleProofs(t *testing.T) {
	rl := credential.NewRevocationList()

	var tag1 [32]byte
	var tag2 [32]byte
	var tag3 [32]byte
	tag1[0] = 0x10
	tag2[0] = 0x20
	tag3[0] = 0x30

	rl.Add(tag1)
	rl.Add(tag3)

	root := rl.SparseMerkleRoot()
	proof, err := rl.SparseMerkleProof(tag2)
	if err != nil {
		t.Fatalf("Failed to build sparse non-membership proof: %v", err)
	}
	if !credential.VerifySparseMerkleProof(tag2, proof, root) {
		t.Fatal("Expected sparse non-membership proof to verify")
	}

	if _, err := rl.SparseMerkleProof(tag1); err == nil {
		t.Fatal("Expected revoked tag to fail sparse proof generation")
	}
}

func TestRevocationSnapshotSignature(t *testing.T) {
	keyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	rl := credential.NewRevocationList()
	var epochSalt [32]byte
	for i := range epochSalt {
		epochSalt[i] = byte(0xB0 + i)
	}
	rl.SetEpochSalt(epochSalt)
	var tag [32]byte
	tag[0] = 0x42
	rl.Add(tag)

	snapshot, err := credential.CreateSignedRevocationSnapshot(rl, keyPair)
	if err != nil {
		t.Fatalf("Failed to sign revocation snapshot: %v", err)
	}

	verified, err := credential.VerifyRevocationSnapshot(snapshot, keyPair)
	if err != nil {
		t.Fatalf("Failed to verify revocation snapshot: %v", err)
	}
	if !verified.Contains(tag) {
		t.Fatal("Verified revocation list missing expected tag")
	}
	if verified.EpochSalt() != epochSalt {
		t.Fatal("Verified revocation list missing epoch salt")
	}
	if snapshot.EpochSalt == "" {
		t.Fatal("Expected epoch salt to be included in snapshot")
	}

	snapshot.RevocationTags[0] = "00"
	if _, err := credential.VerifyRevocationSnapshot(snapshot, keyPair); err == nil {
		t.Fatal("Expected tampered snapshot to fail verification")
	}
}
