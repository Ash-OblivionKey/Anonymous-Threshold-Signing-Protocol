package zkproof_test

import (
	"strings"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
)

// Fast unit tests for non-revocation helpers that do not invoke Groth16 (policy / nil / empty-list paths).

func TestGenerateNonRevProof_nilCredential(t *testing.T) {
	rl := credential.NewRevocationList()
	_, err := zkproof.GenerateNonRevProof(nil, rl)
	if err == nil {
		t.Fatal("expected error for nil credential")
	}
}

func TestGenerateNonRevProof_emptyRevocationList_nilProof(t *testing.T) {
	kp, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.IssueCredential(kp, []byte("user"), []byte("attrs"), 0, 0, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	empty := credential.NewRevocationList()
	proof, err := zkproof.GenerateNonRevProof(cred, empty)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if proof != nil {
		t.Fatal("empty revocation list must yield nil proof (no Groth16)")
	}
}

func TestVerifyNonRevProof_nilProof(t *testing.T) {
	_, err := zkproof.VerifyNonRevProof(nil, classical.G1Generator(), credential.NewRevocationList())
	if err == nil {
		t.Fatal("expected error for nil proof")
	}
}

func TestVerifyNonRevProof_nilRevocationList(t *testing.T) {
	proof := &zkproof.NonRevProof{
		EpochSalt:  [32]byte{1},
		MerkleRoot: [32]byte{2},
		ZKProof:    []byte{0x01},
	}
	_, err := zkproof.VerifyNonRevProof(proof, classical.G1Generator(), nil)
	if err == nil {
		t.Fatal("expected error for nil revocation list")
	}
}

func TestVerifyZKProof_nonEmptyRevocationList_requiresNonRevProof(t *testing.T) {
	kp, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.IssueCredential(kp, []byte("u"), []byte("a"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	sessionID := []byte("session_nonrev_policy")
	_, deriv, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	pid := deriv.Pseudonym

	credPf, err := zkproof.GenerateCredProof(cred, pid, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	derivPf, err := zkproof.GenerateDerivProof(cred.SecretKey, pid, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	uniqPf, err := zkproof.GenerateUniqueProof(cred.SecretKey, pid, sessionID)
	if err != nil {
		t.Fatal(err)
	}

	bundle := &zkproof.ZKProof{
		CredProof:   *credPf,
		DerivProof:  *derivPf,
		UniqueProof: *uniqPf,
		NonRevProof: nil,
	}

	var salt [32]byte
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	rl := credential.NewRevocationList()
	rl.SetEpochSalt(salt)
	var other [32]byte
	copy(other[:], []byte("some_other_revoked_id_32_bytes___"))
	rl.Add(other)

	ok, err := zkproof.VerifyZKProof(bundle, pid, kp, rl, sessionID, cred.Attributes, cred.ExpiryTime)
	if err == nil || ok {
		t.Fatal("expected failure when revocation list non-empty but NonRevProof nil")
	}
	if !strings.Contains(err.Error(), "non-revocation proof required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyZKProof_emptyRevocationList_skipsNonRev(t *testing.T) {
	kp, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.IssueCredential(kp, []byte("u"), []byte("a"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	sessionID := []byte("session_empty_rl")
	_, deriv, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	pid := deriv.Pseudonym

	credPf, err := zkproof.GenerateCredProof(cred, pid, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	derivPf, err := zkproof.GenerateDerivProof(cred.SecretKey, pid, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	uniqPf, err := zkproof.GenerateUniqueProof(cred.SecretKey, pid, sessionID)
	if err != nil {
		t.Fatal(err)
	}

	bundle := &zkproof.ZKProof{
		CredProof:   *credPf,
		DerivProof:  *derivPf,
		UniqueProof: *uniqPf,
		NonRevProof: nil,
	}

	rl := credential.NewRevocationList()
	ok, err := zkproof.VerifyZKProof(bundle, pid, kp, rl, sessionID, cred.Attributes, cred.ExpiryTime)
	if err != nil || !ok {
		t.Fatalf("expected success with empty revocation list, ok=%v err=%v", ok, err)
	}
}
