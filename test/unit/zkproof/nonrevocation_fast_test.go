package zkproof_test

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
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
	kp2, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatal(err)
	}
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		t.Fatal(err)
	}
	req, err := credential.IssueCredentialRequest(sk, []byte("attrs"), 0, 0, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := credential.IssueCredentialSign(kp2, req)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, kp2.Public(), req.Attributes, req.ExpiryTime)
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
	_, err := zkproof.VerifyNonRevProof(nil, [32]byte{}, credential.NewRevocationList())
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
	_, err := zkproof.VerifyNonRevProof(proof, [32]byte{}, nil)
	if err == nil {
		t.Fatal("expected error for nil revocation list")
	}
}

func TestVerifyZKProof_nonEmptyRevocationList_requiresNonRevProof(t *testing.T) {
	kp2, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatal(err)
	}
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		t.Fatal(err)
	}
	req, err := credential.IssueCredentialRequest(sk, []byte("a"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := credential.IssueCredentialSign(kp2, req)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, kp2.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		t.Fatal(err)
	}
	sessionID := []byte("session_nonrev_policy")
	bundle, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	bundle.NonRevProof = nil

	var salt [32]byte
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	rl := credential.NewRevocationList()
	rl.SetEpochSalt(salt)
	var other [32]byte
	copy(other[:], []byte("some_other_revoked_id_32_bytes___"))
	rl.Add(other)

	ok, err := zkproof.VerifyZKProof(bundle, pid, kp2.Public(), rl, sessionID, cred.Attributes, cred.ExpiryTime)
	if err == nil || ok {
		t.Fatal("expected failure when revocation list non-empty but NonRevProof nil")
	}
	if !strings.Contains(err.Error(), "non-revocation proof required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyZKProof_emptyRevocationList_skipsNonRev(t *testing.T) {
	kp2, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatal(err)
	}
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		t.Fatal(err)
	}
	req, err := credential.IssueCredentialRequest(sk, []byte("a"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := credential.IssueCredentialSign(kp2, req)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, kp2.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		t.Fatal(err)
	}
	sessionID := []byte("session_empty_rl")
	bundle, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	bundle.NonRevProof = nil

	rl := credential.NewRevocationList()
	ok, err := zkproof.VerifyZKProof(bundle, pid, kp2.Public(), rl, sessionID, cred.Attributes, cred.ExpiryTime)
	if err != nil || !ok {
		t.Fatalf("expected success with empty revocation list, ok=%v err=%v", ok, err)
	}
}
