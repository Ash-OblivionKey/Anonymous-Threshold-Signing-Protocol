package integration_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol"
)

// TestAdmissionWithEmptyRevocationList exercises full admission without Groth16:
// coordinator revocation list is empty, so NonRevProof is nil and VerifyZKProof skips step 5.
func TestAdmissionWithEmptyRevocationList(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair)
	sessionID := []byte("admission_empty_rl_session")
	if err := flow.InitializeSession(sessionID, 1, 5, "sum"); err != nil {
		t.Fatal(err)
	}
	// Default session has an empty RevocationList — no epoch salt / tags required for this path.

	cred, err := credential.IssueCredential(issuerKeyPair, []byte("user_empty_rl"), []byte("authorized"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}

	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatal(err)
	}

	credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatal(err)
	}

	nonRev, err := zkproof.GenerateNonRevProof(cred, flow.Coordinator.RevocationList)
	if err != nil {
		t.Fatal(err)
	}
	if nonRev != nil {
		t.Fatal("expected nil non-revocation proof when revocation list is empty")
	}

	zk := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
		NonRevProof: nonRev,
	}
	zkBytes, err := protocol.SerializeZKProof(zk)
	if err != nil {
		t.Fatal(err)
	}

	var pidBytes [48]byte
	b, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatal(err)
	}
	copy(pidBytes[:], b[:48])

	sub := &protocol.PseudonymSubmission{
		Pseudonym:      derivData.Pseudonym,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zkBytes,
	}

	resp, err := flow.ProcessPseudonymSubmission(sub)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.Accepted {
		if resp != nil {
			t.Fatalf("expected admission, reason=%s", resp.Reason)
		}
		t.Fatal("nil response")
	}
}
