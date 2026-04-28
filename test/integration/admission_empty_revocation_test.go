package integration_test

import (
	"crypto/rand"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol"
)

// TestAdmissionWithEmptyRevocationList exercises full admission without Groth16:
// coordinator revocation list is empty, so NonRevProof is nil and VerifyZKProof skips step 5.
func TestAdmissionWithEmptyRevocationList(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatal(err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair.Public())
	sessionID := []byte("admission_empty_rl_session")
	if err := flow.InitializeSession(sessionID, 1, 5, "sum"); err != nil {
		t.Fatal(err)
	}
	// Default session has an empty RevocationList — no epoch salt / tags required for this path.

	var secretKey [32]byte
	if _, err := rand.Read(secretKey[:]); err != nil {
		t.Fatalf("secret key generation failed: %v", err)
	}
	req, err := credential.IssueCredentialRequest(secretKey, []byte("authorized"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := credential.IssueCredentialSign(issuerKeyPair, req)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.IssueCredentialFinalize(secretKey, sig, issuerKeyPair.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		t.Fatal(err)
	}

	zk, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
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
	zk.NonRevProof = nonRev
	zkBytes, err := protocol.SerializeZKProof(zk)
	if err != nil {
		t.Fatal(err)
	}

	var pidBytes [48]byte
	b, err := classical.G1ToBytes(pid)
	if err != nil {
		t.Fatal(err)
	}
	copy(pidBytes[:], b[:48])

	sub := &protocol.PseudonymSubmission{
		Pseudonym:      pid,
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
