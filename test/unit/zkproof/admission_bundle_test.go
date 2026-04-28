package zkproof_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/zkproof"
)

func issuePathBCredentialForBundleTests(t *testing.T) (*credential.Credential, *classical.PSKeyPair2Public) {
	t.Helper()
	issuerKP2, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair2: %v", err)
	}
	secret, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("GenerateRandomScalar: %v", err)
	}
	secretBytes, err := classical.ScalarToBytes(secret)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	var sk [32]byte
	copy(sk[:], secretBytes[:])
	attrs := []byte("authorized")
	expiry := time.Now().Add(24 * time.Hour).Unix()
	req, err := credential.IssueCredentialRequest(sk, attrs, expiry, 0, [32]byte{})
	if err != nil {
		t.Fatalf("IssueCredentialRequest: %v", err)
	}
	sig, err := credential.IssueCredentialSign(issuerKP2, req)
	if err != nil {
		t.Fatalf("IssueCredentialSign: %v", err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, issuerKP2.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		t.Fatalf("IssueCredentialFinalize: %v", err)
	}
	return cred, issuerKP2.Public()
}

func TestGenerateAdmissionBundleAndVerifyZKProofPathB(t *testing.T) {
	cred, issuerPK2 := issuePathBCredentialForBundleTests(t)
	sessionID := []byte("bundle_happy_path")

	bundle, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatalf("GenerateAdmissionBundle: %v", err)
	}
	ok, err := zkproof.VerifyZKProof(bundle, pid, issuerPK2, nil, sessionID, cred.Attributes, cred.ExpiryTime)
	if err != nil {
		t.Fatalf("VerifyZKProof: %v", err)
	}
	if !ok {
		t.Fatal("expected Path-B bundle to verify")
	}
}

func TestVerifyZKProofRejectsSplitProofMismatchedTranscript(t *testing.T) {
	cred, issuerPK2 := issuePathBCredentialForBundleTests(t)
	sessionID := []byte("bundle_split_attack")

	b1, pid1, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatalf("GenerateAdmissionBundle(1): %v", err)
	}
	b2, _, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatalf("GenerateAdmissionBundle(2): %v", err)
	}

	// Split-proof attack attempt: cred proof from one transcript, deriv proof from another.
	forged := &zkproof.ZKProof{
		CredProof:  b1.CredProof,
		DerivProof: b2.DerivProof,
	}
	ok, err := zkproof.VerifyZKProof(forged, pid1, issuerPK2, nil, sessionID, cred.Attributes, cred.ExpiryTime)
	if err == nil && ok {
		t.Fatal("expected split-proof transcript mismatch to be rejected")
	}
}

func TestVerifyZKProofRejectsLegacyIssuerKeyPath(t *testing.T) {
	cred, _ := issuePathBCredentialForBundleTests(t)
	sessionID := []byte("legacy_issuer_reject")
	bundle, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatalf("GenerateAdmissionBundle: %v", err)
	}

	legacyKP, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}
	ok, err := zkproof.VerifyZKProof(bundle, pid, legacyKP, nil, sessionID, cred.Attributes, cred.ExpiryTime)
	if err == nil && ok {
		t.Fatal("expected legacy issuer verification path to be rejected")
	}
}

func TestVerifyZKProofRejectsWrongExpiryAndAttrs(t *testing.T) {
	cred, issuerPK2 := issuePathBCredentialForBundleTests(t)
	sessionID := []byte("bundle_wrong_context")

	bundle, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatalf("GenerateAdmissionBundle: %v", err)
	}

	if ok, err := zkproof.VerifyZKProof(bundle, pid, issuerPK2, nil, sessionID, cred.Attributes, cred.ExpiryTime+1); err == nil && ok {
		t.Fatal("expected wrong expiry to be rejected")
	}
	if ok, err := zkproof.VerifyZKProof(bundle, pid, issuerPK2, nil, sessionID, []byte("wrong-attrs"), cred.ExpiryTime); err == nil && ok {
		t.Fatal("expected wrong attrs to be rejected")
	}
}

func TestVerifyZKProofRejectsWrongWitnessBinding(t *testing.T) {
	cred1, issuerPK2 := issuePathBCredentialForBundleTests(t)
	cred2, _ := issuePathBCredentialForBundleTests(t)
	sessionID := []byte("bundle_wrong_witness")

	b1, pid1, err := zkproof.GenerateAdmissionBundle(cred1, sessionID)
	if err != nil {
		t.Fatalf("GenerateAdmissionBundle(cred1): %v", err)
	}
	b2, _, err := zkproof.GenerateAdmissionBundle(cred2, sessionID)
	if err != nil {
		t.Fatalf("GenerateAdmissionBundle(cred2): %v", err)
	}

	// Attempt to verify with mismatched witness binding (cred from signer1 + deriv from signer2).
	forged := &zkproof.ZKProof{
		CredProof:  b1.CredProof,
		DerivProof: b2.DerivProof,
	}
	if ok, err := zkproof.VerifyZKProof(forged, pid1, issuerPK2, nil, sessionID, cred1.Attributes, cred1.ExpiryTime); err == nil && ok {
		t.Fatal("expected forged witness binding to be rejected")
	}
}

func TestVerifyZKProofNonRevocationPolicyPaths(t *testing.T) {
	cred, issuerPK2 := issuePathBCredentialForBundleTests(t)
	sessionID := []byte("bundle_nonrev_policy")

	bundle, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		t.Fatalf("GenerateAdmissionBundle: %v", err)
	}

	// Non-revoked / no-list path should pass.
	ok, err := zkproof.VerifyZKProof(bundle, pid, issuerPK2, nil, sessionID, cred.Attributes, cred.ExpiryTime)
	if err != nil || !ok {
		t.Fatalf("expected non-revoked (no list) path to pass, ok=%v err=%v", ok, err)
	}

	// Revoked-list policy path (non-empty list) must reject when no non-revocation proof is attached.
	rl := credential.NewRevocationList()
	var salt [32]byte
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	rl.SetEpochSalt(salt)
	revTag, err := credential.ComputeRevocationIDFromSecretWithSalt(cred.SecretKey, salt)
	if err != nil {
		t.Fatalf("ComputeRevocationIDFromSecretWithSalt: %v", err)
	}
	rl.Add(revTag)
	bundle.NonRevProof = nil
	if ok, err := zkproof.VerifyZKProof(bundle, pid, issuerPK2, rl, sessionID, cred.Attributes, cred.ExpiryTime); err == nil && ok {
		t.Fatal("expected revoked/non-revocation-required path to be rejected")
	}
}

