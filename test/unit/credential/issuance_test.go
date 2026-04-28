package credential_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
)

// TestIssueCredential tests credential issuance
func TestIssueCredential(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Issue credential
	userID := []byte("test_user_123")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()

	cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime, 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	if cred == nil {
		t.Fatal("Credential is nil")
	}

	// Check credential structure
	if len(cred.SecretKey) != 32 {
		t.Errorf("Expected secret key length 32, got %d", len(cred.SecretKey))
	}

	if cred.Signature.Sigma1 == nil || cred.Signature.Sigma2 == nil {
		t.Error("Signature components are nil")
	}

	if cred.PublicParams.IssuerPublicX == nil || cred.PublicParams.IssuerPublicY == nil {
		t.Error("Issuer public key points are nil")
	}
}

// TestVerifyCredential tests credential verification
func TestVerifyCredential(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Issue credential
	userID := []byte("test_user_123")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()

	cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime, 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	// Verify credential with correct user ID
	isValid, err := credential.VerifyCredential(cred, userID)
	if err != nil {
		t.Fatalf("Failed to verify credential: %v", err)
	}
	if !isValid {
		t.Error("Credential verification failed for valid credential")
	}
}

// TestCredentialExpiry tests credential expiry checking
func TestCredentialExpiry(t *testing.T) {
	// Generate issuer key pair
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	// Issue expired credential
	userID := []byte("test_user_123")
	attributes := []byte("authorized")
	expiredTime := time.Now().Add(-24 * time.Hour).Unix() // Expired 24 hours ago

	cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiredTime, 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	// Verify expired credential (should fail)
	isValid, err := credential.VerifyCredential(cred, userID)
	if err == nil && isValid {
		t.Error("Expired credential should not be valid")
	}
}

func TestIssueCredentialPathBFlow(t *testing.T) {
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
	expiry := time.Now().Add(365 * 24 * time.Hour).Unix()
	var gid [32]byte
	gid[0] = 7

	req, err := credential.IssueCredentialRequest(sk, attrs, expiry, 3, gid)
	if err != nil {
		t.Fatalf("IssueCredentialRequest: %v", err)
	}
	sig, err := credential.IssueCredentialSign(issuerKP2, req)
	if err != nil {
		t.Fatalf("IssueCredentialSign: %v", err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, issuerKP2.Public(), req.Attributes, expiry)
	if err != nil {
		t.Fatalf("IssueCredentialFinalize: %v", err)
	}
	if cred == nil {
		t.Fatal("credential is nil")
	}
	if cred.Signature.Sigma1 == nil || cred.Signature.Sigma2 == nil {
		t.Fatal("credential signature missing")
	}
}

func TestIssueCredentialPathBRejectsTamperedRequest(t *testing.T) {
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

	req, err := credential.IssueCredentialRequest(sk, []byte("a"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatalf("IssueCredentialRequest: %v", err)
	}
	// Tamper proof response.
	req.Proof.Response, err = classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("GenerateRandomScalar: %v", err)
	}
	if _, err := credential.IssueCredentialSign(issuerKP2, req); err == nil {
		t.Fatal("expected IssueCredentialSign to reject tampered proof")
	}
}

func TestIssueCredentialPathBRejectsTamperedKAndSignature(t *testing.T) {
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

	req, err := credential.IssueCredentialRequest(sk, []byte("a"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatalf("IssueCredentialRequest: %v", err)
	}

	// Tamper K without updating proof.
	randomScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("GenerateRandomScalar: %v", err)
	}
	req.KeyCommitment = classical.ScalarMult(randomScalar, classical.G1Generator())
	if _, err := credential.IssueCredentialSign(issuerKP2, req); err == nil {
		t.Fatal("expected IssueCredentialSign to reject tampered K")
	}

	// Fresh valid request then tamper returned signature before finalize.
	req2, err := credential.IssueCredentialRequest(sk, []byte("a"), time.Now().Add(time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatalf("IssueCredentialRequest: %v", err)
	}
	sig, err := credential.IssueCredentialSign(issuerKP2, req2)
	if err != nil {
		t.Fatalf("IssueCredentialSign: %v", err)
	}
	// Corrupt sigma2.
	badScalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("GenerateRandomScalar: %v", err)
	}
	sig.Sigma2 = classical.ScalarMult(badScalar, classical.G1Generator())
	if _, err := credential.IssueCredentialFinalize(sk, sig, issuerKP2.Public(), req2.Attributes, req2.ExpiryTime); err == nil {
		t.Fatal("expected IssueCredentialFinalize to reject tampered signature")
	}
}
