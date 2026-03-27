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
