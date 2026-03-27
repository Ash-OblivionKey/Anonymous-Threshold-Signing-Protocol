package credential_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
)

// TestEncryptDecryptCredential tests credential encryption and decryption
func TestEncryptDecryptCredential(t *testing.T) {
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

	// Encrypt credential
	masterPassword := []byte("test_master_password_123")
	encCred, err := credential.EncryptCredential(cred, masterPassword)
	if err != nil {
		t.Fatalf("Failed to encrypt credential: %v", err)
	}

	if encCred == nil {
		t.Fatal("Encrypted credential is nil")
	}

	if len(encCred.EncryptedSecretKey) == 0 {
		t.Error("Encrypted secret key is empty")
	}

	if len(encCred.Nonce) != 12 {
		t.Errorf("Expected nonce length 12, got %d", len(encCred.Nonce))
	}

	if len(encCred.Salt) != 32 {
		t.Errorf("Expected salt length 32, got %d", len(encCred.Salt))
	}

	// Decrypt credential
	decryptedCred, err := credential.DecryptCredential(encCred, masterPassword)
	if err != nil {
		t.Fatalf("Failed to decrypt credential: %v", err)
	}

	if decryptedCred == nil {
		t.Fatal("Decrypted credential is nil")
	}

	// Verify decrypted credential matches original
	if decryptedCred.SecretKey != cred.SecretKey {
		t.Error("Decrypted secret key does not match original")
	}

	// Verify with wrong password (should fail)
	_, err = credential.DecryptCredential(encCred, []byte("wrong_password"))
	if err == nil {
		t.Error("Decryption should fail with wrong password")
	}
}

