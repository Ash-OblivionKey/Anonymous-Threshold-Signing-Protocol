package benchmark_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
)

// TestCredentialClassicalSizeBreakdown analyzes the size breakdown of classical credentials
func TestCredentialClassicalSizeBreakdown(t *testing.T) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	userID := []byte("test_user")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()

	cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime, 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	t.Logf("=== Classical Credential Size Breakdown ===")
	t.Logf("SecretKey: %d bytes", len(cred.SecretKey))
	t.Logf("Attributes: %d bytes", len(cred.Attributes))
	t.Logf("MessageHash (Scalar): present")

	sig1Bytes, _ := classical.G1ToBytes(cred.Signature.Sigma1)
	sig2Bytes, _ := classical.G1ToBytes(cred.Signature.Sigma2)
	t.Logf("Signature.Sigma1: %d bytes (G1 point)", len(sig1Bytes))
	t.Logf("Signature.Sigma2: %d bytes (G1 point)", len(sig2Bytes))
	t.Logf("Total Signature: %d bytes (two G1 points)", len(sig1Bytes)+len(sig2Bytes))

	credBytes, err := credential.SerializeCredentialForSize(cred)
	if err != nil {
		t.Fatalf("Failed to serialize credential: %v", err)
	}
	t.Logf("Serialized credential size: %d bytes", len(credBytes))
}
