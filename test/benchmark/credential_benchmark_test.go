package benchmark_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
)

// BenchmarkCredentialIssuanceClassical benchmarks classical credential issuance
func BenchmarkCredentialIssuanceClassical(b *testing.B) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		b.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	userID := []byte("benchmark_user_classical")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		userID[0] = byte(i % 256)
		_, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime, 0, [32]byte{})
		if err != nil {
			b.Fatalf("Failed to issue credential: %v", err)
		}
	}
}

// BenchmarkCredentialVerificationClassical benchmarks classical credential verification
func BenchmarkCredentialVerificationClassical(b *testing.B) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		b.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	userID := []byte("benchmark_user_classical")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()

	cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime, 0, [32]byte{})
	if err != nil {
		b.Fatalf("Failed to issue credential: %v", err)
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		valid, err := credential.VerifyCredential(cred, userID)
		if err != nil {
			b.Fatalf("Failed to verify credential: %v", err)
		}
		if !valid {
			b.Fatal("Credential should be valid")
		}
		_ = valid
	}
}
