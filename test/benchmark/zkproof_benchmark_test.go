package benchmark_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
)

// BenchmarkZKProofGenerationClassical benchmarks classical ZK proof generation (all 3 proofs)
func BenchmarkZKProofGenerationClassical(b *testing.B) {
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

	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("benchmark_session_classical")

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		b.Fatalf("Failed to derive pseudonym: %v", err)
	}

	pidG1 := derivData.Pseudonym

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := zkproof.GenerateCredProof(cred, pidG1, sessionID)
		if err != nil {
			b.Fatalf("Failed to generate cred proof: %v", err)
		}

		_, err = zkproof.GenerateDerivProof(secretKey, pidG1, sessionID)
		if err != nil {
			b.Fatalf("Failed to generate deriv proof: %v", err)
		}

		_, err = zkproof.GenerateUniqueProof(secretKey, pidG1, sessionID)
		if err != nil {
			b.Fatalf("Failed to generate unique proof: %v", err)
		}
	}
}

// BenchmarkZKProofVerificationClassical benchmarks classical ZK proof verification
func BenchmarkZKProofVerificationClassical(b *testing.B) {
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

	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("benchmark_session_classical")

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		b.Fatalf("Failed to derive pseudonym: %v", err)
	}

	pidG1 := derivData.Pseudonym

	credProof, err := zkproof.GenerateCredProof(cred, pidG1, sessionID)
	if err != nil {
		b.Fatalf("Failed to generate cred proof: %v", err)
	}

	derivProof, err := zkproof.GenerateDerivProof(secretKey, pidG1, sessionID)
	if err != nil {
		b.Fatalf("Failed to generate deriv proof: %v", err)
	}

	uniqueProof, err := zkproof.GenerateUniqueProof(secretKey, pidG1, sessionID)
	if err != nil {
		b.Fatalf("Failed to generate unique proof: %v", err)
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := zkproof.VerifyCredProof(credProof, pidG1, issuerKeyPair, sessionID, cred.Attributes, cred.ExpiryTime)
		if err != nil {
			b.Fatalf("Failed to verify cred proof: %v", err)
		}

		_, err = zkproof.VerifyDerivProof(derivProof, pidG1, sessionID)
		if err != nil {
			b.Fatalf("Failed to verify deriv proof: %v", err)
		}

		_, err = zkproof.VerifyUniqueProof(uniqueProof, pidG1, sessionID)
		if err != nil {
			b.Fatalf("Failed to verify unique proof: %v", err)
		}
	}
}
