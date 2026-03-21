package benchmark_test

import (
	"testing"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol"
)

// BenchmarkMessageSizes measures the size of various protocol messages
func BenchmarkMessageSizes(b *testing.B) {
	issuerKeyPairClassical, err := classical.GeneratePSKeyPair()
	if err != nil {
		b.Fatalf("Failed to generate classical issuer key pair: %v", err)
	}

	userID := []byte("benchmark_user")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
	sessionID := []byte("benchmark_session")

	credClassical, err := credential.IssueCredential(issuerKeyPairClassical, userID, attributes, expiryTime)
	if err != nil {
		b.Fatalf("Failed to issue classical credential: %v", err)
	}

	var secretKey [32]byte
	copy(secretKey[:], credClassical.SecretKey[:])
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		b.Fatalf("Failed to derive classical pseudonym: %v", err)
	}
	pidG1 := derivData.Pseudonym

	credProofClassical, _ := zkproof.GenerateCredProof(credClassical, pidG1, sessionID)
	derivProofClassical, _ := zkproof.GenerateDerivProof(secretKey, pidG1, sessionID)
	uniqueProofClassical, _ := zkproof.GenerateUniqueProof(secretKey, pidG1, sessionID)

	b.Run("Classical_Credential", func(b *testing.B) {
		credBytes, _ := credential.SerializeCredentialForSize(credClassical)
		b.ReportMetric(float64(len(credBytes)), "bytes/op")
		b.SetBytes(int64(len(credBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(credBytes)
		}
	})

	b.Run("Classical_Signature_Only", func(b *testing.B) {
		sig1Bytes, _ := classical.G1ToBytes(credClassical.Signature.Sigma1)
		sig2Bytes, _ := classical.G1ToBytes(credClassical.Signature.Sigma2)
		sigBytes := append(sig1Bytes[:48], sig2Bytes[:48]...)
		b.ReportMetric(float64(len(sigBytes)), "bytes/op")
		b.SetBytes(int64(len(sigBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(sigBytes)
		}
	})

	b.Run("Classical_Pseudonym", func(b *testing.B) {
		pidBytes, _ := classical.G1ToBytes(pidG1)
		b.ReportMetric(float64(len(pidBytes)), "bytes/op")
		b.SetBytes(int64(len(pidBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(pidBytes)
		}
	})

	b.Run("Classical_ZKProof_Cred", func(b *testing.B) {
		proofBytes, _ := protocol.SerializeSingleProof(credProofClassical)
		b.ReportMetric(float64(len(proofBytes)), "bytes/op")
		b.SetBytes(int64(len(proofBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(proofBytes)
		}
	})

	b.Run("Classical_ZKProof_Deriv", func(b *testing.B) {
		proofBytes, _ := protocol.SerializeSingleProof(derivProofClassical)
		b.ReportMetric(float64(len(proofBytes)), "bytes/op")
		b.SetBytes(int64(len(proofBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(proofBytes)
		}
	})

	b.Run("Classical_ZKProof_Unique", func(b *testing.B) {
		proofBytes, _ := protocol.SerializeSingleProof(uniqueProofClassical)
		b.ReportMetric(float64(len(proofBytes)), "bytes/op")
		b.SetBytes(int64(len(proofBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(proofBytes)
		}
	})

	b.Run("Classical_ZKProof_Total", func(b *testing.B) {
		zkProofBundle := &zkproof.ZKProof{
			CredProof:   *credProofClassical,
			DerivProof:  *derivProofClassical,
			UniqueProof: *uniqueProofClassical,
		}
		proofBytes, _ := protocol.SerializeZKProof(zkProofBundle)
		b.ReportMetric(float64(len(proofBytes)), "bytes/op")
		b.SetBytes(int64(len(proofBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(proofBytes)
		}
	})

	b.Run("Classical_PseudonymSubmission", func(b *testing.B) {
		pidBytes, _ := classical.G1ToBytes(pidG1)
		var pidBytesArray [48]byte
		copy(pidBytesArray[:], pidBytes[:48])

		zkProofBundle := &zkproof.ZKProof{
			CredProof:   *credProofClassical,
			DerivProof:  *derivProofClassical,
			UniqueProof: *uniqueProofClassical,
		}
		zkProofBytes, _ := protocol.SerializeZKProof(zkProofBundle)

		submission := &protocol.PseudonymSubmission{
			Pseudonym:         pidG1,
			PseudonymBytes:    pidBytesArray,
			SessionID:         sessionID,
			Attributes:        credClassical.Attributes,
			ExpiryTime:        credClassical.ExpiryTime,
			ZKProof:           zkProofBytes,
			CryptographicMode: protocol.CryptographicModeClassical,
		}

		subBytes, _ := protocol.SerializePseudonymSubmission(submission)
		b.ReportMetric(float64(len(subBytes)), "bytes/op")
		b.SetBytes(int64(len(subBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(subBytes)
		}
	})
}
