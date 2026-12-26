package benchmark_test

import (
	"crypto/rand"
	"math"
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
)

func issuePathBCredentialForSecurityBench(b *testing.B, attrs []byte, expiry int64) (*credential.Credential, *classical.PSKeyPair2Public) {
	b.Helper()
	issuerKP2, err := classical.GeneratePSKeyPair2()
	if err != nil {
		b.Fatalf("GeneratePSKeyPair2: %v", err)
	}
	secret, err := classical.GenerateRandomScalar()
	if err != nil {
		b.Fatalf("GenerateRandomScalar: %v", err)
	}
	secretBytes, err := classical.ScalarToBytes(secret)
	if err != nil {
		b.Fatalf("ScalarToBytes: %v", err)
	}
	var sk [32]byte
	copy(sk[:], secretBytes[:])
	req, err := credential.IssueCredentialRequest(sk, attrs, expiry, 0, [32]byte{})
	if err != nil {
		b.Fatalf("IssueCredentialRequest: %v", err)
	}
	sig, err := credential.IssueCredentialSign(issuerKP2, req)
	if err != nil {
		b.Fatalf("IssueCredentialSign: %v", err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, issuerKP2.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		b.Fatalf("IssueCredentialFinalize: %v", err)
	}
	return cred, issuerKP2.Public()
}

// BenchmarkUnlinkabilityEntropy measures entropy of pseudonyms for unlinkability verification
// Higher entropy indicates better unlinkability
func BenchmarkUnlinkabilityEntropy(b *testing.B) {
	numUsers := 100
	numSessions := 10

	pseudonymBytes := make([][]byte, numUsers*numSessions)
	idx := 0

	for user := 0; user < numUsers; user++ {
		userID := make([]byte, 32)
		if _, err := rand.Read(userID); err != nil {
			b.Fatalf("rand.Read userID: %v", err)
		}
		attributes := []byte("authorized")
		expiryTime := int64(9999999999)

		_ = userID
		cred, _ := issuePathBCredentialForSecurityBench(b, attributes, expiryTime)

		var secretKey [32]byte
		copy(secretKey[:], cred.SecretKey[:])

		for session := 0; session < numSessions; session++ {
			sessionID := make([]byte, 32)
			if _, err := rand.Read(sessionID); err != nil {
				b.Fatalf("rand.Read sessionID: %v", err)
			}

			_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
			if err != nil {
				b.Fatalf("Failed to derive pseudonym: %v", err)
			}

			pidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
			if err != nil {
				b.Fatalf("Failed to serialize pseudonym: %v", err)
			}

			pseudonymBytes[idx] = pidBytes[:48]
			idx++
		}
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		entropy := calculateEntropy(pseudonymBytes)
		_ = entropy
	}
}

// calculateEntropy calculates Shannon entropy of byte sequences
func calculateEntropy(data [][]byte) float64 {
	if len(data) == 0 {
		return 0
	}

	freq := make(map[byte]int)
	totalBytes := 0

	for _, seq := range data {
		for _, b := range seq {
			freq[b]++
			totalBytes++
		}
	}

	entropy := 0.0
	for _, count := range freq {
		if count > 0 {
			prob := float64(count) / float64(totalBytes)
			entropy -= prob * math.Log2(prob)
		}
	}

	return entropy
}

// BenchmarkSybilResistance measures duplicate detection effectiveness
func BenchmarkSybilResistance(b *testing.B) {
	userID := make([]byte, 32)
	if _, err := rand.Read(userID); err != nil {
		b.Fatalf("rand.Read userID: %v", err)
	}
	attributes := []byte("authorized")
	expiryTime := int64(9999999999)

	_ = userID
	cred, _ := issuePathBCredentialForSecurityBench(b, attributes, expiryTime)

	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("sybil_test_session")

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, derivData1, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			b.Fatalf("Failed to derive pseudonym 1: %v", err)
		}

		_, derivData2, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			b.Fatalf("Failed to derive pseudonym 2: %v", err)
		}

		pid1Bytes, err := classical.G1ToBytes(derivData1.Pseudonym)
		if err != nil {
			b.Fatalf("G1ToBytes pid1: %v", err)
		}
		pid2Bytes, err := classical.G1ToBytes(derivData2.Pseudonym)
		if err != nil {
			b.Fatalf("G1ToBytes pid2: %v", err)
		}

		if string(pid1Bytes[:48]) != string(pid2Bytes[:48]) {
			b.Fatal("Pseudonyms should be identical for same credential and session")
		}
	}
}

// BenchmarkZKProofSoundness measures ZK proof rejection rate for invalid proofs
func BenchmarkZKProofSoundness(b *testing.B) {
	userID := []byte("soundness_test_user")
	attributes := []byte("authorized")
	expiryTime := int64(9999999999)

	_ = userID
	cred, issuerPK2 := issuePathBCredentialForSecurityBench(b, attributes, expiryTime)

	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("soundness_test_session")

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		b.Fatalf("Failed to derive pseudonym: %v", err)
	}
	pidG1 := derivData.Pseudonym

	validProof, err := zkproof.GenerateCredProof(cred, pidG1, sessionID)
	if err != nil {
		b.Fatalf("Failed to generate valid proof: %v", err)
	}

	b.ResetTimer()
	b.ReportAllocs()

	rejectionCount := 0

	for i := 0; i < b.N; i++ {
		invalidProof := *validProof

		// pi_cred uses CommitmentGT + Response1; Commitment1 is nil. Corrupt G1 commitment
		// when present (pi_deriv-style proofs); otherwise flip the Schnorr response scalar.
		if invalidProof.Commitment1 != nil {
			corruptedCommitBytes, err := classical.G1ToBytes(invalidProof.Commitment1)
			if err != nil {
				b.Fatalf("Failed to serialize commitment: %v", err)
			}
			corruptedCommitBytes[0] ^= 0xFF
			corruptedCommitBytes[1] ^= 0xFF
			corruptedCommit, err := classical.G1FromBytes(corruptedCommitBytes)
			if err == nil {
				invalidProof.Commitment1 = corruptedCommit
			} else {
				response1Bytes, err := classical.ScalarToBytes(invalidProof.Response1)
				if err != nil {
					b.Fatalf("ScalarToBytes: %v", err)
				}
				response1Bytes[0] ^= 0xFF
				invalidScalar, err2 := classical.ScalarFromBytes(response1Bytes[:])
				if err2 == nil {
					invalidProof.Response1 = invalidScalar
				}
			}
		} else {
			response1Bytes, err := classical.ScalarToBytes(invalidProof.Response1)
			if err != nil {
				b.Fatalf("ScalarToBytes: %v", err)
			}
			response1Bytes[0] ^= 0xFF
			corruptedResp, err := classical.ScalarFromBytes(response1Bytes[:])
			if err != nil {
				b.Fatalf("corrupt response: %v", err)
			}
			invalidProof.Response1 = corruptedResp
		}

		valid, err := zkproof.VerifyCredProofPathB(&invalidProof, pidG1, issuerPK2, sessionID, cred.Attributes, cred.ExpiryTime)
		if err != nil || !valid {
			rejectionCount++
		}
	}

	b.ReportMetric(float64(rejectionCount), "rejections")
	b.ReportMetric(float64(b.N-rejectionCount), "incorrect_acceptances")

	if rejectionCount < b.N {
		b.Logf("WARNING: %d invalid proofs were incorrectly accepted (soundness failure)", b.N-rejectionCount)
	}
}

// BenchmarkZKProofCompleteness measures ZK proof acceptance rate for valid proofs
func BenchmarkZKProofCompleteness(b *testing.B) {
	userID := []byte("completeness_test_user")
	attributes := []byte("authorized")
	expiryTime := int64(9999999999)

	_ = userID
	cred, issuerPK2 := issuePathBCredentialForSecurityBench(b, attributes, expiryTime)

	var secretKey [32]byte
	copy(secretKey[:], cred.SecretKey[:])
	sessionID := []byte("completeness_test_session")

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		b.Fatalf("Failed to derive pseudonym: %v", err)
	}
	pidG1 := derivData.Pseudonym

	b.ResetTimer()
	b.ReportAllocs()

	acceptanceCount := 0

	for i := 0; i < b.N; i++ {
		proof, err := zkproof.GenerateCredProof(cred, pidG1, sessionID)
		if err != nil {
			b.Fatalf("Failed to generate proof: %v", err)
		}

		valid, err := zkproof.VerifyCredProofPathB(proof, pidG1, issuerPK2, sessionID, cred.Attributes, cred.ExpiryTime)
		if err == nil && valid {
			acceptanceCount++
		}
	}

	b.ReportMetric(float64(acceptanceCount), "acceptances")
}
