package benchmark_test

import (
	"fmt"
	"testing"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol/coordinator"
	"umpc/internal/protocol/messages"
	"umpc/internal/protocol/mpc"
)

// BenchmarkEndToEndFlowClassical benchmarks complete end-to-end flow (Classical)
// Measures: Credential issuance + Pseudonym derivation + ZK proof generation + Submission
func BenchmarkEndToEndFlowClassical(b *testing.B) {
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		b.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	userID := []byte("benchmark_user_e2e_classical")
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
	sessionID := []byte("benchmark_e2e_session_classical")

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		userID[0] = byte(i % 256)
		cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
		if err != nil {
			b.Fatalf("Failed to issue credential: %v", err)
		}

		var secretKey [32]byte
		copy(secretKey[:], cred.SecretKey[:])
		sessionID[0] = byte(i % 256)
		_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			b.Fatalf("Failed to derive pseudonym: %v", err)
		}
		pidG1 := derivData.Pseudonym

		_, err = zkproof.GenerateCredProof(cred, pidG1, sessionID)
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

// BenchmarkProtocolFlowWithParticipants benchmarks protocol flow with varying participant counts
func BenchmarkProtocolFlowWithParticipants(b *testing.B) {
	participantCounts := []int{2, 5, 10, 20, 50, 100}

	for _, numParticipants := range participantCounts {
		b.Run(fmt.Sprintf("Participants_%d", numParticipants), func(b *testing.B) {
			issuerKeyPair, err := classical.GeneratePSKeyPair()
			if err != nil {
				b.Fatalf("Failed to generate issuer key pair: %v", err)
			}

			flow := coordinator.NewProtocolFlow(issuerKeyPair)
			sessionID := []byte("benchmark_protocol_flow")

			err = flow.InitializeSession(sessionID, numParticipants, numParticipants*2, string(mpc.MPCFunctionSum))
			if err != nil {
				b.Fatalf("Failed to initialize session: %v", err)
			}

			credentials := make([]*credential.Credential, numParticipants)
			secretKeys := make([][32]byte, numParticipants)
			pseudonyms := make([]*classical.G1, numParticipants)

			for i := 0; i < numParticipants; i++ {
				userID := []byte(fmt.Sprintf("benchmark_user_%d", i))
				attributes := []byte("authorized")
				expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()

				cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime)
				if err != nil {
					b.Fatalf("Failed to issue credential: %v", err)
				}
				credentials[i] = cred

				copy(secretKeys[i][:], cred.SecretKey[:])
				_, derivData, err := pseudonym.DerivePseudonym(secretKeys[i], sessionID)
				if err != nil {
					b.Fatalf("Failed to derive pseudonym: %v", err)
				}
				pseudonyms[i] = derivData.Pseudonym
			}

			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				for j := 0; j < numParticipants; j++ {
					_, derivData, err := pseudonym.DerivePseudonym(secretKeys[j], sessionID)
					if err != nil {
						b.Fatalf("Failed to derive pseudonym: %v", err)
					}
					currentPseudonym := derivData.Pseudonym

					credProof, err := zkproof.GenerateCredProof(credentials[j], currentPseudonym, sessionID)
					if err != nil {
						b.Fatalf("Failed to generate cred proof: %v", err)
					}

					derivProof, err := zkproof.GenerateDerivProof(secretKeys[j], currentPseudonym, sessionID)
					if err != nil {
						b.Fatalf("Failed to generate deriv proof: %v", err)
					}

					uniqueProof, err := zkproof.GenerateUniqueProof(secretKeys[j], currentPseudonym, sessionID)
					if err != nil {
						b.Fatalf("Failed to generate unique proof: %v", err)
					}

					zkProofBundle := &zkproof.ZKProof{
						CredProof:   *credProof,
						DerivProof:  *derivProof,
						UniqueProof: *uniqueProof,
					}

					zkProofBytes, err := messages.SerializeZKProof(zkProofBundle)
					if err != nil {
						b.Fatalf("Failed to serialize ZK proof: %v", err)
					}

					pidBytes, err := classical.G1ToBytes(currentPseudonym)
					if err != nil {
						b.Fatalf("Failed to serialize pseudonym: %v", err)
					}
					var pidBytesArray [48]byte
					copy(pidBytesArray[:], pidBytes[:48])

					submission := &messages.PseudonymSubmission{
						Pseudonym:         currentPseudonym,
						PseudonymBytes:    pidBytesArray,
						SessionID:         sessionID,
						Attributes:        credentials[j].Attributes,
						ExpiryTime:        credentials[j].ExpiryTime,
						ZKProof:           zkProofBytes,
						CryptographicMode: messages.CryptographicModeClassical,
					}

					_, err = flow.ProcessPseudonymSubmission(submission)
					if err != nil {
						b.Fatalf("Failed to process submission: %v", err)
					}
				}
			}
		})
	}
}
