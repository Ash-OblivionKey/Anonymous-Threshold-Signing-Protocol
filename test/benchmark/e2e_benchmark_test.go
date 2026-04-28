package benchmark_test

import (
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol/coordinator"
	"tsig/internal/protocol/messages"
)

// BenchmarkEndToEndFlowClassical benchmarks the client-side credential flow (Classical).
// Measures: Credential issuance + Pseudonym derivation + ZK proof generation (CredProof + DerivProof).
// Matches the production signer: π_unique is NOT generated (removed in audit; sybil resistance
// is enforced by the coordinator's duplicate-pid map — see architecture.md §4.4).
// Does NOT include coordinator submission or FROST signing.
// See BenchmarkProtocolFlowWithParticipants for admission benchmarks.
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
		cred, err := credential.IssueCredential(issuerKeyPair, userID, attributes, expiryTime, 0, [32]byte{})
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
		// π_unique intentionally omitted: production signer does not generate it.
	}
}

// BenchmarkProtocolFlowWithParticipants benchmarks protocol flow with varying participant counts.
// Each b.N iteration uses a fresh session ID so every admission is a genuine first-time
// ZK-verified admission rather than the cheap duplicate-pseudonym rejection path.
func BenchmarkProtocolFlowWithParticipants(b *testing.B) {
	participantCounts := []int{2, 5, 10, 20, 50, 100}

	for _, numParticipants := range participantCounts {
		b.Run(fmt.Sprintf("Participants_%d", numParticipants), func(b *testing.B) {
			issuerKeyPair, err := classical.GeneratePSKeyPair2()
			if err != nil {
				b.Fatalf("Failed to generate Path-B issuer key pair: %v", err)
			}

			// Issue credentials once — they are session-independent.
			credentials := make([]*credential.Credential, numParticipants)

			for i := 0; i < numParticipants; i++ {
				attributes := []byte("authorized")
				expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
				var sk [32]byte
				if _, err := rand.Read(sk[:]); err != nil {
					b.Fatalf("rand.Read secret key: %v", err)
				}
				req, err := credential.IssueCredentialRequest(sk, attributes, expiryTime, 0, [32]byte{})
				if err != nil {
					b.Fatalf("IssueCredentialRequest: %v", err)
				}
				sig, err := credential.IssueCredentialSign(issuerKeyPair, req)
				if err != nil {
					b.Fatalf("IssueCredentialSign: %v", err)
				}
				cred, err := credential.IssueCredentialFinalize(sk, sig, issuerKeyPair.Public(), req.Attributes, req.ExpiryTime)
				if err != nil {
					b.Fatalf("IssueCredentialFinalize: %v", err)
				}
				credentials[i] = cred
			}

			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				// Fresh session per iteration: admissions use fresh session-bound pseudonyms.
				// are unique, so every admission goes through full ZK verification.
				sessionID := []byte(fmt.Sprintf("bench_flow_%d_%d", numParticipants, i))
				flow := coordinator.NewProtocolFlow(issuerKeyPair.Public())
				if err := flow.InitializeSession(sessionID, numParticipants, numParticipants*2, "sum"); err != nil {
					b.Fatalf("Failed to initialize session: %v", err)
				}

				for j := 0; j < numParticipants; j++ {
					zkProofBundle, currentPseudonym, err := zkproof.GenerateAdmissionBundle(credentials[j], sessionID)
					if err != nil {
						b.Fatalf("GenerateAdmissionBundle: %v", err)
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
						Pseudonym:      currentPseudonym,
						PseudonymBytes: pidBytesArray,
						SessionID:      sessionID,
						Attributes:     credentials[j].Attributes,
						ExpiryTime:     credentials[j].ExpiryTime,
						ZKProof:        zkProofBytes,
					}

					resp, err := flow.ProcessPseudonymSubmission(submission)
					if err != nil {
						b.Fatalf("Failed to process submission: %v", err)
					}
					if resp != nil && !resp.Accepted {
						b.Fatalf("Admission rejected (participant %d, iter %d): %s", j, i, resp.Reason)
					}
				}
			}
		})
	}
}
