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
	"tsig/internal/protocol/frost"
	"tsig/internal/protocol/messages"
)

// BenchmarkFROSTSigning benchmarks the full FROST(ristretto255, SHA-512) signing
// protocol: TrustedDealerKeyGen + Round 1 (Commit × t) + Round 2 (Sign × t) +
// Aggregate + Verify.  Each sub-benchmark fixes both the threshold t and the
// participant count n (here n == t, matching the coordinator's t-of-t model).
func BenchmarkFROSTSigning(b *testing.B) {
	thresholds := []uint16{2, 5, 10, 20}
	msg := []byte("FROST-benchmark-message")

	for _, t := range thresholds {
		n := t // t-of-t, matching the coordinator model
		b.Run(fmt.Sprintf("t=%d_n=%d", t, n), func(b *testing.B) {
			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				// ---- Trusted dealer key generation ----
				gpk, shares, err := frost.TrustedDealerKeyGen(t, n, rand.Reader)
				if err != nil {
					b.Fatalf("keygen: %v", err)
				}

				// ---- Round 1: generate nonces for all t signers ----
				nonces := make([]*frost.Nonce, n)
				commitments := make([]frost.NonceCommitment, n)
				for j := uint16(0); j < n; j++ {
					nonce, comm, err := frost.Commit(shares[j].Index, shares[j], rand.Reader)
					if err != nil {
						b.Fatalf("Round1[%d]: %v", j, err)
					}
					nonces[j] = nonce
					commitments[j] = *comm
				}

				// ---- Round 2: compute partial signatures ----
				partials := make([]frost.PartialSignature, n)
				for j := uint16(0); j < n; j++ {
					ps, err := frost.Sign(msg, shares[j], gpk, nonces[j], commitments)
					if err != nil {
						b.Fatalf("Round2[%d]: %v", j, err)
					}
					partials[j] = *ps
				}

				// ---- Aggregate ----
				pubKeys := frost.PublicKeySharesFromKeyShares(shares)
				sig, err := frost.Aggregate(msg, commitments, partials, gpk, pubKeys)
				if err != nil {
					b.Fatalf("Aggregate: %v", err)
				}

				// ---- Verify ----
				valid, err := frost.Verify(msg, sig, gpk)
				if err != nil {
					b.Fatalf("Verify: %v", err)
				}
				if !valid {
					b.Fatal("FROST signature failed verification")
				}
			}
		})
	}
}

// BenchmarkFROSTKeyGen benchmarks trusted-dealer key generation in isolation.
func BenchmarkFROSTKeyGen(b *testing.B) {
	thresholds := []uint16{2, 5, 10, 20}

	for _, t := range thresholds {
		n := t
		b.Run(fmt.Sprintf("t=%d_n=%d", t, n), func(b *testing.B) {
			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				_, _, err := frost.TrustedDealerKeyGen(t, n, rand.Reader)
				if err != nil {
					b.Fatalf("keygen: %v", err)
				}
			}
		})
	}
}

// BenchmarkEndToEndDistributed measures the combined cost of the full TSIG session:
// credential issuance + pseudonym derivation + ZK proof generation + coordinator admission
// (per signer) + FROST keygen + Round 1 (Commit × t) + Round 2 (Sign × t) + Aggregate + Verify.
// This is the "wall-clock" cost of one complete signing round as seen by the coordinator,
// and the basis for the "admission overhead over plain FROST" claim in the paper.
// Compare against BenchmarkFROSTSigning/t=N_n=N for the FROST-only baseline.
func BenchmarkEndToEndDistributed(b *testing.B) {
	thresholds := []int{2, 5, 10, 20}

	for _, threshold := range thresholds {
		threshold := threshold
		b.Run(fmt.Sprintf("t=%d", threshold), func(b *testing.B) {
			// Setup: one issuer key pair reused across iterations (keygen not under test).
			issuerKP, err := classical.GeneratePSKeyPair()
			if err != nil {
				b.Fatalf("GeneratePSKeyPair: %v", err)
			}

			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				// ---- Fresh session ----
				sessionID := []byte(fmt.Sprintf("bench-e2e-t%d-iter%d", threshold, i))
				flow := coordinator.NewProtocolFlow(issuerKP)
				if err := flow.InitializeSession(sessionID, threshold, threshold+2, "FROST-dist"); err != nil {
					b.Fatalf("InitializeSession: %v", err)
				}
				sess := flow.Coordinator

				// ---- Admission: t signers each issue a credential + ZK proof + submit ----
				for s := 0; s < threshold; s++ {
					cred, err := credential.IssueCredential(issuerKP,
						[]byte(fmt.Sprintf("bench-user-%d-%d-%d", threshold, i, s)),
						[]byte("authorized"),
						time.Now().Add(365*24*time.Hour).Unix(), 0, [32]byte{})
					if err != nil {
						b.Fatalf("IssueCredential: %v", err)
					}

					_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
					if err != nil {
						b.Fatalf("DerivePseudonym: %v", err)
					}
					var pidBytes [48]byte
					pidB, err := classical.G1ToBytes(derivData.Pseudonym)
					if err != nil {
						b.Fatalf("G1ToBytes: %v", err)
					}
					copy(pidBytes[:], pidB[:48])

					credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
					if err != nil {
						b.Fatalf("GenerateCredProof: %v", err)
					}
					derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
					if err != nil {
						b.Fatalf("GenerateDerivProof: %v", err)
					}
					uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionID)
					if err != nil {
						b.Fatalf("GenerateUniqueProof: %v", err)
					}
					nonRev, err := zkproof.GenerateNonRevProof(cred, nil)
					if err != nil {
						b.Fatalf("GenerateNonRevProof: %v", err)
					}
					zkProof := &zkproof.ZKProof{
						CredProof:   *credProof,
						DerivProof:  *derivProof,
						UniqueProof: *uniqueProof,
						NonRevProof: nonRev,
					}
					zkBytes, err := messages.SerializeZKProof(zkProof)
					if err != nil {
						b.Fatalf("SerializeZKProof: %v", err)
					}
					sub := &messages.PseudonymSubmission{
						Pseudonym:      derivData.Pseudonym,
						PseudonymBytes: pidBytes,
						SessionID:      sessionID,
						Attributes:     cred.Attributes,
						ExpiryTime:     cred.ExpiryTime,
						ZKProof:        zkBytes,
					}
					resp, err := flow.ProcessPseudonymSubmission(sub)
					if err != nil || !resp.Accepted {
						b.Fatalf("admission %d rejected: err=%v reason=%s", s, err, resp.Reason)
					}
				}

				// ---- FROST signing: Round 1, Round 2, Aggregate, Verify ----
				sess.FROSTMu.Lock()
				shareKeys := make([]string, 0, len(sess.FROSTKeyShares))
				for k := range sess.FROSTKeyShares {
					shareKeys = append(shareKeys, k)
				}
				signers := make([]*frost.KeyShare, len(shareKeys))
				for j, k := range shareKeys {
					ks, err := frost.UnmarshalKeyShareWire(sess.FROSTKeyShares[k])
					if err != nil {
						sess.FROSTMu.Unlock()
						b.Fatalf("UnmarshalKeyShareWire: %v", err)
					}
					signers[j] = ks
					delete(sess.FROSTKeyShares, k)
				}
				sess.FROSTMu.Unlock()

				gpk, err := frost.UnmarshalGroupPublicKeyWire(sess.FROSTGroupPK)
				if err != nil {
					b.Fatalf("UnmarshalGroupPublicKeyWire: %v", err)
				}
				msg := sess.FROSTMessageToSign

				nonces := make([]*frost.Nonce, len(signers))
				commitments := make([]frost.NonceCommitment, len(signers))
				for j, ks := range signers {
					nonce, comm, err := frost.Commit(ks.Index, ks, rand.Reader)
					if err != nil {
						b.Fatalf("Commit[%d]: %v", j, err)
					}
					nonces[j] = nonce
					commitments[j] = *comm
				}

				partials := make([]frost.PartialSignature, len(signers))
				for j, ks := range signers {
					ps, err := frost.Sign(msg, ks, gpk, nonces[j], commitments)
					if err != nil {
						b.Fatalf("Sign[%d]: %v", j, err)
					}
					partials[j] = *ps
				}

				pubKeys := frost.PublicKeySharesFromKeyShares(signers)
				sig, err := frost.Aggregate(msg, commitments, partials, gpk, pubKeys)
				if err != nil {
					b.Fatalf("Aggregate: %v", err)
				}
				valid, err := frost.Verify(msg, sig, gpk)
				if err != nil || !valid {
					b.Fatalf("Verify: ok=%v err=%v", valid, err)
				}
			}
		})
	}
}

// BenchmarkFROSTAggregate benchmarks Aggregate + Verify in isolation,
// with keygen and nonce generation performed once in setup.
func BenchmarkFROSTAggregate(b *testing.B) {
	thresholds := []uint16{2, 5, 10, 20}
	msg := []byte("FROST-aggregate-benchmark-message")

	for _, t := range thresholds {
		n := t
		b.Run(fmt.Sprintf("t=%d_n=%d", t, n), func(b *testing.B) {
			// Setup: keygen once, then pre-generate one set of partial sigs.
			// The benchmark loop re-uses pre-built commitments and partials to
			// isolate Aggregate + Verify cost from Round 1/2 cost.
			gpk, shares, err := frost.TrustedDealerKeyGen(t, n, rand.Reader)
			if err != nil {
				b.Fatalf("keygen: %v", err)
			}

			nonces := make([]*frost.Nonce, n)
			commitments := make([]frost.NonceCommitment, n)
			for j := uint16(0); j < n; j++ {
				nonce, comm, err := frost.Commit(shares[j].Index, shares[j], rand.Reader)
				if err != nil {
					b.Fatalf("setup Round1[%d]: %v", j, err)
				}
				nonces[j] = nonce
				commitments[j] = *comm
			}

			partials := make([]frost.PartialSignature, n)
			for j := uint16(0); j < n; j++ {
				ps, err := frost.Sign(msg, shares[j], gpk, nonces[j], commitments)
				if err != nil {
					b.Fatalf("setup Round2[%d]: %v", j, err)
				}
				partials[j] = *ps
			}

			pubKeys := frost.PublicKeySharesFromKeyShares(shares)

			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				sig, err := frost.Aggregate(msg, commitments, partials, gpk, pubKeys)
				if err != nil {
					b.Fatalf("Aggregate: %v", err)
				}
				valid, err := frost.Verify(msg, sig, gpk)
				if err != nil {
					b.Fatalf("Verify: %v", err)
				}
				if !valid {
					b.Fatal("FROST signature failed verification")
				}
			}
		})
	}
}
