package benchmark_test

import (
	"fmt"
	"math/rand"
	"testing"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/protocol/mpc"
)

// BenchmarkMPCExecution benchmarks MPC execution for different functions
func BenchmarkMPCExecution(b *testing.B) {
	functions := []mpc.MPCFunction{
		mpc.MPCFunctionSum,
		mpc.MPCFunctionAverage,
		mpc.MPCFunctionMax,
		mpc.MPCFunctionMin,
		mpc.MPCFunctionProduct,
	}

	// Participant counts for scalability analysis
	// Recommended for research: 10, 50, 100 (as per INTERNAL_CODE_ASSESSMENT_REPORT.md)
	// Full set: []int{2, 5, 10, 20, 50, 100}
	// Fast set (for quick testing): []int{2, 5, 10}
	// Note: 500 participants would require 250,000 shares (O(n²)) and significant memory
	// Memory requirements: 50 participants ~16-32GB, 100 participants ~64GB
	// With 120GB RAM, full set is enabled
	participantCounts := []int{2, 5, 10, 20, 50, 100}

	for _, mpcFunc := range functions {
		for _, numParticipants := range participantCounts {
			b.Run(fmt.Sprintf("%s_%dParticipants", mpcFunc, numParticipants), func(b *testing.B) {
				// Setup: Create MPC engine (secure on-shares engine)
				// Note: max/min/product reconstruct per-participant inputs for research purposes.
				engine := &mpc.SecureMPCEngine{}
				engine.MPCFunction = mpcFunc

				// Use constant session ID to avoid slice comparison issues
				sessionID := []byte("benchmark_mpc_session")

				// Initialize with unique participants (each needs unique pseudonym)
				participants := make([]*classical.G1, numParticipants)
				for i := range participants {
					// Generate unique pseudonym for each participant
					// Use deterministic but unique values
					input := []byte(fmt.Sprintf("benchmark_participant_%d_%d", numParticipants, i))
					dst := []byte("UMPC_BENCHMARK_PSEUDONYM")
					scalar, err := classical.HashToScalar(input, dst)
					if err != nil {
						b.Fatalf("Failed to hash to scalar: %v", err)
					}
					generator := classical.G1Generator()
					participants[i] = classical.ScalarMult(scalar, generator)
				}

				err := engine.Initialize(participants, sessionID)
				if err != nil {
					b.Fatalf("Failed to initialize MPC engine: %v", err)
				}

				// Pre-generate secrets and shares data (but create fresh InputShares each iteration)
				participantSecrets := make([][]byte, numParticipants)
				participantSharesData := make([][]mpc.SecretShare, numParticipants)
				participantPseudonymBytes := make([][48]byte, numParticipants)
				rng := rand.New(rand.NewSource(42))

				for participantIdx := 0; participantIdx < numParticipants; participantIdx++ {
					// Generate secret for this participant
					participantSecretRaw := make([]byte, 4)
					for j := range participantSecretRaw {
						participantSecretRaw[j] = byte(rng.Intn(256))
					}
					participantSecret := encodeFieldBytes(b, participantSecretRaw)
					participantSecrets[participantIdx] = participantSecret

					// Generate shares of this participant's secret for all participants
					secretShares, err := mpc.GenerateSecretShares(participantSecret, numParticipants)
					if err != nil {
						b.Fatalf("Failed to generate shares for participant %d: %v", participantIdx, err)
					}
					participantSharesData[participantIdx] = secretShares

					// Get pseudonym bytes for this participant (use G1ToBytes for proper serialization)
					if participants[participantIdx] == nil {
						b.Fatalf("Participant %d is nil", participantIdx)
					}
					pb, err := classical.G1ToBytes(participants[participantIdx])
					if err != nil {
						b.Fatalf("Failed to serialize pseudonym: %v", err)
					}
					if len(pb) < 48 {
						b.Fatalf("Pseudonym bytes too short: %d bytes (expected 48)", len(pb))
					}
					copy(participantPseudonymBytes[participantIdx][:], pb[:48])

					// Verify pseudonymBytes is not all zeros
					isZero := true
					for _, b := range participantPseudonymBytes[participantIdx] {
						if b != 0 {
							isZero = false
							break
						}
					}
					if isZero {
						b.Fatalf("Pseudonym bytes are all zeros for participant %d", participantIdx)
					}
				}

				b.ResetTimer()
				b.ReportAllocs()

				for i := 0; i < b.N; i++ {
					// Reset engine for each iteration
					engine.Reset()
					engine.Initialize(participants, sessionID)
					engine.MPCFunction = mpcFunc

					// Create fresh InputShare objects for each iteration
					for participantIdx := 0; participantIdx < numParticipants; participantIdx++ {
						// Create a fresh copy of pseudonym bytes for this iteration
						var pseudonymBytes [48]byte
						copy(pseudonymBytes[:], participantPseudonymBytes[participantIdx][:])

						// Create InputShare for each share
						for _, secretShare := range participantSharesData[participantIdx] {
							// Create fresh share value copy
							shareValueCopy := make([]byte, len(secretShare.Share))
							copy(shareValueCopy, secretShare.Share)

							freshShare := &mpc.InputShare{
								ShareIndex:     secretShare.Index,
								TotalShares:    secretShare.TotalShares,
								ShareValue:     shareValueCopy,
								Pseudonym:      participants[participantIdx],
								PseudonymBytes: pseudonymBytes, // Fresh array copy
								SessionID:      sessionID,
							}

							err := engine.AddInputShare(freshShare)
							if err != nil {
								b.Fatalf("Failed to add input share: %v", err)
							}
						}
					}

					// Execute MPC
					_, err := engine.Execute()
					if err != nil {
						b.Fatalf("Failed to execute MPC: %v", err)
					}
				}
			})
		}
	}
}

func BenchmarkBeaverTripleGeneration(b *testing.B) {
	participantCounts := []int{2, 5, 10}
	elementCounts := []int{1, 4, 16}

	for _, numParticipants := range participantCounts {
		for _, elementCount := range elementCounts {
			b.Run(fmt.Sprintf("n%d_elem%d", numParticipants, elementCount), func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					if _, err := mpc.GenerateBeaverTriple(numParticipants, elementCount); err != nil {
						b.Fatalf("failed to generate Beaver triple: %v", err)
					}
				}
			})
		}
	}
}

// BenchmarkShamirSecretSharing benchmarks secret sharing operations
func BenchmarkShamirSecretSharing(b *testing.B) {
	// Full participant set enabled (requires 16GB+ RAM for 50-100 participants)
	// Memory requirements: 50 participants ~16-32GB, 100 participants ~64GB
	participantCounts := []int{2, 5, 10, 20, 50, 100}

	for _, numParticipants := range participantCounts {
		b.Run(fmt.Sprintf("Share_%dParticipants", numParticipants), func(b *testing.B) {
			// Generate secret bytes and encode into field elements
			secretRaw := make([]byte, 32)
			rng := rand.New(rand.NewSource(42)) // Deterministic for benchmarks
			for i := range secretRaw {
				secretRaw[i] = byte(rng.Intn(256))
			}
			secret := encodeFieldBytes(b, secretRaw)

			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				// Generate shares
				shares, err := mpc.GenerateSecretShares(secret, numParticipants)
				if err != nil {
					b.Fatalf("Failed to generate shares: %v", err)
				}

				// Reconstruct secret
				_, err = mpc.ReconstructShamirSecret(shares)
				if err != nil {
					b.Fatalf("Failed to reconstruct secret: %v", err)
				}
			}
		})
	}
}

// BenchmarkMPCMemoryUsage benchmarks memory usage patterns at different participant counts
// This benchmark explicitly measures memory consumption for scalability analysis
// Reports: bytes/op and allocs/op for different participant counts
func BenchmarkMPCMemoryUsage(b *testing.B) {
	// Test participant counts recommended in INTERNAL_CODE_ASSESSMENT_REPORT.md
	// Full set enabled (requires 16GB+ RAM for 50-100 participants)
	// Memory requirements: 50 participants ~16-32GB, 100 participants ~64GB
	participantCounts := []int{10, 20, 50, 100}

	for _, numParticipants := range participantCounts {
		b.Run(fmt.Sprintf("Memory_%dParticipants", numParticipants), func(b *testing.B) {
			// Setup: Create MPC engine (secure on-shares engine)
			engine := &mpc.SecureMPCEngine{}
			engine.MPCFunction = mpc.MPCFunctionSum

			// Use constant session ID to avoid slice comparison issues
			sessionID := []byte("memory_benchmark_session")

			// Initialize with unique participants
			participants := make([]*classical.G1, numParticipants)
			for i := range participants {
				input := []byte(fmt.Sprintf("memory_bench_participant_%d_%d", numParticipants, i))
				dst := []byte("UMPC_MEMORY_BENCHMARK_PSEUDONYM")
				scalar, err := classical.HashToScalar(input, dst)
				if err != nil {
					b.Fatalf("Failed to hash to scalar: %v", err)
				}
				generator := classical.G1Generator()
				participants[i] = classical.ScalarMult(scalar, generator)
			}

			err := engine.Initialize(participants, sessionID)
			if err != nil {
				b.Fatalf("Failed to initialize MPC engine: %v", err)
			}

			// Pre-generate secrets and shares data (but create fresh InputShares each iteration)
			participantSecrets := make([][]byte, numParticipants)
			participantSharesData := make([][]mpc.SecretShare, numParticipants)
			participantPseudonymBytes := make([][48]byte, numParticipants)
			rng := rand.New(rand.NewSource(42))

			for participantIdx := 0; participantIdx < numParticipants; participantIdx++ {
				// Generate secret for this participant
				participantSecretRaw := make([]byte, 4)
				for j := range participantSecretRaw {
					participantSecretRaw[j] = byte(rng.Intn(256))
				}
				participantSecret := encodeFieldBytes(b, participantSecretRaw)
				participantSecrets[participantIdx] = participantSecret

				// Generate shares
				secretShares, err := mpc.GenerateSecretShares(participantSecret, numParticipants)
				if err != nil {
					b.Fatalf("Failed to generate shares: %v", err)
				}
				participantSharesData[participantIdx] = secretShares

				// Get pseudonym bytes (use G1ToBytes for proper serialization)
				if participants[participantIdx] == nil {
					b.Fatalf("Participant %d is nil", participantIdx)
				}
				pb, err := classical.G1ToBytes(participants[participantIdx])
				if err != nil {
					b.Fatalf("Failed to serialize pseudonym: %v", err)
				}
				if len(pb) < 48 {
					b.Fatalf("Pseudonym bytes too short: %d bytes (expected 48)", len(pb))
				}
				copy(participantPseudonymBytes[participantIdx][:], pb[:48])

				// Verify pseudonymBytes is not all zeros
				isZero := true
				for _, b := range participantPseudonymBytes[participantIdx] {
					if b != 0 {
						isZero = false
						break
					}
				}
				if isZero {
					b.Fatalf("Pseudonym bytes are all zeros for participant %d", participantIdx)
				}
			}

			// Expected memory: O(n² × m) where n=participants, m=input size
			// For n=100, m=4 bytes: ~40KB for shares + overhead
			// For n=500, m=4 bytes: ~1MB for shares + overhead
			expectedShares := numParticipants * numParticipants
			b.Logf("Memory benchmark: %d participants, %d total shares (O(n²) = %d² = %d)",
				numParticipants, expectedShares, numParticipants, expectedShares)

			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				// Reset engine for each iteration
				engine.Reset()
				engine.Initialize(participants, sessionID)
				engine.MPCFunction = mpc.MPCFunctionSum

				// Create fresh InputShare objects for each iteration
				for participantIdx := 0; participantIdx < numParticipants; participantIdx++ {
					// Create a fresh copy of pseudonym bytes for this iteration
					var pseudonymBytes [48]byte
					copy(pseudonymBytes[:], participantPseudonymBytes[participantIdx][:])

					// Create InputShare for each share
					for _, secretShare := range participantSharesData[participantIdx] {
						// Create fresh share value copy
						shareValueCopy := make([]byte, len(secretShare.Share))
						copy(shareValueCopy, secretShare.Share)

						freshShare := &mpc.InputShare{
							ShareIndex:     secretShare.Index,
							TotalShares:    secretShare.TotalShares,
							ShareValue:     shareValueCopy,
							Pseudonym:      participants[participantIdx],
							PseudonymBytes: pseudonymBytes, // Fresh array copy
							SessionID:      sessionID,
						}

						err := engine.AddInputShare(freshShare)
						if err != nil {
							b.Fatalf("Failed to add input share: %v", err)
						}
					}
				}

				// Execute MPC (reconstructs secrets, allocates memory)
				_, err := engine.Execute()
				if err != nil {
					b.Fatalf("Failed to execute MPC: %v", err)
				}
			}
		})
	}
}

