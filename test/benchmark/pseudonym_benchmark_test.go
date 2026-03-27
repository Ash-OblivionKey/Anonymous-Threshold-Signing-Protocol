package benchmark_test

import (
	"crypto/rand"
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/pseudonym"
)

// BenchmarkPseudonymDerivationClassical benchmarks classical pseudonym derivation
func BenchmarkPseudonymDerivationClassical(b *testing.B) {
	// Setup: Generate secret key once
	var secretKey [32]byte
	_, err := rand.Read(secretKey[:])
	if err != nil {
		b.Fatalf("Failed to generate secret key: %v", err)
	}

	sessionID := []byte("benchmark_session_classical")

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		// Use different session ID for each iteration
		sessionID[0] = byte(i % 256)
		pid, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			b.Fatalf("Failed to derive pseudonym: %v", err)
		}
		// CRITICAL: Use results to prevent compiler optimization
		// Verify complete operation: pseudonym, derivation data, and all fields
		if pid == nil || derivData == nil {
			b.Fatal("DerivePseudonym returned nil")
		}
		if len(pid.Value) != 48 {
			b.Fatalf("Invalid pseudonym size: got %d, expected 48", len(pid.Value))
		}
		if derivData.KDerived == nil {
			b.Fatal("KDerived is nil")
		}
		if derivData.HSid == nil {
			b.Fatal("HSid is nil")
		}
		if derivData.Pseudonym == nil {
			b.Fatal("Pseudonym in derivData is nil")
		}
		// Verify pseudonym matches derivation data (determinism check)
		// pid.Value is the serialized G1 point (48 bytes), derivData.Pseudonym is the G1 point
		pidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
		if err != nil {
			b.Fatalf("G1ToBytes: %v", err)
		}
		if len(pidBytes) >= 48 {
			// Compare first byte of serialized pseudonym with stored value
			if pid.Value[0] != pidBytes[0] {
				b.Fatal("Pseudonym mismatch - operation incomplete")
			}
		}
		// Force use of all values
		_ = pid.Value[0]
		_ = derivData.KDerived
		_ = derivData.HSid
		_ = derivData.Pseudonym
	}
}


