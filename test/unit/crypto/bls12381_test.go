package crypto_test

import (
	"testing"

	"tsig/internal/crypto/classical"
)

// TestBLS12381BasicOperations tests basic BLS12-381 operations
// Note: This will fail until Go is installed and dependencies are downloaded
func TestBLS12381BasicOperations(t *testing.T) {
	// Test scalar generation
	scalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate random scalar: %v", err)
	}
	if scalar == nil {
		t.Fatal("Generated scalar is nil")
	}

	// Test scalar serialization
	scalarBytes, err := classical.ScalarToBytes(scalar)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	if len(scalarBytes) != 32 {
		t.Errorf("Expected scalar bytes length 32, got %d", len(scalarBytes))
	}

	// Test scalar deserialization
	scalar2, err := classical.ScalarFromBytes(scalarBytes[:])
	if err != nil {
		t.Fatalf("Failed to deserialize scalar: %v", err)
	}

	// Verify scalar equality
	scalar2Bytes, err := classical.ScalarToBytes(scalar2)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	if scalarBytes != scalar2Bytes {
		t.Error("Scalar serialization/deserialization failed")
	}

	// Test G1 generator
	g1Gen := classical.G1Generator()
	if g1Gen == nil {
		t.Fatal("G1 generator is nil")
	}

	// Test scalar multiplication
	result := classical.ScalarMult(scalar, g1Gen)
	if result == nil {
		t.Fatal("Scalar multiplication result is nil")
	}

	// Test G1 serialization
	g1Bytes, err := classical.G1ToBytes(result)
	if err != nil {
		t.Fatalf("Failed to serialize G1 point: %v", err)
	}
	if len(g1Bytes) != 48 && len(g1Bytes) != 96 {
		t.Errorf("Expected G1 bytes length 48 or 96, got %d", len(g1Bytes))
	}
}

