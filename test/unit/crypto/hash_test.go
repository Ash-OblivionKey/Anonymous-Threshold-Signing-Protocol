package crypto_test

import (
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
)

// TestHashToScalar tests hash-to-scalar function
func TestHashToScalar(t *testing.T) {
	input := []byte("test_input_data")
	dst := []byte(common.DST_TSIG_KDF)

	scalar, err := classical.HashToScalar(input, dst)
	if err != nil {
		t.Fatalf("Failed to hash to scalar: %v", err)
	}
	if scalar == nil {
		t.Fatal("HashToScalar returned nil")
	}

	// Test determinism
	scalar2, err := classical.HashToScalar(input, dst)
	if err != nil {
		t.Fatalf("Failed to hash to scalar (second call): %v", err)
	}

	scalarBytes1, err := classical.ScalarToBytes(scalar)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	scalarBytes2, err := classical.ScalarToBytes(scalar2)
	if err != nil {
		t.Fatalf("ScalarToBytes: %v", err)
	}
	if scalarBytes1 != scalarBytes2 {
		t.Error("HashToScalar is not deterministic")
	}
}

// TestHashToG1 tests hash-to-curve function
func TestHashToG1(t *testing.T) {
	input := []byte("test_input_data")
	dst := []byte(common.DST_TSIG_HASH)

	g1, err := classical.HashToG1(input, dst)
	if err != nil {
		t.Fatalf("Failed to hash to G1: %v", err)
	}
	if g1 == nil {
		t.Fatal("HashToG1 returned nil")
	}

	// Test determinism
	g1_2, err := classical.HashToG1(input, dst)
	if err != nil {
		t.Fatalf("Failed to hash to G1 (second call): %v", err)
	}

	g1Bytes1, err := classical.G1ToBytes(g1)
	if err != nil {
		t.Fatalf("Failed to serialize G1: %v", err)
	}
	g1Bytes2, err := classical.G1ToBytes(g1_2)
	if err != nil {
		t.Fatalf("Failed to serialize G1 (second call): %v", err)
	}

	if len(g1Bytes1) != len(g1Bytes2) {
		t.Error("HashToG1 serialization lengths differ")
	}

	// Compare bytes
	for i := range g1Bytes1 {
		if g1Bytes1[i] != g1Bytes2[i] {
			t.Error("HashToG1 is not deterministic")
			break
		}
	}
}

// TestHashToBytes tests SHA-256 hash function
func TestHashToBytes(t *testing.T) {
	input := []byte("test_input_data")

	hash1 := classical.HashToBytes(input)
	if len(hash1) != 32 {
		t.Errorf("Expected hash length 32, got %d", len(hash1))
	}

	// Test determinism
	hash2 := classical.HashToBytes(input)
	if hash1 != hash2 {
		t.Error("HashToBytes is not deterministic")
	}

	// Test different inputs produce different outputs
	input2 := []byte("different_input")
	hash3 := classical.HashToBytes(input2)
	if hash1 == hash3 {
		t.Error("HashToBytes produces same output for different inputs")
	}
}

