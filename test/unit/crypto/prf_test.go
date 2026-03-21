package crypto_test

import (
	"testing"

	"umpc/internal/core/crypto/classical"
)

// TestPRF tests the pseudorandom function (HMAC-SHA256)
func TestPRF(t *testing.T) {
	key := []byte("test_key_32_bytes_long_123456")
	input := []byte("test_input_data")

	// Test PRF
	result1 := classical.PRF(key, input)
	if len(result1) != 32 {
		t.Errorf("Expected PRF output length 32, got %d", len(result1))
	}

	// Test determinism: same input should produce same output
	result2 := classical.PRF(key, input)
	if result1 != result2 {
		t.Error("PRF is not deterministic")
	}

	// Test different inputs produce different outputs
	input2 := []byte("different_input_data")
	result3 := classical.PRF(key, input2)
	if result1 == result3 {
		t.Error("PRF produces same output for different inputs")
	}

	// Test different keys produce different outputs
	key2 := []byte("different_key_32_bytes_long_123456")
	result4 := classical.PRF(key2, input)
	if result1 == result4 {
		t.Error("PRF produces same output for different keys")
	}
}

// TestHMACSHA256 tests HMAC-SHA256 directly
func TestHMACSHA256(t *testing.T) {
	key := []byte("test_key_32_bytes_long_123456")
	data := []byte("test_data")

	result := classical.HMACSHA256(key, data)
	if len(result) != 32 {
		t.Errorf("Expected HMAC-SHA256 output length 32, got %d", len(result))
	}

	// Test determinism
	result2 := classical.HMACSHA256(key, data)
	if result != result2 {
		t.Error("HMAC-SHA256 is not deterministic")
	}
}

