package crypto_test

import (
	"testing"

	"tsig/internal/crypto/classical"
)

// TestPSKeyPairGeneration tests PS key pair generation
func TestPSKeyPairGeneration(t *testing.T) {
	keyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate PS key pair: %v", err)
	}

	if keyPair == nil {
		t.Fatal("Key pair is nil")
	}

	if keyPair.PrivateX == nil || keyPair.PrivateY == nil {
		t.Error("Private key scalars are nil")
	}

	if keyPair.PublicX == nil || keyPair.PublicY == nil {
		t.Error("Public key points are nil")
	}
}

// TestPSSignAndVerify tests PS signature signing and verification
func TestPSSignAndVerify(t *testing.T) {
	// Generate key pair
	keyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate PS key pair: %v", err)
	}

	// Generate message (scalar)
	message, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate message: %v", err)
	}

	// Sign message
	sig, err := classical.PSSign(keyPair, message)
	if err != nil {
		t.Fatalf("Failed to sign message: %v", err)
	}

	if sig == nil {
		t.Fatal("Signature is nil")
	}

	if sig.Sigma1 == nil || sig.Sigma2 == nil {
		t.Error("Signature components are nil")
	}

	// Verify signature
	isValid := classical.PSVerify(sig, keyPair, message)
	if !isValid {
		t.Error("PS signature verification failed")
	}

	// Test with wrong message (should fail)
	wrongMessage, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate wrong message: %v", err)
	}

	isValidWrong := classical.PSVerify(sig, keyPair, wrongMessage)
	if isValidWrong {
		t.Error("PS signature verification should fail for wrong message")
	}
}

// TestRandomizePSSignature tests PS signature randomization
func TestRandomizePSSignature(t *testing.T) {
	// Generate key pair
	keyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate PS key pair: %v", err)
	}

	// Generate message and sign
	message, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate message: %v", err)
	}

	sig, err := classical.PSSign(keyPair, message)
	if err != nil {
		t.Fatalf("Failed to sign message: %v", err)
	}

	// Randomize signature
	randomizedSig, err := classical.RandomizePSSignature(sig)
	if err != nil {
		t.Fatalf("Failed to randomize signature: %v", err)
	}

	if randomizedSig == nil {
		t.Fatal("Randomized signature is nil")
	}

	// Verify randomized signature is different from original
	sig1Bytes1, err := classical.G1ToBytes(sig.Sigma1)
	if err != nil {
		t.Fatalf("G1ToBytes sigma1: %v", err)
	}
	sig1Bytes2, err := classical.G1ToBytes(randomizedSig.Sigma1)
	if err != nil {
		t.Fatalf("G1ToBytes randomized sigma1: %v", err)
	}
	
	if len(sig1Bytes1) == len(sig1Bytes2) {
		allSame := true
		for i := range sig1Bytes1 {
			if sig1Bytes1[i] != sig1Bytes2[i] {
				allSame = false
				break
			}
		}
		if allSame {
			t.Error("Randomized signature should be different from original")
		}
	}
}

