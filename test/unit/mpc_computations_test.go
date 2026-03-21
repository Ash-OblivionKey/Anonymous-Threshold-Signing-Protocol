package unit_test

import (
	"testing"

	"github.com/cloudflare/circl/ecc/bls12381"
	"umpc/internal/core/crypto/classical"
	"umpc/internal/protocol/mpc"
)

// TestComputeSum tests the computeSum function
func TestComputeSum(t *testing.T) {
	t.Setenv("UMPC_ALLOW_INSECURE_MPC", "1")
	engine := &mpc.PlaceholderMPCEngine{}
	sessionID := []byte("test_session")

	// Generate participants with different pseudonyms
	participants := make([]*bls12381.G1, 3)
	for i := 0; i < 3; i++ {
		// Generate different scalars to create different pseudonyms
		scalar, _ := classical.GenerateRandomScalar()
		// Create different G1 points: G * scalar_i
		participants[i] = classical.ScalarMult(scalar, classical.G1Generator())
	}

	err := engine.Initialize(participants, sessionID)
	if err != nil {
		t.Fatalf("Failed to initialize engine: %v", err)
	}

	// Create test inputs: [10, 20, 30] should sum to 60
	secretsRaw := [][]byte{{10}, {20}, {30}}
	secrets := make([][]byte, 0, len(secretsRaw))
	for _, secret := range secretsRaw {
		encoded, err := mpc.EncodeFieldElementsFromBytes(secret)
		if err != nil {
			t.Fatalf("Failed to encode secret: %v", err)
		}
		secrets = append(secrets, encoded)
	}

	// Add input shares: each participant sends a full set of Shamir shares
	for i, secret := range secrets {
		shares, err := mpc.GenerateSecretShares(secret, len(participants))
		if err != nil {
			t.Fatalf("Failed to generate shares: %v", err)
		}

		var pidBytes [48]byte
		pidBytesSlice, err := classical.G1ToBytes(participants[i])
		if err != nil {
			t.Fatalf("Failed to serialize pseudonym: %v", err)
		}
		copy(pidBytes[:], pidBytesSlice[:48])

		for _, share := range shares {
			inputShare, err := mpc.TagShareWithPseudonym(share, participants[i], pidBytes, sessionID)
			if err != nil {
				t.Fatalf("Failed to tag share: %v", err)
			}
			if err := engine.AddInputShare(inputShare); err != nil {
				t.Fatalf("Failed to add input share: %v", err)
			}
		}
	}

	// Set MPC function to sum
	engine.MPCFunction = mpc.MPCFunctionSum

	// Execute
	result, err := engine.Execute()
	if err != nil {
		t.Fatalf("Failed to execute: %v", err)
	}

	// Verify result (10 + 20 + 30 = 60 in field encoding)
	if len(result) == 0 {
		t.Fatal("Result is empty")
	}

	decoded, err := mpc.DecodeFieldElementsToBytes(result)
	if err != nil {
		t.Fatalf("Failed to decode sum result: %v", err)
	}
	expected := byte(60)
	if decoded[0] != expected {
		t.Errorf("Sum mismatch: expected %d, got %d", expected, decoded[0])
	}
}

// TestComputeAverage tests the computeAverage function
func TestComputeAverage(t *testing.T) {
	t.Setenv("UMPC_ALLOW_INSECURE_MPC", "1")
	engine := &mpc.PlaceholderMPCEngine{}
	sessionID := []byte("test_session")

	participants := make([]*bls12381.G1, 2)
	for i := 0; i < 2; i++ {
		scalar, _ := classical.GenerateRandomScalar()
		participants[i] = classical.ScalarMult(scalar, classical.G1Generator())
	}

	err := engine.Initialize(participants, sessionID)
	if err != nil {
		t.Fatalf("Failed to initialize: %v", err)
	}

	// Create test inputs: [20, 40] -> average should be 30
	secretsRaw := [][]byte{{20}, {40}}
	secrets := make([][]byte, 0, len(secretsRaw))
	for _, secret := range secretsRaw {
		encoded, err := mpc.EncodeFieldElementsFromBytes(secret)
		if err != nil {
			t.Fatalf("Failed to encode secret: %v", err)
		}
		secrets = append(secrets, encoded)
	}

	for i, secret := range secrets {
		shares, _ := mpc.GenerateSecretShares(secret, len(participants))
		var pidBytes [48]byte
		pidBytesSlice, _ := classical.G1ToBytes(participants[i])
		copy(pidBytes[:], pidBytesSlice[:48])
		for _, share := range shares {
			inputShare, _ := mpc.TagShareWithPseudonym(share, participants[i], pidBytes, sessionID)
			engine.AddInputShare(inputShare)
		}
	}

	engine.MPCFunction = mpc.MPCFunctionAverage

	result, err := engine.Execute()
	if err != nil {
		t.Fatalf("Failed to execute: %v", err)
	}

	// Average of 20 and 40 = 30
	decoded, err := mpc.DecodeFieldElementsToBytes(result)
	if err != nil {
		t.Fatalf("Failed to decode average result: %v", err)
	}
	expected := byte(30)
	if len(decoded) > 0 && decoded[0] != expected {
		t.Errorf("Average mismatch: expected %d, got %d", expected, decoded[0])
	}
}

// TestComputeMax tests the computeMax function
func TestComputeMax(t *testing.T) {
	t.Setenv("UMPC_ALLOW_INSECURE_MPC", "1")
	engine := &mpc.PlaceholderMPCEngine{}
	sessionID := []byte("test_session")

	participants := make([]*bls12381.G1, 3)
	for i := 0; i < 3; i++ {
		scalar, _ := classical.GenerateRandomScalar()
		participants[i] = classical.ScalarMult(scalar, classical.G1Generator())
	}

	err := engine.Initialize(participants, sessionID)
	if err != nil {
		t.Fatalf("Failed to initialize: %v", err)
	}

	// Create test inputs: [10, 30, 20] -> max should be 30
	secretsRaw := [][]byte{{10}, {30}, {20}}
	secrets := make([][]byte, 0, len(secretsRaw))
	for _, secret := range secretsRaw {
		encoded, err := mpc.EncodeFieldElementsFromBytes(secret)
		if err != nil {
			t.Fatalf("Failed to encode secret: %v", err)
		}
		secrets = append(secrets, encoded)
	}

	// Each participant submits shares for their own secret
	for i, secret := range secrets {
		shares, err := mpc.GenerateSecretShares(secret, len(participants))
		if err != nil {
			t.Fatalf("Failed to generate shares: %v", err)
		}
		var pidBytes [48]byte
		pidBytesSlice, err := classical.G1ToBytes(participants[i])
		if err != nil {
			t.Fatalf("Failed to serialize pseudonym: %v", err)
		}
		copy(pidBytes[:], pidBytesSlice[:48])
		for _, share := range shares {
			inputShare, err := mpc.TagShareWithPseudonym(share, participants[i], pidBytes, sessionID)
			if err != nil {
				t.Fatalf("Failed to tag share: %v", err)
			}
			if err := engine.AddInputShare(inputShare); err != nil {
				t.Fatalf("Failed to add input share: %v", err)
			}
		}
	}

	engine.MPCFunction = mpc.MPCFunctionMax

	result, err := engine.Execute()
	if err != nil {
		t.Fatalf("Failed to execute: %v", err)
	}

	decoded, err := mpc.DecodeFieldElementsToBytes(result)
	if err != nil {
		t.Fatalf("Failed to decode max result: %v", err)
	}
	expected := byte(30)
	if len(decoded) > 0 && decoded[0] != expected {
		t.Errorf("Max mismatch: expected %d, got %d", expected, decoded[0])
	}
}

// TestComputeMin tests the computeMin function
func TestComputeMin(t *testing.T) {
	t.Setenv("UMPC_ALLOW_INSECURE_MPC", "1")
	engine := &mpc.PlaceholderMPCEngine{}
	sessionID := []byte("test_session")

	participants := make([]*bls12381.G1, 3)
	for i := 0; i < 3; i++ {
		scalar, _ := classical.GenerateRandomScalar()
		participants[i] = classical.ScalarMult(scalar, classical.G1Generator())
	}

	err := engine.Initialize(participants, sessionID)
	if err != nil {
		t.Fatalf("Failed to initialize: %v", err)
	}

	// Create test inputs: [30, 10, 20] -> min should be 10
	secretsRaw := [][]byte{{30}, {10}, {20}}
	secrets := make([][]byte, 0, len(secretsRaw))
	for _, secret := range secretsRaw {
		encoded, err := mpc.EncodeFieldElementsFromBytes(secret)
		if err != nil {
			t.Fatalf("Failed to encode secret: %v", err)
		}
		secrets = append(secrets, encoded)
	}

	// Each participant submits shares for their own secret
	for i, secret := range secrets {
		shares, err := mpc.GenerateSecretShares(secret, len(participants))
		if err != nil {
			t.Fatalf("Failed to generate shares: %v", err)
		}
		var pidBytes [48]byte
		pidBytesSlice, err := classical.G1ToBytes(participants[i])
		if err != nil {
			t.Fatalf("Failed to serialize pseudonym: %v", err)
		}
		copy(pidBytes[:], pidBytesSlice[:48])
		for _, share := range shares {
			inputShare, err := mpc.TagShareWithPseudonym(share, participants[i], pidBytes, sessionID)
			if err != nil {
				t.Fatalf("Failed to tag share: %v", err)
			}
			if err := engine.AddInputShare(inputShare); err != nil {
				t.Fatalf("Failed to add input share: %v", err)
			}
		}
	}

	engine.MPCFunction = mpc.MPCFunctionMin

	result, err := engine.Execute()
	if err != nil {
		t.Fatalf("Failed to execute: %v", err)
	}

	decoded, err := mpc.DecodeFieldElementsToBytes(result)
	if err != nil {
		t.Fatalf("Failed to decode min result: %v", err)
	}
	expected := byte(10)
	if len(decoded) > 0 && decoded[0] != expected {
		t.Errorf("Min mismatch: expected %d, got %d", expected, decoded[0])
	}
}

// TestComputeProduct tests the computeProduct function
func TestComputeProduct(t *testing.T) {
	t.Setenv("UMPC_ALLOW_INSECURE_MPC", "1")
	engine := &mpc.PlaceholderMPCEngine{}
	sessionID := []byte("test_session")

	participants := make([]*bls12381.G1, 2)
	for i := 0; i < 2; i++ {
		scalar, _ := classical.GenerateRandomScalar()
		participants[i] = classical.ScalarMult(scalar, classical.G1Generator())
	}

	err := engine.Initialize(participants, sessionID)
	if err != nil {
		t.Fatalf("Failed to initialize: %v", err)
	}

	// Create test inputs: [5, 6] -> product should be 30
	secretsRaw := [][]byte{{5}, {6}}
	secrets := make([][]byte, 0, len(secretsRaw))
	for _, secret := range secretsRaw {
		encoded, err := mpc.EncodeFieldElementsFromBytes(secret)
		if err != nil {
			t.Fatalf("Failed to encode secret: %v", err)
		}
		secrets = append(secrets, encoded)
	}

	for i, secret := range secrets {
		shares, _ := mpc.GenerateSecretShares(secret, len(participants))
		var pidBytes [48]byte
		pidBytesSlice, _ := classical.G1ToBytes(participants[i])
		copy(pidBytes[:], pidBytesSlice[:48])
		for _, share := range shares {
			inputShare, _ := mpc.TagShareWithPseudonym(share, participants[i], pidBytes, sessionID)
			engine.AddInputShare(inputShare)
		}
	}

	engine.MPCFunction = mpc.MPCFunctionProduct

	result, err := engine.Execute()
	if err != nil {
		t.Fatalf("Failed to execute: %v", err)
	}

	decoded, err := mpc.DecodeFieldElementsToBytes(result)
	if err != nil {
		t.Fatalf("Failed to decode product result: %v", err)
	}
	expected := byte(30)
	if len(decoded) > 0 && decoded[0] != expected {
		t.Errorf("Product mismatch: expected %d, got %d", expected, decoded[0])
	}
}

// TestComputeFunctionsEmptyInput tests all computation functions with empty input
func TestComputeFunctionsEmptyInput(t *testing.T) {
	engine := &mpc.PlaceholderMPCEngine{}
	participants := []*bls12381.G1{&bls12381.G1{}}
	engine.Initialize(participants, []byte("test"))

	functions := []mpc.MPCFunction{
		mpc.MPCFunctionSum,
		mpc.MPCFunctionAverage,
		mpc.MPCFunctionMax,
		mpc.MPCFunctionMin,
		mpc.MPCFunctionProduct,
	}

	for _, fn := range functions {
		engine.MPCFunction = fn
		_, err := engine.Execute()
		if err == nil {
			t.Errorf("Expected error for %s with no shares", fn)
		}
	}
}
