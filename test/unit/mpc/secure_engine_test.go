package mpc_test

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/protocol/mpc"
)

func generateParticipants(t *testing.T, count int, sessionID []byte) ([]*classical.G1, [][48]byte) {
	t.Helper()

	participants := make([]*classical.G1, count)
	pids := make([][48]byte, count)

	for i := 0; i < count; i++ {
		secretKeyScalar, err := classical.GenerateRandomScalar()
		if err != nil {
			t.Fatalf("failed to generate secret key: %v", err)
		}

		var secretKey [32]byte
		secretKeyBytes := classical.ScalarToBytes(secretKeyScalar)
		copy(secretKey[:], secretKeyBytes[:])

		_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
		if err != nil {
			t.Fatalf("failed to derive pseudonym: %v", err)
		}

		participants[i] = derivData.Pseudonym
		pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
		if err != nil {
			t.Fatalf("failed to serialize pseudonym: %v", err)
		}
		copy(pids[i][:], pidBytesSlice[:48])
	}

	return participants, pids
}

// TestSecureMPCEngineSumAndAverage verifies the additive secure engine never reconstructs individual inputs.
func TestSecureMPCEngineSumAndAverage(t *testing.T) {
	sessionID := []byte("secure_session_123")
	participants, pidBytes := generateParticipants(t, 3, sessionID)

	buildAndAddShares := func(engine *mpc.SecureMPCEngine) {
		originalValueRaw := []byte{1, 2, 3, 4}
		originalValue, err := mpc.EncodeFieldElementsFromBytes(originalValueRaw)
		if err != nil {
			t.Fatalf("failed to encode input: %v", err)
		}

		for i, participant := range participants {
			shares, err := mpc.GenerateSecretShares(originalValue, len(participants))
			if err != nil {
				t.Fatalf("participant %d: failed to generate shares: %v", i, err)
			}

			for _, share := range shares {
				tagged, err := mpc.TagShareWithPseudonym(share, participant, pidBytes[i], sessionID)
				if err != nil {
					t.Fatalf("participant %d: failed to tag share: %v", i, err)
				}
				if err := engine.AddInputShare(tagged); err != nil {
					t.Fatalf("participant %d: failed to add input share: %v", i, err)
				}
			}
		}
	}

	engine := &mpc.SecureMPCEngine{}
	if err := engine.Initialize(participants, sessionID); err != nil {
		t.Fatalf("initialize failed: %v", err)
	}

	buildAndAddShares(engine)

	if !engine.IsReady() {
		t.Fatalf("engine not ready: shares=%d participants=%d", engine.GetInputShareCount(), engine.GetParticipantCount())
	}

	engine.SetMPCFunction(mpc.MPCFunctionSum)
	sumResult, err := engine.Execute()
	if err != nil {
		t.Fatalf("sum execute failed: %v", err)
	}

	decodedSum, err := mpc.DecodeFieldElementsToBytes(sumResult)
	if err != nil {
		t.Fatalf("failed to decode sum result: %v", err)
	}
	expectedSum := make([]byte, len(decodedSum))
	original := []byte{1, 2, 3, 4}
	for i := range expectedSum {
		expectedSum[i] = byte(int(original[i]) * len(participants))
		if decodedSum[i] != expectedSum[i] {
			t.Fatalf("sum mismatch at byte %d: expected %d, got %d", i, expectedSum[i], decodedSum[i])
		}
	}

	// Average should return the original value when all inputs are identical.
	if err := engine.Reset(); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	if err := engine.Initialize(participants, sessionID); err != nil {
		t.Fatalf("re-initialize failed: %v", err)
	}
	buildAndAddShares(engine)
	engine.SetMPCFunction(mpc.MPCFunctionAverage)
	avgResult, err := engine.Execute()
	if err != nil {
		t.Fatalf("average execute failed: %v", err)
	}

	decodedAvg, err := mpc.DecodeFieldElementsToBytes(avgResult)
	if err != nil {
		t.Fatalf("failed to decode average result: %v", err)
	}
	if len(decodedAvg) != len(original) {
		t.Fatalf("average length mismatch: expected %d, got %d", len(original), len(decodedAvg))
	}
	for i := range original {
		if decodedAvg[i] != original[i] {
			t.Fatalf("average mismatch at byte %d: expected %d, got %d", i, original[i], decodedAvg[i])
		}
	}
}

func TestSecureMPCEngineMaxMinProduct(t *testing.T) {
	sessionID := []byte("secure_session_max_min_product")
	participants, pidBytes := generateParticipants(t, 3, sessionID)

	inputsRaw := [][]byte{
		{1, 250},
		{2, 1},
		{1, 249},
	}
	inputs := make([][]byte, 0, len(inputsRaw))
	for _, input := range inputsRaw {
		encoded, err := mpc.EncodeFieldElementsFromBytes(input)
		if err != nil {
			t.Fatalf("failed to encode input: %v", err)
		}
		inputs = append(inputs, encoded)
	}

	buildAndAddShares := func(engine *mpc.SecureMPCEngine) {
		for i, participant := range participants {
			shares, err := mpc.GenerateSecretShares(inputs[i], len(participants))
			if err != nil {
				t.Fatalf("participant %d: failed to generate shares: %v", i, err)
			}
			for _, share := range shares {
				tagged, err := mpc.TagShareWithPseudonym(share, participant, pidBytes[i], sessionID)
				if err != nil {
					t.Fatalf("participant %d: failed to tag share: %v", i, err)
				}
				if err := engine.AddInputShare(tagged); err != nil {
					t.Fatalf("participant %d: failed to add input share: %v", i, err)
				}
			}
		}
	}

	engine := &mpc.SecureMPCEngine{}
	if err := engine.Initialize(participants, sessionID); err != nil {
		t.Fatalf("initialize failed: %v", err)
	}
	buildAndAddShares(engine)
	engine.SetMPCFunction(mpc.MPCFunctionMax)
	_, err := engine.Execute()
	if err == nil {
		t.Fatal("expected max to be unimplemented (secure comparison circuit missing)")
	}
	if !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("unexpected max error: %v", err)
	}

	if err := engine.Reset(); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	if err := engine.Initialize(participants, sessionID); err != nil {
		t.Fatalf("re-initialize failed: %v", err)
	}
	buildAndAddShares(engine)
	engine.SetMPCFunction(mpc.MPCFunctionMin)
	_, err = engine.Execute()
	if err == nil {
		t.Fatal("expected min to be unimplemented (secure comparison circuit missing)")
	}
	if !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("unexpected min error: %v", err)
	}

	if err := engine.Reset(); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	if err := engine.Initialize(participants, sessionID); err != nil {
		t.Fatalf("re-initialize failed: %v", err)
	}
	buildAndAddShares(engine)
	
	// Product requires Beaver triples - generate and add them
	triple, err := mpc.GenerateBeaverTriple(len(participants), 2) // 2 elements per input
	if err != nil {
		t.Fatalf("failed to generate Beaver triple: %v", err)
	}
	if err := engine.AddBeaverTriples([]*mpc.BeaverTriple{triple}); err != nil {
		t.Fatalf("failed to add Beaver triple: %v", err)
	}
	
	engine.SetMPCFunction(mpc.MPCFunctionProduct)
	productResult, err := engine.Execute()
	if err != nil {
		t.Fatalf("product execute failed: %v", err)
	}
	decodedProduct, err := mpc.DecodeFieldElementsInt64(productResult)
	if err != nil {
		t.Fatalf("failed to decode product result: %v", err)
	}
	expectedProduct, err := expectedFieldProduct(inputsRaw)
	if err != nil {
		t.Fatalf("failed to compute expected product: %v", err)
	}
	if len(decodedProduct) != len(expectedProduct) {
		t.Fatalf("product length mismatch: expected %d, got %d", len(expectedProduct), len(decodedProduct))
	}
	for i := range expectedProduct {
		if decodedProduct[i] != expectedProduct[i] {
			t.Fatalf("product mismatch at byte %d: expected %d, got %d", i, expectedProduct[i], decodedProduct[i])
		}
	}
}

func expectedFieldProduct(inputs [][]byte) ([]int64, error) {
	if len(inputs) == 0 {
		return nil, nil
	}
	elementCount := len(inputs[0])
	for _, input := range inputs {
		if len(input) != elementCount {
			return nil, errors.New("input length mismatch")
		}
	}

	p := new(big.Int).Lsh(big.NewInt(1), 255)
	p.Sub(p, big.NewInt(19))
	pMinusOneDiv2 := new(big.Int).Sub(new(big.Int).Set(p), big.NewInt(1))
	pMinusOneDiv2.Rsh(pMinusOneDiv2, 1)

	result := make([]*big.Int, elementCount)
	for i := 0; i < elementCount; i++ {
		result[i] = big.NewInt(1)
	}

	for _, input := range inputs {
		for i, value := range input {
			result[i].Mul(result[i], big.NewInt(int64(value)))
			result[i].Mod(result[i], p)
		}
	}

	decoded := make([]int64, elementCount)
	for i, value := range result {
		if value.Cmp(pMinusOneDiv2) <= 0 {
			if !value.IsInt64() {
				return nil, errors.New("expected product exceeds int64 range")
			}
			decoded[i] = value.Int64()
			continue
		}
		neg := new(big.Int).Sub(value, p)
		if !neg.IsInt64() {
			return nil, errors.New("expected product exceeds int64 range")
		}
		decoded[i] = neg.Int64()
	}
	return decoded, nil
}
