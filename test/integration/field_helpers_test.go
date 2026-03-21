package integration_test

import (
	"testing"

	"umpc/internal/protocol/mpc"
)

func encodeFieldBytes(t *testing.T, input []byte) []byte {
	t.Helper()
	encoded, err := mpc.EncodeFieldElementsFromBytes(input)
	if err != nil {
		t.Fatalf("failed to encode input: %v", err)
	}
	return encoded
}

func encodeFieldInputs(t *testing.T, inputs [][]byte) [][]byte {
	t.Helper()
	encoded := make([][]byte, 0, len(inputs))
	for _, input := range inputs {
		encoded = append(encoded, encodeFieldBytes(t, input))
	}
	return encoded
}

func decodeFieldBytes(t *testing.T, encoded []byte) []byte {
	t.Helper()
	decoded, err := mpc.DecodeFieldElementsToBytes(encoded)
	if err != nil {
		t.Fatalf("failed to decode result: %v", err)
	}
	return decoded
}
