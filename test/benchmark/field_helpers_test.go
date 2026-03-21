package benchmark_test

import (
	"testing"

	"umpc/internal/protocol/mpc"
)

func encodeFieldBytes(t testing.TB, input []byte) []byte {
	t.Helper()
	encoded, err := mpc.EncodeFieldElementsFromBytes(input)
	if err != nil {
		t.Fatalf("failed to encode input: %v", err)
	}
	return encoded
}
