package integration_test

// Phase 5 Step 2 integration tests — interactive Gilboa state machines.
//
// These tests validate:
//   (a) NewGilboaSender / NewGilboaReceiver / Round3 / Finalize complete without error.
//   (b) senderShare + receiverShare = x·y mod p for a range of (x, y) pairs.
//   (c) Each individual share is NOT equal to x·y (additive splitting property).
//   (d) Large values (close to field prime) are handled correctly across all 255 bits.
//   (e) Multiple independent executions with different inputs all satisfy correctness.
//
// Specification: docs/phase5-future-work.md §OT-based Beaver triple generation, Step 2.

import (
	"math/big"
	"testing"

	"umpc/internal/protocol/mpc"
)

// gilboaProduct runs the full interactive Gilboa protocol and returns
// (senderShare, receiverShare) as []byte, plus the expected product x·y as []byte.
func gilboaProduct(t *testing.T, x, y *big.Int) (sA, sB, want []byte) {
	t.Helper()

	sender, r1, err := mpc.NewGilboaSender(x)
	if err != nil {
		t.Fatalf("NewGilboaSender: %v", err)
	}
	receiver, r2, err := mpc.NewGilboaReceiver(y, r1)
	if err != nil {
		t.Fatalf("NewGilboaReceiver: %v", err)
	}
	r3, senderShare, err := sender.Round3(r2)
	if err != nil {
		t.Fatalf("Round3: %v", err)
	}
	receiverShare, err := receiver.Finalize(r3)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	sA = mpc.FieldElementToBytes(senderShare)
	sB = mpc.FieldElementToBytes(receiverShare)

	want, err = mpc.FieldMul(mpc.FieldElementToBytes(x), mpc.FieldElementToBytes(y))
	if err != nil {
		t.Fatalf("FieldMul (expected product): %v", err)
	}
	return sA, sB, want
}

// TestGilboaInteractiveCorrectness verifies senderShare + receiverShare = x·y mod p
// for a variety of (x, y) pairs using the interactive state machines directly.
func TestGilboaInteractiveCorrectness(t *testing.T) {
	cases := []struct {
		x, y int64
	}{
		{0, 0},
		{1, 0},
		{0, 1},
		{1, 1},
		{3, 7},
		{100, 200},
		{999999, 888888},
	}

	for _, tc := range cases {
		x := big.NewInt(tc.x)
		y := big.NewInt(tc.y)

		sA, sB, want := gilboaProduct(t, x, y)

		sum, err := mpc.FieldAdd(sA, sB)
		if err != nil {
			t.Fatalf("x=%d y=%d FieldAdd shares: %v", tc.x, tc.y, err)
		}

		for i := range sum {
			if sum[i] != want[i] {
				t.Errorf("x=%d y=%d: senderShare+receiverShare ≠ x·y mod p", tc.x, tc.y)
				break
			}
		}
	}
}

// TestGilboaLargeValues verifies correctness for field elements near p,
// exercising all 255 bits of the Gilboa decomposition.
func TestGilboaLargeValues(t *testing.T) {
	p := mpc.FieldPrime()
	x := new(big.Int).Sub(p, big.NewInt(1)) // p-1
	y := new(big.Int).Sub(p, big.NewInt(2)) // p-2

	sA, sB, want := gilboaProduct(t, x, y)

	sum, err := mpc.FieldAdd(sA, sB)
	if err != nil {
		t.Fatalf("FieldAdd: %v", err)
	}

	for i := range sum {
		if sum[i] != want[i] {
			t.Errorf("large-value test: senderShare+receiverShare ≠ x·y mod p")
			break
		}
	}
}

// TestGilboaSharesAreAdditive verifies that each share individually is not equal
// to x·y, only their sum is — confirming the additive splitting property.
// (Fails only with negligible probability ≈ 1/p.)
func TestGilboaSharesAreAdditive(t *testing.T) {
	x := big.NewInt(12345)
	y := big.NewInt(67890)

	sA, sB, want := gilboaProduct(t, x, y)

	if bytesEqual(sA, want) {
		t.Error("senderShare alone equals x·y — additive split failed")
	}
	if bytesEqual(sB, want) {
		t.Error("receiverShare alone equals x·y — additive split failed")
	}
}

// TestGilboaMultipleIndependentExecutions runs 5 independent Gilboa executions
// with different inputs and verifies each satisfies the additive property.
func TestGilboaMultipleIndependentExecutions(t *testing.T) {
	pairs := [][2]int64{
		{2, 3},
		{10, 20},
		{100, 1},
		{500, 400},
		{999, 1000},
	}

	for _, pair := range pairs {
		x := big.NewInt(pair[0])
		y := big.NewInt(pair[1])

		sA, sB, want := gilboaProduct(t, x, y)

		sum, err := mpc.FieldAdd(sA, sB)
		if err != nil {
			t.Fatalf("x=%d y=%d FieldAdd: %v", pair[0], pair[1], err)
		}

		if !bytesEqual(sum, want) {
			t.Errorf("x=%d y=%d: sA+sB ≠ x·y", pair[0], pair[1])
		}
	}
}

// TestGilboaZeroMultiplicand checks that x=0 always yields sA+sB=0.
func TestGilboaZeroMultiplicand(t *testing.T) {
	p := mpc.FieldPrime()
	y := new(big.Int).Sub(p, big.NewInt(1)) // large y

	sA, sB, _ := gilboaProduct(t, big.NewInt(0), y)

	sum, err := mpc.FieldAdd(sA, sB)
	if err != nil {
		t.Fatalf("FieldAdd: %v", err)
	}

	zero := mpc.ZeroFieldElement()
	if !bytesEqual(sum, zero) {
		t.Error("0·y should equal 0, got non-zero sum")
	}
}

// TestGilboaZeroMultiplier checks that y=0 always yields sA+sB=0.
func TestGilboaZeroMultiplier(t *testing.T) {
	x := big.NewInt(99999)

	sA, sB, _ := gilboaProduct(t, x, big.NewInt(0))

	sum, err := mpc.FieldAdd(sA, sB)
	if err != nil {
		t.Fatalf("FieldAdd: %v", err)
	}

	zero := mpc.ZeroFieldElement()
	if !bytesEqual(sum, zero) {
		t.Error("x·0 should equal 0, got non-zero sum")
	}
}

// bytesEqual is a helper used only in this test file.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
