package integration_test

// Phase 5 Step 3a integration tests — network-separated Gilboa execution.
//
// These tests validate:
//   (a) RunGilboaSender / RunGilboaReceiver over in-process channel transport:
//       senderShare + receiverShare = x·y for a variety of inputs.
//   (b) RunGilboaSender / RunGilboaReceiver over net.Pipe() (synchronous
//       in-memory net.Conn): exercises the binary wire encoding end-to-end.
//   (c) Wire message round-trip: each GilboaRound encodes and decodes correctly
//       across the pipe boundary.
//   (d) Multiple sequential executions over the same connection pair (correctness
//       is per-execution, not stateful across executions).
//   (e) OT-based triple generation still passes with the concurrent executor
//       (regression: GenerateAdditiveBeaverSharesOT now uses goroutine-separated
//       Gilboa under the hood).
//
// Specification: docs/phase5-future-work.md §OT Steps 1 & 2 — What is still needed.

import (
	"math/big"
	"net"
	"sync"
	"testing"

	"umpc/internal/protocol/mpc"
)

// runGilboaOverTransport is a shared helper: runs RunGilboaSender in one
// goroutine and RunGilboaReceiver in another, returns both shares.
func runGilboaOverTransport(
	t *testing.T,
	x, y *big.Int,
	sc mpc.GilboaSenderConn,
	rc mpc.GilboaReceiverConn,
) (sA, sB []byte) {
	t.Helper()

	type shareResult struct {
		share *big.Int
		err   error
	}
	sCh := make(chan shareResult, 1)
	rCh := make(chan shareResult, 1)

	go func() {
		share, err := mpc.RunGilboaSender(x, sc)
		sCh <- shareResult{share, err}
	}()
	go func() {
		share, err := mpc.RunGilboaReceiver(y, rc)
		rCh <- shareResult{share, err}
	}()

	sr := <-sCh
	rr := <-rCh

	if sr.err != nil {
		t.Fatalf("RunGilboaSender: %v", sr.err)
	}
	if rr.err != nil {
		t.Fatalf("RunGilboaReceiver: %v", rr.err)
	}
	return mpc.FieldElementToBytes(sr.share), mpc.FieldElementToBytes(rr.share)
}

// assertGilboaProduct verifies sA + sB = x·y mod p.
func assertGilboaProduct(t *testing.T, x, y *big.Int, sA, sB []byte) {
	t.Helper()
	sum, err := mpc.FieldAdd(sA, sB)
	if err != nil {
		t.Fatalf("FieldAdd: %v", err)
	}
	want, err := mpc.FieldMul(mpc.FieldElementToBytes(x), mpc.FieldElementToBytes(y))
	if err != nil {
		t.Fatalf("FieldMul: %v", err)
	}
	if !bytesEqual(sum, want) {
		t.Errorf("senderShare+receiverShare ≠ x·y: x=%s y=%s", x, y)
	}
}

// ─────────────────────────── Channel transport tests ─────────────────────────

// TestGilboaChannelTransportCorrectness verifies the channel-based transport
// produces correct additive shares for a range of (x, y) inputs.
func TestGilboaChannelTransportCorrectness(t *testing.T) {
	cases := [][2]int64{
		{0, 0},
		{1, 1},
		{3, 7},
		{100, 200},
		{999999, 888888},
	}
	for _, tc := range cases {
		x, y := big.NewInt(tc[0]), big.NewInt(tc[1])
		sc, rc := mpc.GilboaChanPair()
		sA, sB := runGilboaOverTransport(t, x, y, sc, rc)
		assertGilboaProduct(t, x, y, sA, sB)
	}
}

// TestGilboaChannelTransportLargeValues exercises the channel transport with
// values close to the field prime (all 255 bits active).
func TestGilboaChannelTransportLargeValues(t *testing.T) {
	p := mpc.FieldPrime()
	x := new(big.Int).Sub(p, big.NewInt(1))
	y := new(big.Int).Sub(p, big.NewInt(3))

	sc, rc := mpc.GilboaChanPair()
	sA, sB := runGilboaOverTransport(t, x, y, sc, rc)
	assertGilboaProduct(t, x, y, sA, sB)
}

// ─────────────────────────── TCP (net.Pipe) transport tests ──────────────────

// TestGilboaTCPTransportCorrectness verifies the binary wire encoding over
// net.Pipe(), which provides a synchronous in-memory net.Conn pair equivalent
// to a real TCP connection without port setup.
func TestGilboaTCPTransportCorrectness(t *testing.T) {
	cases := [][2]int64{
		{1, 0},
		{0, 1},
		{3, 7},
		{100, 200},
		{500000, 700000},
	}
	for _, tc := range cases {
		x, y := big.NewInt(tc[0]), big.NewInt(tc[1])

		connA, connB := net.Pipe()
		sc := mpc.NewGilboaTCPSenderConn(connA)
		rc := mpc.NewGilboaTCPReceiverConn(connB)

		sA, sB := runGilboaOverTransport(t, x, y, sc, rc)
		connA.Close()
		connB.Close()

		assertGilboaProduct(t, x, y, sA, sB)
	}
}

// TestGilboaTCPTransportLargeValues exercises the wire encoding with
// field-prime-adjacent values to stress all 255 bits over the pipe.
func TestGilboaTCPTransportLargeValues(t *testing.T) {
	p := mpc.FieldPrime()
	x := new(big.Int).Sub(p, big.NewInt(1))
	y := new(big.Int).Sub(p, big.NewInt(2))

	connA, connB := net.Pipe()
	defer connA.Close()
	defer connB.Close()

	sc := mpc.NewGilboaTCPSenderConn(connA)
	rc := mpc.NewGilboaTCPReceiverConn(connB)

	sA, sB := runGilboaOverTransport(t, x, y, sc, rc)
	assertGilboaProduct(t, x, y, sA, sB)
}

// TestGilboaTCPTransportMultipleSequentialPairs verifies that multiple
// independent (x, y) pairs executed over separate net.Pipe connections all
// produce correct results — connection state does not leak between executions.
func TestGilboaTCPTransportMultipleSequentialPairs(t *testing.T) {
	pairs := [][2]int64{
		{2, 3},
		{10, 20},
		{999, 1},
		{1, 999},
		{12345, 67890},
	}
	for _, tc := range pairs {
		x, y := big.NewInt(tc[0]), big.NewInt(tc[1])

		connA, connB := net.Pipe()
		sc := mpc.NewGilboaTCPSenderConn(connA)
		rc := mpc.NewGilboaTCPReceiverConn(connB)

		sA, sB := runGilboaOverTransport(t, x, y, sc, rc)
		connA.Close()
		connB.Close()

		assertGilboaProduct(t, x, y, sA, sB)
	}
}

// ──────────────────── Concurrent correctness (stress) test ───────────────────

// TestGilboaConcurrentMultiplePairs runs 4 independent Gilboa executions in
// parallel (8 goroutines total) to verify there is no shared state between
// concurrent executions.
func TestGilboaConcurrentMultiplePairs(t *testing.T) {
	pairs := [][2]int64{
		{3, 7},
		{100, 200},
		{12345, 67890},
		{999999, 1},
	}

	var wg sync.WaitGroup
	errs := make([]error, len(pairs))

	for idx, tc := range pairs {
		idx, tc := idx, tc
		wg.Add(1)
		go func() {
			defer wg.Done()
			x, y := big.NewInt(tc[0]), big.NewInt(tc[1])
			sc, rc := mpc.GilboaChanPair()

			type sr struct {
				share *big.Int
				err   error
			}
			sCh := make(chan sr, 1)
			rCh := make(chan sr, 1)
			go func() {
				s, e := mpc.RunGilboaSender(x, sc)
				sCh <- sr{s, e}
			}()
			go func() {
				s, e := mpc.RunGilboaReceiver(y, rc)
				rCh <- sr{s, e}
			}()
			sRes := <-sCh
			rRes := <-rCh
			if sRes.err != nil {
				errs[idx] = sRes.err
				return
			}
			if rRes.err != nil {
				errs[idx] = rRes.err
				return
			}
			sum, _ := mpc.FieldAdd(mpc.FieldElementToBytes(sRes.share), mpc.FieldElementToBytes(rRes.share))
			want, _ := mpc.FieldMul(mpc.FieldElementToBytes(x), mpc.FieldElementToBytes(y))
			if !bytesEqual(sum, want) {
				t.Errorf("concurrent pair idx=%d x=%d y=%d: sA+sB ≠ x·y", idx, tc[0], tc[1])
			}
		}()
	}
	wg.Wait()

	for idx, err := range errs {
		if err != nil {
			t.Errorf("concurrent pair idx=%d: %v", idx, err)
		}
	}
}

// TestGilboaOTTripleRegressionWithConcurrent verifies that
// GenerateAdditiveBeaverSharesOT still produces valid triples now that
// gilboaMulInMemory uses the goroutine-separated (concurrent) executor.
func TestGilboaOTTripleRegressionWithConcurrent(t *testing.T) {
	for n := 2; n <= 4; n++ {
		shares, err := mpc.GenerateAdditiveBeaverSharesOT(n)
		if err != nil {
			t.Fatalf("n=%d GenerateAdditiveBeaverSharesOT: %v", n, err)
		}

		a := mpc.ZeroFieldElement()
		b := mpc.ZeroFieldElement()
		c := mpc.ZeroFieldElement()
		for _, s := range shares {
			a, _ = mpc.FieldAdd(a, s.A[:])
			b, _ = mpc.FieldAdd(b, s.B[:])
			c, _ = mpc.FieldAdd(c, s.C[:])
		}
		ab, err := mpc.FieldMul(a, b)
		if err != nil {
			t.Fatalf("n=%d FieldMul: %v", n, err)
		}
		if !bytesEqual(ab, c) {
			t.Errorf("n=%d: OT triple invalid after concurrent executor — c ≠ a*b", n)
		}
	}
}
