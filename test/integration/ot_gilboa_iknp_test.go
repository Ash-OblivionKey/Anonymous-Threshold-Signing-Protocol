package integration_test

// Phase 5 Step 4 integration tests — IKNP OT extension.
//
// These tests validate:
//   (a) IKNP-backed Gilboa produces sA + sB = x·y for a range of (x, y) pairs.
//   (b) Large values (near p) exercise all 255 bits through IKNP.
//   (c) The additive split property holds (neither share alone = product).
//   (d) GenerateAdditiveBeaverSharesIKNP produces valid triples (c = a*b) for n=2..4.
//   (e) IKNP triples are interchangeable with DDH-ROT triples (both satisfy c=a*b).
//   (f) Concurrent IKNP executions produce independent, correct results.
//
// Specification: docs/phase5-future-work.md §OT Step 4.

import (
	"bytes"
	"math/big"
	"sync"
	"testing"

	"umpc/internal/protocol/mpc"
)

// ─────────────────────────── gilboaMulIKNP correctness ───────────────────────

// TestIKNPGilboaCorrectness verifies sA + sB = x·y mod p for a variety of
// (x, y) pairs using the IKNP-backed state machines directly.
func TestIKNPGilboaCorrectness(t *testing.T) {
	cases := [][2]int64{
		{0, 0},
		{1, 0},
		{0, 1},
		{1, 1},
		{3, 7},
		{100, 200},
		{999999, 888888},
	}
	for _, tc := range cases {
		x := big.NewInt(tc[0])
		y := big.NewInt(tc[1])

		sender, err := mpc.NewIKNPGilboaSender(x)
		if err != nil {
			t.Fatalf("x=%d y=%d NewIKNPGilboaSender: %v", tc[0], tc[1], err)
		}
		receiver, r1, err := mpc.NewIKNPGilboaReceiver(y)
		if err != nil {
			t.Fatalf("x=%d y=%d NewIKNPGilboaReceiver: %v", tc[0], tc[1], err)
		}
		r2, err := sender.IKNPRound2(r1)
		if err != nil {
			t.Fatalf("x=%d y=%d IKNPRound2: %v", tc[0], tc[1], err)
		}
		corr, err := receiver.IKNPRound3(r2)
		if err != nil {
			t.Fatalf("x=%d y=%d IKNPRound3: %v", tc[0], tc[1], err)
		}
		ct, senderShare, err := sender.IKNPRound4(corr)
		if err != nil {
			t.Fatalf("x=%d y=%d IKNPRound4: %v", tc[0], tc[1], err)
		}
		receiverShare, err := receiver.IKNPFinalize(ct)
		if err != nil {
			t.Fatalf("x=%d y=%d IKNPFinalize: %v", tc[0], tc[1], err)
		}

		sA := mpc.FieldElementToBytes(senderShare)
		sB := mpc.FieldElementToBytes(receiverShare)
		sum, err := mpc.FieldAdd(sA, sB)
		if err != nil {
			t.Fatalf("x=%d y=%d FieldAdd: %v", tc[0], tc[1], err)
		}
		want, err := mpc.FieldMul(mpc.FieldElementToBytes(x), mpc.FieldElementToBytes(y))
		if err != nil {
			t.Fatalf("x=%d y=%d FieldMul: %v", tc[0], tc[1], err)
		}
		if !bytes.Equal(sum, want) {
			t.Errorf("x=%d y=%d: sA+sB ≠ x·y mod p", tc[0], tc[1])
		}
	}
}

// TestIKNPGilboaLargeValues verifies IKNP correctness for field elements near p,
// stressing all 255 bits of the choice-bit decomposition.
func TestIKNPGilboaLargeValues(t *testing.T) {
	p := mpc.FieldPrime()
	x := new(big.Int).Sub(p, big.NewInt(1))
	y := new(big.Int).Sub(p, big.NewInt(2))

	sender, err := mpc.NewIKNPGilboaSender(x)
	if err != nil {
		t.Fatalf("NewIKNPGilboaSender: %v", err)
	}
	receiver, r1, err := mpc.NewIKNPGilboaReceiver(y)
	if err != nil {
		t.Fatalf("NewIKNPGilboaReceiver: %v", err)
	}
	r2, err := sender.IKNPRound2(r1)
	if err != nil {
		t.Fatalf("IKNPRound2: %v", err)
	}
	corr, err := receiver.IKNPRound3(r2)
	if err != nil {
		t.Fatalf("IKNPRound3: %v", err)
	}
	ct, sA, err := sender.IKNPRound4(corr)
	if err != nil {
		t.Fatalf("IKNPRound4: %v", err)
	}
	sB, err := receiver.IKNPFinalize(ct)
	if err != nil {
		t.Fatalf("IKNPFinalize: %v", err)
	}

	sum, _ := mpc.FieldAdd(mpc.FieldElementToBytes(sA), mpc.FieldElementToBytes(sB))
	want, _ := mpc.FieldMul(mpc.FieldElementToBytes(x), mpc.FieldElementToBytes(y))
	if !bytes.Equal(sum, want) {
		t.Error("large-value IKNP: sA+sB ≠ x·y mod p")
	}
}

// TestIKNPGilboaSharesAreAdditive verifies that neither share alone equals x·y.
func TestIKNPGilboaSharesAreAdditive(t *testing.T) {
	x := big.NewInt(12345)
	y := big.NewInt(67890)

	sender, _ := mpc.NewIKNPGilboaSender(x)
	receiver, r1, _ := mpc.NewIKNPGilboaReceiver(y)
	r2, _ := sender.IKNPRound2(r1)
	corr, _ := receiver.IKNPRound3(r2)
	ct, sA, _ := sender.IKNPRound4(corr)
	sB, _ := receiver.IKNPFinalize(ct)

	product, _ := mpc.FieldMul(mpc.FieldElementToBytes(x), mpc.FieldElementToBytes(y))

	if bytes.Equal(mpc.FieldElementToBytes(sA), product) {
		t.Error("senderShare alone equals x·y — additive split failed")
	}
	if bytes.Equal(mpc.FieldElementToBytes(sB), product) {
		t.Error("receiverShare alone equals x·y — additive split failed")
	}
}

// ─────────────────────────── Beaver triple generation ────────────────────────

// TestIKNPBeaverTripleValidity checks that GenerateAdditiveBeaverSharesIKNP
// produces triples satisfying c = a*b mod p for n=2..4.
func TestIKNPBeaverTripleValidity(t *testing.T) {
	for n := 2; n <= 4; n++ {
		shares, err := mpc.GenerateAdditiveBeaverSharesIKNP(n)
		if err != nil {
			t.Fatalf("n=%d GenerateAdditiveBeaverSharesIKNP: %v", n, err)
		}
		if len(shares) != n {
			t.Fatalf("n=%d: expected %d shares, got %d", n, n, len(shares))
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
		if !bytes.Equal(ab, c) {
			t.Errorf("n=%d: IKNP triple invalid — c ≠ a*b", n)
		}
	}
}

// TestIKNPBeaverMinimumParticipants verifies that n=1 is rejected.
func TestIKNPBeaverMinimumParticipants(t *testing.T) {
	_, err := mpc.GenerateAdditiveBeaverSharesIKNP(1)
	if err == nil {
		t.Error("expected error for n=1, got nil")
	}
}

// TestIKNPParityWithDDHROT confirms that IKNP triples and DDH-ROT triples
// both satisfy c = a*b, establishing that IKNP is a valid replacement.
func TestIKNPParityWithDDHROT(t *testing.T) {
	for n := 2; n <= 3; n++ {
		ddh, err := mpc.GenerateAdditiveBeaverSharesOT(n)
		if err != nil {
			t.Fatalf("n=%d DDH-ROT: %v", n, err)
		}
		verifyIKNPTriple(t, ddh, n, "DDH-ROT")

		iknp, err := mpc.GenerateAdditiveBeaverSharesIKNP(n)
		if err != nil {
			t.Fatalf("n=%d IKNP: %v", n, err)
		}
		verifyIKNPTriple(t, iknp, n, "IKNP")
	}
}

func verifyIKNPTriple(t *testing.T, shares []mpc.AdditiveBeaverShare, n int, label string) {
	t.Helper()
	a := mpc.ZeroFieldElement()
	b := mpc.ZeroFieldElement()
	c := mpc.ZeroFieldElement()
	for _, s := range shares {
		a, _ = mpc.FieldAdd(a, s.A[:])
		b, _ = mpc.FieldAdd(b, s.B[:])
		c, _ = mpc.FieldAdd(c, s.C[:])
	}
	ab, _ := mpc.FieldMul(a, b)
	if !bytes.Equal(ab, c) {
		t.Errorf("%s n=%d: c ≠ a*b", label, n)
	}
}

// ─────────────────────── Concurrent IKNP executions ──────────────────────────

// TestIKNPConcurrentExecutions runs 4 IKNP Gilboa pairs in parallel, verifying
// there is no shared state between concurrent executions.
func TestIKNPConcurrentExecutions(t *testing.T) {
	pairs := [][2]int64{{3, 7}, {100, 200}, {12345, 67890}, {999, 1000}}

	var wg sync.WaitGroup
	for _, tc := range pairs {
		tc := tc
		wg.Add(1)
		go func() {
			defer wg.Done()
			x, y := big.NewInt(tc[0]), big.NewInt(tc[1])

			sender, err := mpc.NewIKNPGilboaSender(x)
			if err != nil {
				t.Errorf("x=%d y=%d NewIKNPGilboaSender: %v", tc[0], tc[1], err)
				return
			}
			receiver, r1, err := mpc.NewIKNPGilboaReceiver(y)
			if err != nil {
				t.Errorf("x=%d y=%d NewIKNPGilboaReceiver: %v", tc[0], tc[1], err)
				return
			}

			type sr struct {
				share *big.Int
				err   error
			}
			sCh := make(chan sr, 1)
			rCh := make(chan sr, 1)
			r2Ch := make(chan mpc.IKNPBaseRound2, 1)
			corrCh := make(chan mpc.IKNPCorrectionMsg, 1)
			ctCh := make(chan mpc.IKNPCiphertexts, 1)

			go func() {
				r2, e := sender.IKNPRound2(r1)
				if e != nil {
					sCh <- sr{nil, e}
					return
				}
				r2Ch <- r2
				ct, share, e := sender.IKNPRound4(<-corrCh)
				if e != nil {
					sCh <- sr{nil, e}
					return
				}
				ctCh <- ct
				sCh <- sr{share, nil}
			}()
			go func() {
				corr, e := receiver.IKNPRound3(<-r2Ch)
				if e != nil {
					rCh <- sr{nil, e}
					return
				}
				corrCh <- corr
				share, e := receiver.IKNPFinalize(<-ctCh)
				rCh <- sr{share, e}
			}()

			sRes := <-sCh
			rRes := <-rCh
			if sRes.err != nil {
				t.Errorf("x=%d y=%d sender: %v", tc[0], tc[1], sRes.err)
				return
			}
			if rRes.err != nil {
				t.Errorf("x=%d y=%d receiver: %v", tc[0], tc[1], rRes.err)
				return
			}

			sum, _ := mpc.FieldAdd(mpc.FieldElementToBytes(sRes.share), mpc.FieldElementToBytes(rRes.share))
			want, _ := mpc.FieldMul(mpc.FieldElementToBytes(x), mpc.FieldElementToBytes(y))
			if !bytes.Equal(sum, want) {
				t.Errorf("x=%d y=%d: sA+sB ≠ x·y", tc[0], tc[1])
			}
		}()
	}
	wg.Wait()
}
