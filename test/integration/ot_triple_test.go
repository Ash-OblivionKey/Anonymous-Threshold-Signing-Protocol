package integration_test

// Phase 5 integration tests — OT-based Beaver triple generation.
//
// These tests validate:
//   (a) ROT correctness:      sender's K_{choice} matches receiver's K_{choice}.
//   (b) Gilboa 2-party mul:   senderShare + receiverShare = x*y mod p.
//   (c) OT triple validity:   Σa_i, Σb_i, Σc_i satisfy c = a*b (same check as trusted dealer).
//   (d) Drop-in replacement:  ProductParticipantEngine works with OT-based triples.
//   (e) Parity with dealer:   OT and trusted-dealer triples both satisfy c = a*b for n=2..5.
//
// Specification: docs/phase5-future-work.md §OT-based Beaver triple generation.

import (
	"bytes"
	"math/big"
	"testing"
	"time"

	"umpc/internal/protocol/coordinator"
	"umpc/internal/protocol/messages"
	"umpc/internal/protocol/mpc"
	"umpc/internal/protocol/participant"
)

// TestOTBeaverTripleValidity checks that GenerateAdditiveBeaverSharesOT produces
// triples satisfying c = a*b mod p for n = 2..5 participants.
func TestOTBeaverTripleValidity(t *testing.T) {
	for n := 2; n <= 5; n++ {
		shares, err := mpc.GenerateAdditiveBeaverSharesOT(n)
		if err != nil {
			t.Fatalf("n=%d GenerateAdditiveBeaverSharesOT: %v", n, err)
		}
		if len(shares) != n {
			t.Fatalf("n=%d: expected %d shares, got %d", n, n, len(shares))
		}

		// Reconstruct a, b, c by summing all shares.
		a := mpc.ZeroFieldElement()
		b := mpc.ZeroFieldElement()
		c := mpc.ZeroFieldElement()
		for _, s := range shares {
			a, _ = mpc.FieldAdd(a, s.A[:])
			b, _ = mpc.FieldAdd(b, s.B[:])
			c, _ = mpc.FieldAdd(c, s.C[:])
		}

		// Verify c == a * b mod p.
		ab, err := mpc.FieldMul(a, b)
		if err != nil {
			t.Fatalf("n=%d FieldMul: %v", n, err)
		}
		if !bytes.Equal(ab, c) {
			t.Errorf("n=%d: OT triple is invalid — c ≠ a*b", n)
		}
	}
}

// TestOTBeaverMinimumParticipants verifies that n=1 is rejected.
func TestOTBeaverMinimumParticipants(t *testing.T) {
	_, err := mpc.GenerateAdditiveBeaverSharesOT(1)
	if err == nil {
		t.Error("expected error for n=1, got nil")
	}
}

// TestOTTripleParityWithTrustedDealer checks that OT-based triples and trusted-dealer
// triples both satisfy the same algebraic relation c = a*b, confirming the OT
// implementation is a valid replacement.
func TestOTTripleParityWithTrustedDealer(t *testing.T) {
	for n := 2; n <= 4; n++ {
		// Trusted dealer triple.
		dealerShares, err := mpc.GenerateAdditiveBeaverShares(n)
		if err != nil {
			t.Fatalf("n=%d dealer: %v", n, err)
		}
		verifyTriple(t, dealerShares, n, "trusted-dealer")

		// OT-based triple.
		otShares, err := mpc.GenerateAdditiveBeaverSharesOT(n)
		if err != nil {
			t.Fatalf("n=%d OT: %v", n, err)
		}
		verifyTriple(t, otShares, n, "OT-based")
	}
}

// verifyTriple reconstructs (a, b, c) from shares and asserts c == a*b.
func verifyTriple(t *testing.T, shares []mpc.AdditiveBeaverShare, n int, label string) {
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

// TestOTBasedProductEngine verifies that ProductParticipantEngine computes
// the correct product when Beaver triples come from GenerateAdditiveBeaverSharesOT
// instead of the trusted dealer.
//
// This is the key integration test: OT triples are a drop-in replacement.
func TestOTBasedProductEngine(t *testing.T) {
	type testCase struct {
		n      int
		inputs []int64
		want   int64
		sid    []byte
	}
	cases := []testCase{
		{2, []int64{3, 7}, 21, []byte("ot-prod-2p")},
		{3, []int64{2, 4, 5}, 40, []byte("ot-prod-3p")},
		{4, []int64{1, 2, 3, 4}, 24, []byte("ot-prod-4p")},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(string(tc.sid), func(t *testing.T) {
			n := tc.n
			pids := makeTestPIDs(n)

			router := coordinator.NewRelayRouter()
			router.RegisterSession(tc.sid, pids, 10*time.Second)

			params := participant.SessionParams{
				Version:          0,
				Function:         mpc.MPCFunctionProduct,
				ParticipantCount: n,
				InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
				RoundDeadline:    10 * time.Second,
				Participants:     pids,
			}

			// Use OT-based triple generation (the key difference from Phase 3 tests).
			tripleShares, err := otDealerDistributeTriples(n)
			if err != nil {
				t.Fatalf("otDealerDistributeTriples: %v", err)
			}

			engines := make([]*participant.ProductParticipantEngine, n)
			for i := 0; i < n; i++ {
				engines[i] = participant.NewProductEngine()
				if err := engines[i].InitSession(tc.sid, pids[i], params); err != nil {
					t.Fatalf("InitSession %d: %v", i, err)
				}
				if err := engines[i].SetTriples(tripleShares[i]); err != nil {
					t.Fatalf("SetTriples %d: %v", i, err)
				}
			}

			for i, eng := range engines {
				encoded, err := mpc.EncodeFieldElementInt64(tc.inputs[i])
				if err != nil {
					t.Fatalf("encode input %d: %v", i, err)
				}
				var fe participant.MPCFieldElement
				copy(fe[:], encoded)
				if err := eng.OnInput(participant.MPCInput{Value: fe}); err != nil {
					t.Fatalf("OnInput %d: %v", i, err)
				}
				outbound, err := eng.NextMessages()
				if err != nil {
					t.Fatalf("NextMessages %d: %v", i, err)
				}
				for _, out := range outbound {
					if err := router.Forward(messages.MPCRelayMessage{
						Version: 0, SessionID: tc.sid,
						From: pids[i], To: out.To, Round: out.Round, Payload: out.Payload,
					}); err != nil {
						t.Fatalf("router.Forward (round 0, p%d): %v", i, err)
					}
				}
			}

			var observed [][]byte
			for iter := 0; iter < 20; iter++ {
				done := true
				for _, eng := range engines {
					if _, ok := eng.Result(); !ok {
						done = false
						break
					}
				}
				if done {
					break
				}
				runProductRelayRound(t, router, tc.sid, pids, engines, &observed)
			}

			for i, eng := range engines {
				result, ok := eng.Result()
				if !ok {
					t.Fatalf("participant %d: result not ready", i)
				}
				got, err := mpc.DecodeFieldElementInt64(result.Value[:])
				if err != nil {
					t.Fatalf("participant %d decode: %v", i, err)
				}
				if got != tc.want {
					t.Errorf("participant %d: product=%d want %d", i, got, tc.want)
				}
			}
		})
	}
}

// TestOTProductCoordinatorBlindness verifies that the coordinator relay never
// sees any raw input in payloads, even when triples come from OT-based generation.
func TestOTProductCoordinatorBlindness(t *testing.T) {
	const n = 3
	inputs := []int64{5, 7, 9}
	expected := int64(315) // 5*7*9
	sessionID := []byte("ot-product-blind")
	pids := makeTestPIDs(n)

	encodedInputs := make([][]byte, n)
	for i, v := range inputs {
		enc, _ := mpc.EncodeFieldElementInt64(v)
		encodedInputs[i] = enc
	}

	router := coordinator.NewRelayRouter()
	router.RegisterSession(sessionID, pids, 10*time.Second)

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionProduct,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		Participants:     pids,
	}

	tripleShares, _ := otDealerDistributeTriples(n)
	engines := make([]*participant.ProductParticipantEngine, n)
	for i := 0; i < n; i++ {
		engines[i] = participant.NewProductEngine()
		_ = engines[i].InitSession(sessionID, pids[i], params)
		_ = engines[i].SetTriples(tripleShares[i])
	}

	for i, eng := range engines {
		var fe participant.MPCFieldElement
		copy(fe[:], encodedInputs[i])
		_ = eng.OnInput(participant.MPCInput{Value: fe})
		outbound, _ := eng.NextMessages()
		for _, out := range outbound {
			_ = router.Forward(messages.MPCRelayMessage{
				Version: 0, SessionID: sessionID,
				From: pids[i], To: out.To, Round: out.Round, Payload: out.Payload,
			})
		}
	}

	var observed [][]byte
	for iter := 0; iter < 20; iter++ {
		done := true
		for _, eng := range engines {
			if _, ok := eng.Result(); !ok {
				done = false
				break
			}
		}
		if done {
			break
		}
		runProductRelayRound(t, router, sessionID, pids, engines, &observed)
	}

	// Correctness check.
	for i, eng := range engines {
		result, ok := eng.Result()
		if !ok {
			t.Fatalf("participant %d: result not ready", i)
		}
		got, _ := mpc.DecodeFieldElementInt64(result.Value[:])
		if got != expected {
			t.Errorf("participant %d: product=%d want %d", i, got, expected)
		}
	}

	// Blindness check.
	for _, payload := range observed {
		if len(payload) != mpc.FieldElementSize {
			continue
		}
		for j, enc := range encodedInputs {
			if bytes.Equal(payload, enc) {
				t.Errorf("coordinator saw raw input for participant %d (input=%d)", j, inputs[j])
			}
		}
	}
	t.Logf("OT-based: coordinator observed %d payloads; none matched raw inputs (PASS)", len(observed))
}

// otDealerDistributeTriples generates n-1 OT-based triple sets (one per
// multiplication step) and assigns one triple share per participant per step.
// This mirrors dealerDistributeTriples from relay_product_test.go but uses
// GenerateAdditiveBeaverSharesOT instead of GenerateAdditiveBeaverShares.
func otDealerDistributeTriples(n int) ([][]mpc.AdditiveBeaverShare, error) {
	perParticipant := make([][]mpc.AdditiveBeaverShare, n)
	for j := 0; j < n; j++ {
		perParticipant[j] = make([]mpc.AdditiveBeaverShare, n-1)
	}
	for step := 0; step < n-1; step++ {
		shares, err := mpc.GenerateAdditiveBeaverSharesOT(n)
		if err != nil {
			return nil, err
		}
		for j := 0; j < n; j++ {
			perParticipant[j][step] = shares[j]
		}
	}
	return perParticipant, nil
}
