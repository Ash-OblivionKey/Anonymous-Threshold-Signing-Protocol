package integration_test

// Phase 3 integration tests — product with Beaver triples via coordinator-blind relay.
//
// Tests validate:
//   (a) Positive: n participants compute x_0 * x_1 * ... * x_{n-1} correctly.
//   (b) Negative: coordinator relay router never sees any raw input value.
//   (c) Dealer triples: c = a * b relation holds for generated triples.
//   (d) Phase 2.2 range check: OnInput rejects out-of-range values.
//
// Specification: mpc-coordinator-privacy-roadmap.md §3.1, Phase 3 exit checklist.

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

// dealerDistributeTriples generates n-1 Beaver triple sets and assigns one
// triple share per participant per step. Returns triples[participant][step].
func dealerDistributeTriples(n int) ([][]mpc.AdditiveBeaverShare, error) {
	// triples[j] = slice of n-1 AdditiveBeaverShares for participant j
	perParticipant := make([][]mpc.AdditiveBeaverShare, n)
	for j := 0; j < n; j++ {
		perParticipant[j] = make([]mpc.AdditiveBeaverShare, n-1)
	}

	for step := 0; step < n-1; step++ {
		shares, err := mpc.GenerateAdditiveBeaverShares(n)
		if err != nil {
			return nil, err
		}
		for j := 0; j < n; j++ {
			perParticipant[j][step] = shares[j]
		}
	}
	return perParticipant, nil
}

// runProductRelayRound delivers all pending relay messages for the product engines.
func runProductRelayRound(
	t *testing.T,
	router *coordinator.RelayRouter,
	sessionID []byte,
	pids [][48]byte,
	engines []*participant.ProductParticipantEngine,
	observedPayloads *[][]byte,
) {
	t.Helper()
	n := len(pids)
	for i := 0; i < n; i++ {
		resp, err := router.Poll(sessionID, pids[i])
		if err != nil {
			t.Fatalf("Poll participant %d: %v", i, err)
		}
		if resp.Aborted {
			t.Fatalf("session aborted: %s", resp.AbortReason)
		}
		for _, relayMsg := range resp.Messages {
			observed := make([]byte, len(relayMsg.Payload))
			copy(observed, relayMsg.Payload)
			*observedPayloads = append(*observedPayloads, observed)

			outbound, err := engines[i].HandleMessage(relayMsg.From, relayMsg.Payload)
			if err != nil {
				t.Fatalf("participant %d HandleMessage: %v", i, err)
			}
			for _, out := range outbound {
				if err := router.Forward(messages.MPCRelayMessage{
					Version: 0, SessionID: sessionID,
					From: pids[i], To: out.To, Round: out.Round, Payload: out.Payload,
				}); err != nil {
					t.Fatalf("router.Forward: %v", err)
				}
			}
		}
	}
}

// TestRelayProduct2Participants verifies 2 * 3 = 6 with 2 participants.
func TestRelayProduct2Participants(t *testing.T) {
	const n = 2
	inputs := []int64{2, 3}
	expected := int64(6)
	runProductTest(t, n, inputs, expected, []byte("product-2p"))
}

// TestRelayProduct3Participants verifies 2 * 3 * 4 = 24 with 3 participants.
func TestRelayProduct3Participants(t *testing.T) {
	const n = 3
	inputs := []int64{2, 3, 4}
	expected := int64(24)
	runProductTest(t, n, inputs, expected, []byte("product-3p"))
}

// TestRelayProduct4Participants verifies 1 * 2 * 3 * 5 = 30 with 4 participants.
func TestRelayProduct4Participants(t *testing.T) {
	const n = 4
	inputs := []int64{1, 2, 3, 5}
	expected := int64(30)
	runProductTest(t, n, inputs, expected, []byte("product-4p"))
}

// runProductTest is the shared helper for product correctness tests.
func runProductTest(t *testing.T, n int, inputs []int64, expected int64, sessionID []byte) {
	t.Helper()
	pids := makeTestPIDs(n)

	router := coordinator.NewRelayRouter()
	router.RegisterSession(sessionID, pids, 10*time.Second)

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionProduct,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		RoundDeadline:    10 * time.Second,
		Participants:     pids,
	}

	// Dealer distributes triples.
	tripleShares, err := dealerDistributeTriples(n)
	if err != nil {
		t.Fatalf("dealerDistributeTriples: %v", err)
	}

	engines := make([]*participant.ProductParticipantEngine, n)
	for i := 0; i < n; i++ {
		engines[i] = participant.NewProductEngine()
		if err := engines[i].InitSession(sessionID, pids[i], params); err != nil {
			t.Fatalf("InitSession %d: %v", i, err)
		}
		if err := engines[i].SetTriples(tripleShares[i]); err != nil {
			t.Fatalf("SetTriples %d: %v", i, err)
		}
	}

	// Submit inputs.
	for i, eng := range engines {
		encoded, err := mpc.EncodeFieldElementInt64(inputs[i])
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
				Version: 0, SessionID: sessionID,
				From: pids[i], To: out.To, Round: out.Round, Payload: out.Payload,
			}); err != nil {
				t.Fatalf("router.Forward (round 0, participant %d): %v", i, err)
			}
		}
	}

	var observedPayloads [][]byte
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
		runProductRelayRound(t, router, sessionID, pids, engines, &observedPayloads)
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
		if got != expected {
			t.Errorf("participant %d: product=%d want %d", i, got, expected)
		}
	}
}

// TestRelayProductCoordinatorBlindness verifies the coordinator never sees
// any raw input in product relay payloads.
func TestRelayProductCoordinatorBlindness(t *testing.T) {
	const n = 3
	inputs := []int64{7, 11, 13}
	expected := int64(1001)
	sessionID := []byte("product-blindness")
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

	tripleShares, _ := dealerDistributeTriples(n)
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

	// Correctness.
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

	// Blindness: no observed payload equals any raw input.
	// Round-0 payloads: random additive shares (not equal to inputs with overwhelming probability).
	// Round-1..n-1 payloads: 64-byte d+e masks (masked differences from random triple material).
	// Round-n payloads: 32-byte product shares (values derived from triple outputs, not inputs directly).
	for _, payload := range observed {
		// Only compare 32-byte payloads (round 0 and round n) against input encodings.
		if len(payload) != mpc.FieldElementSize {
			continue
		}
		for j, enc := range encodedInputs {
			if bytes.Equal(payload, enc) {
				t.Errorf("coordinator saw raw input for participant %d (input=%d) in relay payload",
					j, inputs[j])
			}
		}
	}
	t.Logf("coordinator observed %d relay payloads; none matched raw inputs (PASS)", len(observed))
}

// TestBeaverTripleValidity checks that GenerateAdditiveBeaverShares produces
// valid triples: Σa_j, Σb_j, Σc_j satisfy c = a * b mod p.
func TestBeaverTripleValidity(t *testing.T) {
	for n := 2; n <= 5; n++ {
		shares, err := mpc.GenerateAdditiveBeaverShares(n)
		if err != nil {
			t.Fatalf("n=%d GenerateAdditiveBeaverShares: %v", n, err)
		}

		// Reconstruct a, b, c by summing shares.
		a := mpc.ZeroFieldElement()
		b := mpc.ZeroFieldElement()
		c := mpc.ZeroFieldElement()
		for _, s := range shares {
			a, _ = mpc.FieldAdd(a, s.A[:])
			b, _ = mpc.FieldAdd(b, s.B[:])
			c, _ = mpc.FieldAdd(c, s.C[:])
		}

		// Verify c == a * b.
		ab, err := mpc.FieldMul(a, b)
		if err != nil {
			t.Fatalf("n=%d FieldMul: %v", n, err)
		}
		if !bytes.Equal(ab, c) {
			t.Errorf("n=%d: c ≠ a*b — triple is invalid", n)
		}
	}
}

// TestRangeCheckEnforcement verifies that OnInput rejects values exceeding MaxAbsValue.
func TestRangeCheckEnforcement(t *testing.T) {
	pids := makeTestPIDs(2)
	sessionID := []byte("range-check-test")

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionSum,
		ParticipantCount: 2,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(10)},
		Participants:     pids,
	}

	eng := participant.NewSumEngine()
	if err := eng.InitSession(sessionID, pids[0], params); err != nil {
		t.Fatal(err)
	}

	// Value within range: should succeed.
	encoded, _ := mpc.EncodeFieldElementInt64(5)
	var fe participant.MPCFieldElement
	copy(fe[:], encoded)
	if err := eng.OnInput(participant.MPCInput{Value: fe}); err != nil {
		t.Errorf("expected no error for input=5 with B=10, got: %v", err)
	}

	// New engine for out-of-range test.
	eng2 := participant.NewSumEngine()
	_ = eng2.InitSession(sessionID, pids[0], params)
	encoded2, _ := mpc.EncodeFieldElementInt64(50) // 50 > B=10
	var fe2 participant.MPCFieldElement
	copy(fe2[:], encoded2)
	if err := eng2.OnInput(participant.MPCInput{Value: fe2}); err == nil {
		t.Error("expected error for input=50 with B=10, got nil")
	}
}

// TestProductEngineReset verifies reset + reinitialisation works.
func TestProductEngineReset(t *testing.T) {
	const n = 2
	pids := makeTestPIDs(n)
	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionProduct,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		Participants:     pids,
	}

	eng := participant.NewProductEngine()
	_ = eng.InitSession([]byte("s1"), pids[0], params)
	eng.Reset()
	if err := eng.InitSession([]byte("s2"), pids[0], params); err != nil {
		t.Fatalf("InitSession after Reset: %v", err)
	}
}
