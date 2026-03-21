package integration_test

// Phase 2 integration tests — relay sum / average with coordinator-blind relay.
//
// These tests validate:
//   (a) Positive: n participants with known inputs; result = correct sum or average.
//   (b) Negative / privacy: the coordinator relay router never receives a payload
//       that equals the encoding of any participant's raw input value.
//
// Tests run fully in-memory (no HTTP). The coordinator is represented by
// coordinator.RelayRouter; participants run participant.SumParticipantEngine.
//
// Specification: mpc-coordinator-privacy-roadmap.md §2.1, §2.2.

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

// makeTestPIDs builds n distinct non-zero 48-byte pseudonyms for testing.
func makeTestPIDs(n int) [][48]byte {
	pids := make([][48]byte, n)
	for i := 0; i < n; i++ {
		pids[i][0] = byte(i + 1)
		pids[i][1] = 0xAB
	}
	return pids
}

// runRelayRound delivers all pending relay messages from the router to each
// participant engine and collects any outbound messages produced in response,
// forwarding them back through the router.
//
// Returns the total number of messages delivered across all participants.
func runRelayRound(
	t *testing.T,
	router *coordinator.RelayRouter,
	sessionID []byte,
	pids [][48]byte,
	engines []*participant.SumParticipantEngine,
	observedPayloads *[][]byte,
) int {
	t.Helper()
	delivered := 0
	for i, pid := range pids {
		resp, err := router.Poll(sessionID, pid)
		if err != nil {
			t.Fatalf("Poll failed for participant %d: %v", i, err)
		}
		if resp.Aborted {
			t.Fatalf("session aborted unexpectedly: round=%d reason=%s", resp.AbortRound, resp.AbortReason)
		}
		for _, relayMsg := range resp.Messages {
			// Record the payload the coordinator saw (for privacy assertion).
			observed := make([]byte, len(relayMsg.Payload))
			copy(observed, relayMsg.Payload)
			*observedPayloads = append(*observedPayloads, observed)

			outbound, err := engines[i].HandleMessage(relayMsg.From, relayMsg.Payload)
			if err != nil {
				t.Fatalf("participant %d HandleMessage error: %v", i, err)
			}
			delivered++
			for _, out := range outbound {
				if err := router.Forward(messages.MPCRelayMessage{
					Version:   0,
					SessionID: sessionID,
					From:      pid,
					To:        out.To,
					Round:     out.Round,
					Payload:   out.Payload,
				}); err != nil {
					t.Fatalf("router.Forward error: %v", err)
				}
			}
		}
	}
	return delivered
}

// TestRelaySum3Participants verifies the 2-round additive-sharing sum protocol
// with 3 participants and known integer inputs.
func TestRelaySum3Participants(t *testing.T) {
	const n = 3
	inputs := []int64{10, 20, 30}
	expectedSum := int64(60)

	sessionID := []byte("relay-sum-test-3p")
	pids := makeTestPIDs(n)

	router := coordinator.NewRelayRouter()
	router.RegisterSession(sessionID, pids, 10*time.Second)

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionSum,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		RoundDeadline:    10 * time.Second,
		Participants:     pids,
	}

	engines := make([]*participant.SumParticipantEngine, n)
	for i := 0; i < n; i++ {
		engines[i] = participant.NewSumEngine()
		if err := engines[i].InitSession(sessionID, pids[i], params); err != nil {
			t.Fatalf("InitSession participant %d: %v", i, err)
		}
	}

	// Submit inputs and collect round-0 outbound messages.
	for i, eng := range engines {
		encoded, err := mpc.EncodeFieldElementInt64(inputs[i])
		if err != nil {
			t.Fatalf("EncodeFieldElementInt64(%d): %v", inputs[i], err)
		}
		var fe participant.MPCFieldElement
		copy(fe[:], encoded)
		if err := eng.OnInput(participant.MPCInput{Value: fe}); err != nil {
			t.Fatalf("OnInput participant %d: %v", i, err)
		}
		outbound, err := eng.NextMessages()
		if err != nil {
			t.Fatalf("NextMessages participant %d: %v", i, err)
		}
		for _, out := range outbound {
			if err := router.Forward(messages.MPCRelayMessage{
				Version:   0,
				SessionID: sessionID,
				From:      pids[i],
				To:        out.To,
				Round:     out.Round,
				Payload:   out.Payload,
			}); err != nil {
				t.Fatalf("router.Forward (round 0, participant %d): %v", i, err)
			}
		}
	}

	// Track all payloads the coordinator router observed (for privacy check).
	var observedPayloads [][]byte

	// Drive rounds until all engines have a result (max 10 iterations).
	for iter := 0; iter < 10; iter++ {
		allDone := true
		for _, eng := range engines {
			if _, ok := eng.Result(); !ok {
				allDone = false
				break
			}
		}
		if allDone {
			break
		}
		runRelayRound(t, router, sessionID, pids, engines, &observedPayloads)
	}

	// Verify all engines agree on the correct sum.
	for i, eng := range engines {
		result, ok := eng.Result()
		if !ok {
			t.Fatalf("participant %d: Result() not ready after protocol completed", i)
		}
		got, err := mpc.DecodeFieldElementInt64(result.Value[:])
		if err != nil {
			t.Fatalf("participant %d: DecodeFieldElementInt64: %v", i, err)
		}
		if got != expectedSum {
			t.Errorf("participant %d: got sum %d, want %d", i, got, expectedSum)
		}
	}
}

// TestRelaySum5Participants runs the same test with 5 participants to verify
// the protocol generalises correctly.
func TestRelaySum5Participants(t *testing.T) {
	const n = 5
	inputs := []int64{1, 2, 3, 4, 5}
	expectedSum := int64(15)

	sessionID := []byte("relay-sum-test-5p")
	pids := makeTestPIDs(n)

	router := coordinator.NewRelayRouter()
	router.RegisterSession(sessionID, pids, 10*time.Second)

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionSum,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		RoundDeadline:    10 * time.Second,
		Participants:     pids,
	}

	engines := make([]*participant.SumParticipantEngine, n)
	for i := 0; i < n; i++ {
		engines[i] = participant.NewSumEngine()
		if err := engines[i].InitSession(sessionID, pids[i], params); err != nil {
			t.Fatalf("InitSession participant %d: %v", i, err)
		}
	}

	for i, eng := range engines {
		encoded, _ := mpc.EncodeFieldElementInt64(inputs[i])
		var fe participant.MPCFieldElement
		copy(fe[:], encoded)
		_ = eng.OnInput(participant.MPCInput{Value: fe})
		outbound, _ := eng.NextMessages()
		for _, out := range outbound {
			_ = router.Forward(messages.MPCRelayMessage{
				Version: 0, SessionID: sessionID,
				From: pids[i], To: out.To, Round: out.Round, Payload: out.Payload,
			})
		}
	}

	var observedPayloads [][]byte
	for iter := 0; iter < 10; iter++ {
		done := true
		for _, e := range engines {
			if _, ok := e.Result(); !ok {
				done = false
				break
			}
		}
		if done {
			break
		}
		runRelayRound(t, router, sessionID, pids, engines, &observedPayloads)
	}

	for i, eng := range engines {
		result, ok := eng.Result()
		if !ok {
			t.Fatalf("participant %d: result not ready", i)
		}
		got, _ := mpc.DecodeFieldElementInt64(result.Value[:])
		if got != expectedSum {
			t.Errorf("participant %d: sum=%d want %d", i, got, expectedSum)
		}
	}
}

// TestRelayAverage3Participants verifies that NewAverageEngine computes sum/n.
func TestRelayAverage3Participants(t *testing.T) {
	const n = 3
	inputs := []int64{6, 9, 12}
	expectedAvg := int64(9) // (6+9+12)/3 = 9

	sessionID := []byte("relay-avg-test-3p")
	pids := makeTestPIDs(n)

	router := coordinator.NewRelayRouter()
	router.RegisterSession(sessionID, pids, 10*time.Second)

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionAverage,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		RoundDeadline:    10 * time.Second,
		Participants:     pids,
	}

	engines := make([]*participant.SumParticipantEngine, n)
	for i := 0; i < n; i++ {
		engines[i] = participant.NewAverageEngine()
		if err := engines[i].InitSession(sessionID, pids[i], params); err != nil {
			t.Fatalf("InitSession participant %d: %v", i, err)
		}
	}

	for i, eng := range engines {
		encoded, _ := mpc.EncodeFieldElementInt64(inputs[i])
		var fe participant.MPCFieldElement
		copy(fe[:], encoded)
		_ = eng.OnInput(participant.MPCInput{Value: fe})
		outbound, _ := eng.NextMessages()
		for _, out := range outbound {
			_ = router.Forward(messages.MPCRelayMessage{
				Version: 0, SessionID: sessionID,
				From: pids[i], To: out.To, Round: out.Round, Payload: out.Payload,
			})
		}
	}

	var observedPayloads [][]byte
	for iter := 0; iter < 10; iter++ {
		done := true
		for _, e := range engines {
			if _, ok := e.Result(); !ok {
				done = false
				break
			}
		}
		if done {
			break
		}
		runRelayRound(t, router, sessionID, pids, engines, &observedPayloads)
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
		if got != expectedAvg {
			t.Errorf("participant %d: average=%d want %d", i, got, expectedAvg)
		}
	}
}

// TestRelayCoordinatorDoesNotSeeInputs is the Phase 2.2 negative / privacy test.
//
// It verifies that the coordinator relay router never received a payload that
// equals the field encoding of any participant's raw input.
//
// Why this holds: round-0 payloads are random additive shares (not equal to any
// x_i except with negligible probability). Round-1 payloads are partial aggregates
// (sums of shares across all participants), not individual inputs.
//
// This test uses 5 participants with known inputs to maximise the chance of
// detecting a bug where a raw input is sent directly to the relay.
func TestRelayCoordinatorDoesNotSeeInputs(t *testing.T) {
	const n = 5
	inputs := []int64{100, 200, 300, 400, 500}

	// Encode each input as a field element for comparison.
	encodedInputs := make([][]byte, n)
	for i, v := range inputs {
		enc, err := mpc.EncodeFieldElementInt64(v)
		if err != nil {
			t.Fatalf("encode input %d: %v", i, err)
		}
		encodedInputs[i] = enc
	}

	sessionID := []byte("relay-privacy-test")
	pids := makeTestPIDs(n)

	router := coordinator.NewRelayRouter()
	router.RegisterSession(sessionID, pids, 10*time.Second)

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionSum,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		RoundDeadline:    10 * time.Second,
		Participants:     pids,
	}

	engines := make([]*participant.SumParticipantEngine, n)
	for i := 0; i < n; i++ {
		engines[i] = participant.NewSumEngine()
		_ = engines[i].InitSession(sessionID, pids[i], params)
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

	// Collect all payloads the coordinator router observed.
	var observedPayloads [][]byte
	for iter := 0; iter < 10; iter++ {
		done := true
		for _, e := range engines {
			if _, ok := e.Result(); !ok {
				done = false
				break
			}
		}
		if done {
			break
		}
		runRelayRound(t, router, sessionID, pids, engines, &observedPayloads)
	}

	// Verify all engines got the correct result first.
	expectedSum := int64(1500)
	for i, eng := range engines {
		result, ok := eng.Result()
		if !ok {
			t.Fatalf("participant %d: result not ready", i)
		}
		got, _ := mpc.DecodeFieldElementInt64(result.Value[:])
		if got != expectedSum {
			t.Errorf("participant %d: sum=%d want %d", i, got, expectedSum)
		}
	}

	// Phase 2.2 assertion: no observed payload equals any encoded input.
	for _, payload := range observedPayloads {
		for j, enc := range encodedInputs {
			if bytes.Equal(payload, enc) {
				t.Errorf("coordinator observed raw input for participant %d (input=%d) in relay payload — "+
					"shares must be random, not equal to the input", j, inputs[j])
			}
		}
	}
	t.Logf("coordinator observed %d relay payloads; none matched any of the %d raw inputs (PASS)",
		len(observedPayloads), n)
}

// TestRelayEngineReset verifies that a reset engine can be reused for a new session.
func TestRelayEngineReset(t *testing.T) {
	const n = 2
	pids := makeTestPIDs(n)
	sessionID1 := []byte("session-1")
	sessionID2 := []byte("session-2")

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionSum,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		Participants:     pids,
	}

	eng := participant.NewSumEngine()

	// First session.
	if err := eng.InitSession(sessionID1, pids[0], params); err != nil {
		t.Fatalf("InitSession session 1: %v", err)
	}

	// Reset.
	eng.Reset()

	// Second session — must not return an error.
	if err := eng.InitSession(sessionID2, pids[0], params); err != nil {
		t.Fatalf("InitSession session 2 after Reset: %v", err)
	}
}

// TestRelayAbortSignal verifies that when the router aborts a session, Poll
// returns the abort signal and no result is released.
func TestRelayAbortSignal(t *testing.T) {
	const n = 3
	pids := makeTestPIDs(n)
	sessionID := []byte("abort-test")

	router := coordinator.NewRelayRouter()
	router.RegisterSession(sessionID, pids, time.Second)

	params := participant.SessionParams{
		Version:          0,
		Function:         mpc.MPCFunctionSum,
		ParticipantCount: n,
		InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1000)},
		Participants:     pids,
	}

	engines := make([]*participant.SumParticipantEngine, n)
	for i := 0; i < n; i++ {
		engines[i] = participant.NewSumEngine()
		_ = engines[i].InitSession(sessionID, pids[i], params)
		var fe participant.MPCFieldElement
		fe[0] = byte(i + 1)
		_ = engines[i].OnInput(participant.MPCInput{Value: fe})
		outbound, _ := engines[i].NextMessages()
		for _, out := range outbound {
			_ = router.Forward(messages.MPCRelayMessage{
				Version: 0, SessionID: sessionID,
				From: pids[i], To: out.To, Round: out.Round, Payload: out.Payload,
			})
		}
	}

	// Abort the session before any participant completes.
	router.Abort(sessionID, 0, "test abort", nil)
	if !router.IsAborted(sessionID) {
		t.Fatal("IsAborted should return true after Abort")
	}

	// Poll should report abort for all participants.
	for i, pid := range pids {
		resp, err := router.Poll(sessionID, pid)
		if err != nil {
			t.Fatalf("Poll participant %d: %v", i, err)
		}
		if !resp.Aborted {
			t.Errorf("participant %d: expected abort signal in poll response", i)
		}
	}

	// No engine should have a result.
	for i, eng := range engines {
		if _, ok := eng.Result(); ok {
			t.Errorf("participant %d: Result() returned ok=true after abort — must not release partial result", i)
		}
	}
}
