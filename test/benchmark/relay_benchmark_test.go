// RelayRouter micro-benchmarks (Phase 2.3 — performance baseline; correctness is in test/integration).
package benchmark_test

import (
	"fmt"
	"math/big"
	"testing"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/protocol/coordinator"
	"umpc/internal/protocol/messages"
	"umpc/internal/protocol/mpc"
	"umpc/internal/protocol/participant"
)

func makeBenchPIDs(n int) [][48]byte {
	out := make([][48]byte, n)
	for i := range out {
		out[i][0] = byte(i + 1)
		out[i][1] = 0xAB
	}
	return out
}

// BenchmarkRelayVsLegacySum compares the relay (SumParticipantEngine + RelayRouter)
// and legacy (SecureMPCEngine) paths for a sum computation, for E-5 in the
// publication evaluation plan.  Both paths are in-memory; no HTTP.
//
// Relay path  — privacy-preserving 2-round additive-sharing protocol; the
//
//	coordinator relay never sees raw inputs.
//
// Legacy path — centralized coordinator reconstructs all shares directly
//
//	(SecureMPCEngine); faster but not privacy-preserving.
func BenchmarkRelayVsLegacySum(b *testing.B) {
	participantCounts := []int{2, 5, 10}

	for _, n := range participantCounts {
		n := n // capture

		// --- Relay path ---
		b.Run(fmt.Sprintf("Relay_n%d", n), func(b *testing.B) {
			pids := makeBenchPIDs(n)
			sessionID := []byte(fmt.Sprintf("bench-relay-vs-legacy-n%d", n))
			params := participant.SessionParams{
				Version:          0,
				Function:         mpc.MPCFunctionSum,
				ParticipantCount: n,
				InputRange:       participant.RangePolicy{MaxAbsValue: big.NewInt(1_000_000)},
				RoundDeadline:    time.Minute,
				Participants:     pids,
			}

			// Pre-encode a constant input (value = 42) so encoding is not measured.
			encoded, err := mpc.EncodeFieldElementInt64(42)
			if err != nil {
				b.Fatalf("EncodeFieldElementInt64: %v", err)
			}
			var fe participant.MPCFieldElement
			copy(fe[:], encoded)
			input := participant.MPCInput{Value: fe}

			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				router := coordinator.NewRelayRouter()
				router.RegisterSession(sessionID, pids, time.Minute)

				engines := make([]*participant.SumParticipantEngine, n)
				for j := 0; j < n; j++ {
					engines[j] = participant.NewSumEngine()
					if err := engines[j].InitSession(sessionID, pids[j], params); err != nil {
						b.Fatalf("InitSession: %v", err)
					}
				}

				// Round 0: each participant submits input and forwards shares.
				for j, eng := range engines {
					if err := eng.OnInput(input); err != nil {
						b.Fatalf("OnInput: %v", err)
					}
					outbound, err := eng.NextMessages()
					if err != nil {
						b.Fatalf("NextMessages round0: %v", err)
					}
					for _, out := range outbound {
						if err := router.Forward(messages.MPCRelayMessage{
							Version:   0,
							SessionID: sessionID,
							From:      pids[j],
							To:        out.To,
							Round:     out.Round,
							Payload:   out.Payload,
						}); err != nil {
							b.Fatalf("Forward round0: %v", err)
						}
					}
				}

				// Drive rounds until all engines have a result.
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
					for j, eng := range engines {
						resp, err := router.Poll(sessionID, pids[j])
						if err != nil {
							b.Fatalf("Poll: %v", err)
						}
						for _, relayMsg := range resp.Messages {
							outbound, err := eng.HandleMessage(relayMsg.From, relayMsg.Payload)
							if err != nil {
								b.Fatalf("HandleMessage: %v", err)
							}
							for _, out := range outbound {
								if err := router.Forward(messages.MPCRelayMessage{
									Version:   0,
									SessionID: sessionID,
									From:      pids[j],
									To:        out.To,
									Round:     out.Round,
									Payload:   out.Payload,
								}); err != nil {
									b.Fatalf("Forward: %v", err)
								}
							}
						}
					}
				}
			}
		})

		// --- Legacy path (SecureMPCEngine) ---
		b.Run(fmt.Sprintf("Legacy_n%d", n), func(b *testing.B) {
			sessionID := []byte(fmt.Sprintf("bench-legacy-n%d", n))

			// Build n distinct G1 pseudonym points for the engine.
			gParticipants := make([]*classical.G1, n)
			for j := 0; j < n; j++ {
				input := []byte(fmt.Sprintf("e5_bench_participant_%d_%d", n, j))
				dst := []byte("UMPC_E5_BENCH_PSEUDONYM")
				scalar, err := classical.HashToScalar(input, dst)
				if err != nil {
					b.Fatalf("HashToScalar: %v", err)
				}
				gParticipants[j] = classical.ScalarMult(scalar, classical.G1Generator())
			}

			// Pre-generate all shares (outside the timed loop).
			secret, err := mpc.EncodeFieldElementInt64(42)
			if err != nil {
				b.Fatalf("EncodeFieldElementInt64: %v", err)
			}
			type pshares struct {
				pidBytes [48]byte
				shares   []mpc.SecretShare
			}
			allShares := make([]pshares, n)
			for j := 0; j < n; j++ {
				pb, err := classical.G1ToBytes(gParticipants[j])
				if err != nil {
					b.Fatalf("G1ToBytes: %v", err)
				}
				var pidBytes [48]byte
				copy(pidBytes[:], pb[:48])
				shares, err := mpc.GenerateSecretShares(secret, n)
				if err != nil {
					b.Fatalf("GenerateSecretShares: %v", err)
				}
				allShares[j] = pshares{pidBytes: pidBytes, shares: shares}
			}

			b.ResetTimer()
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				engine := &mpc.SecureMPCEngine{}
				engine.MPCFunction = mpc.MPCFunctionSum
				if err := engine.Initialize(gParticipants, sessionID); err != nil {
					b.Fatalf("Initialize: %v", err)
				}
				for j := 0; j < n; j++ {
					for _, s := range allShares[j].shares {
						shareVal := make([]byte, len(s.Share))
						copy(shareVal, s.Share)
						if err := engine.AddInputShare(&mpc.InputShare{
							ShareIndex:     s.Index,
							TotalShares:    s.TotalShares,
							ShareValue:     shareVal,
							Pseudonym:      gParticipants[j],
							PseudonymBytes: allShares[j].pidBytes,
							SessionID:      sessionID,
						}); err != nil {
							b.Fatalf("AddInputShare: %v", err)
						}
					}
				}
				if _, err := engine.Execute(); err != nil {
					b.Fatalf("Execute: %v", err)
				}
			}
		})
	}
}

// BenchmarkRelayRouterForward measures hot-path Forward on a registered session.
func BenchmarkRelayRouterForward(b *testing.B) {
	const n = 5
	sessionID := []byte("bench-session-12345")
	pids := makeBenchPIDs(n)
	router := coordinator.NewRelayRouter()
	router.RegisterSession(sessionID, pids, time.Minute)

	payload := make([]byte, 32)
	msg := messages.MPCRelayMessage{
		Version:   0,
		SessionID: sessionID,
		From:      pids[0],
		To:        [48]byte{}, // broadcast
		Round:     0,
		Payload:   payload,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = router.Forward(msg)
	}
}
