package tsig

import (
	"fmt"
	"math"
	"time"

	"github.com/cloudflare/circl/group"
)

// Sample is one timed operation in nanoseconds.
type Sample struct {
	Name string
	Ns   []int64
}

func timeNs(fn func() error) (int64, error) {
	return timeNsBatch(1, fn)
}

// timeNsBatch times `reps` calls and returns the mean nanoseconds per call.
// Fast operations are repeated so the Windows clock cannot report a zero sample.
func timeNsBatch(reps int, fn func() error) (int64, error) {
	if reps < 1 {
		reps = 1
	}
	start := time.Now()
	for i := 0; i < reps; i++ {
		if err := fn(); err != nil {
			return 0, err
		}
	}
	elapsed := time.Since(start).Nanoseconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	return elapsed / int64(reps), nil
}

func meanMs(ns []int64) float64 {
	if len(ns) == 0 {
		return 0
	}
	var sum int64
	for _, v := range ns {
		sum += v
	}
	return float64(sum) / float64(len(ns)) / 1e6
}

func stdMs(ns []int64) float64 {
	if len(ns) < 2 {
		return 0
	}
	mean := meanMs(ns)
	var sum float64
	for _, v := range ns {
		d := float64(v)/1e6 - mean
		sum += d * d
	}
	return math.Sqrt(sum / float64(len(ns)-1))
}

// Measure runs the Pass 7 timing set on loopback.
func Measure(samples int) (map[string]float64, map[string]float64, error) {
	if samples < 1 {
		return nil, nil, fmt.Errorf("samples must be positive")
	}
	attr := []byte("tsig-eval")
	epoch := "2026-12"
	out := map[string]float64{}
	spread := map[string]float64{}

	dealer := make([]int64, 0, samples)
	for i := 0; i < samples; i++ {
		ns, err := timeNs(func() error {
			_, _, e := KeyDistribute(16, 15)
			return e
		})
		if err != nil {
			return nil, nil, err
		}
		dealer = append(dealer, ns)
	}
	out["dealer_n16_t15_ms"] = meanMs(dealer)
	spread["dealer_n16_t15_ms"] = stdMs(dealer)

	pp, issuer, gk, signers, _, err := SetupGroup(16, 15, attr, epoch)
	if err != nil {
		return nil, nil, err
	}
	pk := issuer.Public()

	admGen := make([]int64, 0, samples)
	admVer := make([]int64, 0, samples)
	for i := 0; i < samples; i++ {
		roundID := []byte(fmt.Sprintf("adm-%d", i))
		var st *roundState
		ns, err := timeNs(func() error {
			var e error
			st, e = generateMove1(signers[0], pk, roundID, []byte("measure"))
			return e
		})
		if err != nil {
			return nil, nil, err
		}
		admGen = append(admGen, ns)
		ns, err = timeNs(func() error {
			if !AdmVerify(pp, pk, roundID, st.move1) {
				return fmt.Errorf("AdmVerify failed")
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
		admVer = append(admVer, ns)
	}
	out["admission_generate_ms"] = meanMs(admGen)
	spread["admission_generate_ms"] = stdMs(admGen)
	out["admission_verify_ms"] = meanMs(admVer)
	spread["admission_verify_ms"] = stdMs(admVer)

	for _, t := range []int{2, 5, 10, 15} {
		n := 16
		pp, issuer, gk, signers, _, err = SetupGroup(n, t, attr, epoch)
		if err != nil {
			return nil, nil, err
		}
		pk = issuer.Public()
		Q := make([]int, t)
		for i := 0; i < t; i++ {
			Q[i] = i
		}

		peer := make([]int64, 0, samples)
		m2e := make([]int64, 0, samples)
		m2d := make([]int64, 0, samples)
		m3 := make([]int64, 0, samples)
		agg := make([]int64, 0, samples)
		rosterPub := make([]int64, 0, samples)
		full := make([]int64, 0, samples)

		for i := 0; i < samples; i++ {
			roundID := []byte(fmt.Sprintf("t%d-%d", t, i))
			msg := []byte("measure-msg")

			states := make([]*roundState, t)
			move1s := make([]Move1, t)
			for j := 0; j < t; j++ {
				st, err := generateMove1(signers[Q[j]], pk, roundID, msg)
				if err != nil {
					return nil, nil, err
				}
				states[j] = st
				move1s[j] = st.move1
			}
			roster, err := sortRoster(move1s)
			if err != nil {
				return nil, nil, err
			}

			ns, err := timeNsBatch(20, func() error {
				_, e := broadcastRoster(roster, n)
				return e
			})
			if err != nil {
				return nil, nil, err
			}
			rosterPub = append(rosterPub, ns)

			ns, err = timeNs(func() error {
				for _, m := range roster {
					if pidEqual(m.Pid, states[0].pid) {
						continue
					}
					if !AdmVerify(pp, pk, roundID, m) {
						return fmt.Errorf("peer verify failed")
					}
				}
				return nil
			})
			if err != nil {
				return nil, nil, err
			}
			peer = append(peer, ns)

			ns, err = timeNsBatch(10, func() error {
				_, e := move2Encrypt(pp, pk, t, roundID, msg, cloneRoundState(states[0]), roster)
				return e
			})
			if err != nil {
				return nil, nil, err
			}
			m2e = append(m2e, ns)

			stateByPid := map[string]*roundState{}
			signerByPid := map[string]*Signer{}
			ctsByPid := map[string]map[string][]byte{}
			for j, st := range states {
				kb, err := encodeG1(st.pid)
				if err != nil {
					return nil, nil, err
				}
				stateByPid[string(kb)] = st
				signerByPid[string(kb)] = signers[Q[j]]
				peerCTs, err := move2Encrypt(pp, pk, t, roundID, msg, st, roster)
				if err != nil {
					return nil, nil, err
				}
				ctsByPid[string(kb)] = peerCTs
			}
			selfKey, err := encodeG1(states[0].pid)
			if err != nil {
				return nil, nil, err
			}
			incoming := map[string][]byte{}
			for _, peerM := range roster {
				if pidEqual(peerM.Pid, states[0].pid) {
					continue
				}
				pkb, err := encodeG1(peerM.Pid)
				if err != nil {
					return nil, nil, err
				}
				incoming[string(pkb)] = ctsByPid[string(pkb)][string(selfKey)]
			}

			ns, err = timeNs(func() error {
				rosterEnc, err := encodeRoster(roster)
				if err != nil {
					return err
				}
				for _, peerM := range roster {
					if pidEqual(peerM.Pid, states[0].pid) {
						continue
					}
					aeadKey, _, err := pairwiseKeys(states[0], peerM, rosterEnc)
					if err != nil {
						return err
					}
					less, err := pidLess(peerM.Pid, states[0].pid)
					if err != nil {
						return err
					}
					ad, err := associatedData(roundID, rosterEnc, msg, peerM.Pid, states[0].pid)
					if err != nil {
						return err
					}
					kb, err := encodeG1(peerM.Pid)
					if err != nil {
						return err
					}
					if _, err := aeadOpen(aeadKey, aeadNonce(less), incoming[string(kb)], ad); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return nil, nil, err
			}
			m2d = append(m2d, ns)

			var zi group.Scalar
			ns, err = timeNs(func() error {
				var e error
				zi, e = move3Partial(signers[0], states[0], roster, incoming, gk.N)
				return e
			})
			if err != nil {
				return nil, nil, err
			}
			m3 = append(m3, ns)

			partials := make([]group.Scalar, len(roster))
			for j, m := range roster {
				kb, err := encodeG1(m.Pid)
				if err != nil {
					return nil, nil, err
				}
				st := stateByPid[string(kb)]
				inc := map[string][]byte{}
				for _, peerM := range roster {
					if pidEqual(peerM.Pid, m.Pid) {
						continue
					}
					pkb, err := encodeG1(peerM.Pid)
					if err != nil {
						return nil, nil, err
					}
					inc[string(pkb)] = ctsByPid[string(pkb)][string(kb)]
				}
				if pidEqual(m.Pid, states[0].pid) {
					partials[j] = zi
					continue
				}
				p, err := move3Partial(signerByPid[string(kb)], st, roster, inc, gk.N)
				if err != nil {
					return nil, nil, err
				}
				partials[j] = p
			}
			ns, err = timeNsBatch(20, func() error {
				_, e := aggregate(gk, roster, partials, msg)
				return e
			})
			if err != nil {
				return nil, nil, err
			}
			agg = append(agg, ns)

			// Fresh signers for a full round so replay caches stay unused.
			_, issuer2, gk2, signers2, _, err := SetupGroup(n, t, attr, epoch)
			if err != nil {
				return nil, nil, err
			}
			ns, err = timeNs(func() error {
				_, e := SignRound(pp, issuer2.Public(), gk2, signers2, Q, []byte(fmt.Sprintf("full-%d-%d", t, i)), msg)
				return e
			})
			if err != nil {
				return nil, nil, err
			}
			full = append(full, ns)
		}

		out[fmt.Sprintf("peer_verify_t%d_ms", t)] = meanMs(peer)
		spread[fmt.Sprintf("peer_verify_t%d_ms", t)] = stdMs(peer)
		out[fmt.Sprintf("roster_broadcast_t%d_ms", t)] = meanMs(rosterPub)
		spread[fmt.Sprintf("roster_broadcast_t%d_ms", t)] = stdMs(rosterPub)
		out[fmt.Sprintf("move2_encrypt_t%d_ms", t)] = meanMs(m2e)
		spread[fmt.Sprintf("move2_encrypt_t%d_ms", t)] = stdMs(m2e)
		out[fmt.Sprintf("move2_decrypt_t%d_ms", t)] = meanMs(m2d)
		spread[fmt.Sprintf("move2_decrypt_t%d_ms", t)] = stdMs(m2d)
		out[fmt.Sprintf("move3_partial_t%d_ms", t)] = meanMs(m3)
		spread[fmt.Sprintf("move3_partial_t%d_ms", t)] = stdMs(m3)
		out[fmt.Sprintf("aggregate_t%d_ms", t)] = meanMs(agg)
		spread[fmt.Sprintf("aggregate_t%d_ms", t)] = stdMs(agg)
		out[fmt.Sprintf("signround_t%d_ms", t)] = meanMs(full)
		spread[fmt.Sprintf("signround_t%d_ms", t)] = stdMs(full)
	}
	_ = gk
	return out, spread, nil
}
