package participant

import (
	"errors"
	"fmt"
	"log"

	"umpc/internal/protocol/mpc"
)

// SumParticipantEngine implements ParticipantEngine for the sum (and average)
// function using a 2-round additive-sharing relay protocol.
//
// # Protocol
//
// Round 0 — Share distribution (unicast)
//
//	Each participant i splits its input x_i into n additive shares
//	r_{i,0}, ..., r_{i,n−1} such that Σ r_{i,j} = x_i mod p.
//	It sends r_{i,j} to participant j for j ≠ i, and keeps r_{i,i} locally.
//
// Round 1 — Local aggregate broadcast
//
//	After receiving all n−1 round-0 shares from peers, participant j computes
//	local_j = Σ_i r_{i,j} mod p  (sum over all i including its own share r_{j,j}).
//	It broadcasts local_j to all other participants.
//
// Result aggregation (local, no further rounds)
//
//	After receiving n−1 round-1 broadcasts, participant j computes
//	result = Σ_j local_j mod p = Σ_i x_i mod p.
//	For average: callers divide by n using field inversion.
//
// # Privacy
//
// Each share r_{i,j} is a uniformly random field element (except the last
// derived share). The coordinator relay sees individual shares as opaque
// 32-byte payloads. No individual input x_i can be derived from a single
// share alone. The coordinator never performs any aggregation.
//
// Note: Without transport-layer encryption (Phase 1.3), the coordinator sees
// plaintext shares. Privacy in the information-theoretic sense requires that
// the coordinator does not collude with any participant AND does not see all
// n shares of any input (which it can in the plaintext prototype). The relay
// model's privacy guarantee is fully realised once transport encryption is added.
//
// # Average
//
// To compute the average, call NewAverageEngine(). The engine runs the same
// protocol; the final result is sum × (1/n) computed via field inversion.
//
// # Thread safety
//
// Not goroutine-safe. Caller must serialise all method calls.
type SumParticipantEngine struct {
	// isAverage controls whether the final result is divided by n.
	isAverage bool

	// --- session state ---
	sessionID []byte
	selfPID   [48]byte
	params    SessionParams
	selfIndex int // index of selfPID in params.Participants

	// --- input ---
	input    MPCFieldElement
	inputSet bool

	// --- round 0: outbound shares (built in NextMessages after OnInput) ---
	outRound0 []Outbound

	// --- round 0: received shares from peers (keyed by sender PID) ---
	// receivedShares[j] = r_{j, selfIndex} (the share participant j sent to me)
	receivedShares map[[48]byte][]byte
	// selfShare is r_{selfIndex, selfIndex} — kept locally, not sent.
	selfShare []byte

	// --- round 1: local aggregate ---
	localSum []byte // Σ_i r_{i, selfIndex} mod p

	// receivedSums[j] = local_j (participant j's local aggregate)
	receivedSums map[[48]byte][]byte

	// --- terminal state ---
	result      MPCResult
	resultReady bool

	initialized bool
}

// NewSumEngine creates a SumParticipantEngine for the sum function.
func NewSumEngine() *SumParticipantEngine {
	return &SumParticipantEngine{}
}

// NewAverageEngine creates a SumParticipantEngine that returns the average
// (sum divided by participant count) as its final result.
func NewAverageEngine() *SumParticipantEngine {
	return &SumParticipantEngine{isAverage: true}
}

// InitSession implements ParticipantEngine.
func (e *SumParticipantEngine) InitSession(sessionID []byte, selfPID [48]byte, params SessionParams) error {
	if e.initialized {
		return errors.New("sum engine: InitSession called on already-initialised engine; call Reset first")
	}
	if params.ParticipantCount < 2 {
		return fmt.Errorf("sum engine: ParticipantCount must be ≥ 2, got %d", params.ParticipantCount)
	}
	if len(params.Participants) == 0 {
		return errors.New("sum engine: SessionParams.Participants must not be empty")
	}
	if len(params.Participants) != params.ParticipantCount {
		return fmt.Errorf("sum engine: SessionParams.Participants length %d ≠ ParticipantCount %d",
			len(params.Participants), params.ParticipantCount)
	}

	// Find self index.
	selfIdx := -1
	for i, pid := range params.Participants {
		if pid == selfPID {
			selfIdx = i
			break
		}
	}
	if selfIdx < 0 {
		return fmt.Errorf("sum engine: selfPID not found in SessionParams.Participants")
	}

	e.sessionID = sessionID
	e.selfPID = selfPID
	e.params = params
	e.selfIndex = selfIdx
	e.receivedShares = make(map[[48]byte][]byte, params.ParticipantCount-1)
	e.receivedSums = make(map[[48]byte][]byte, params.ParticipantCount-1)
	e.initialized = true

	// Phase 1.3 transport encryption is not yet implemented.
	// Outbound payloads are raw field-element shares sent in plaintext through
	// the coordinator relay. Any deployment where the coordinator is untrusted
	// has NO input privacy until this is addressed.
	log.Printf("WARNING: SumParticipantEngine session %x started without transport encryption "+
		"(Phase 1.3 pending). Share payloads are plaintext. Do not use with an untrusted relay.", sessionID)

	return nil
}

// OnInput implements ParticipantEngine.
// The input value must be a valid field element. Use mpc.EncodeFieldElementInt64
// to convert integer inputs.
//
// Range check: if SessionParams.InputRange.MaxAbsValue is set, the input is
// validated against the §7.3 bounds before any shares are generated. An error
// is returned if the input or the session range policy violates the bounds.
func (e *SumParticipantEngine) OnInput(in MPCInput) error {
	if !e.initialized {
		return errors.New("sum engine: OnInput called before InitSession")
	}
	if e.inputSet {
		return errors.New("sum engine: OnInput called more than once")
	}
	if err := mpc.ValidateInputRange(
		in.Value[:],
		e.params.ParticipantCount,
		e.params.InputRange.MaxAbsValue,
		e.params.Function,
	); err != nil {
		return fmt.Errorf("sum engine: %w", err)
	}
	e.input = in.Value
	e.inputSet = true
	return e.buildRound0()
}

// buildRound0 splits the input into additive shares and builds the outbound
// messages for round 0 (unicast share distribution).
func (e *SumParticipantEngine) buildRound0() error {
	n := e.params.ParticipantCount
	shares, err := mpc.SplitAdditiveShares(e.input[:], n)
	if err != nil {
		return fmt.Errorf("sum engine: share splitting failed: %w", err)
	}

	// Keep our own share (index = selfIndex).
	e.selfShare = shares[e.selfIndex]

	// Build one Outbound message per peer.
	e.outRound0 = make([]Outbound, 0, n-1)
	for j, pid := range e.params.Participants {
		if j == e.selfIndex {
			continue // Keep own share locally.
		}
		e.outRound0 = append(e.outRound0, Outbound{
			To:      pid,
			Round:   0,
			Payload: shares[j],
		})
	}
	return nil
}

// NextMessages implements ParticipantEngine.
// After OnInput, returns the round-0 unicast share messages.
// Returns an empty slice in all other states.
func (e *SumParticipantEngine) NextMessages() ([]Outbound, error) {
	if !e.initialized || !e.inputSet {
		return []Outbound{}, nil
	}
	if len(e.outRound0) > 0 {
		out := e.outRound0
		e.outRound0 = nil
		return out, nil
	}
	return []Outbound{}, nil
}

// HandleMessage implements ParticipantEngine.
//
// Round 0 messages carry a 32-byte additive share from the sender.
// After receiving all n−1 round-0 shares, the engine computes its local
// aggregate and returns a broadcast round-1 message.
//
// Round 1 messages carry a 32-byte local aggregate from the sender.
// After receiving all n−1 round-1 aggregates, the engine finalises the result.
func (e *SumParticipantEngine) HandleMessage(from [48]byte, msg []byte) ([]Outbound, error) {
	if !e.initialized {
		return nil, errors.New("sum engine: HandleMessage called before InitSession")
	}
	if !e.inputSet {
		return nil, errors.New("sum engine: HandleMessage called before OnInput")
	}
	if e.resultReady {
		return []Outbound{}, nil
	}
	if len(msg) != mpc.FieldElementSize {
		return nil, fmt.Errorf("sum engine: message length %d ≠ field element size %d", len(msg), mpc.FieldElementSize)
	}
	if !e.isAdmitted(from) {
		return nil, fmt.Errorf("sum engine: message from unknown peer %x", from)
	}

	// Determine round based on protocol state.
	if e.localSum == nil {
		// Still in round 0: collecting peer shares.
		return e.handleRound0(from, msg)
	}
	// In round 1: collecting peer local aggregates.
	return e.handleRound1(from, msg)
}

func (e *SumParticipantEngine) handleRound0(from [48]byte, shareBytes []byte) ([]Outbound, error) {
	if _, exists := e.receivedShares[from]; exists {
		return nil, fmt.Errorf("sum engine: duplicate round-0 share from %x", from)
	}
	payload := make([]byte, mpc.FieldElementSize)
	copy(payload, shareBytes)
	e.receivedShares[from] = payload

	// Check if we have all n−1 shares from peers.
	if len(e.receivedShares) < e.params.ParticipantCount-1 {
		return []Outbound{}, nil
	}

	// Compute local aggregate: selfShare + Σ received shares.
	acc := make([]byte, mpc.FieldElementSize)
	copy(acc, e.selfShare)

	for _, s := range e.receivedShares {
		sum, err := mpc.FieldAdd(acc, s)
		if err != nil {
			return nil, fmt.Errorf("sum engine: round-0 aggregate failed: %w", err)
		}
		acc = sum
	}
	e.localSum = acc

	// Broadcast local aggregate (round 1).
	var broadcastTo [48]byte // all-zero = broadcast
	return []Outbound{{
		To:      broadcastTo,
		Round:   1,
		Payload: e.localSum,
	}}, nil
}

func (e *SumParticipantEngine) handleRound1(from [48]byte, localSumBytes []byte) ([]Outbound, error) {
	if _, exists := e.receivedSums[from]; exists {
		return nil, fmt.Errorf("sum engine: duplicate round-1 aggregate from %x", from)
	}
	payload := make([]byte, mpc.FieldElementSize)
	copy(payload, localSumBytes)
	e.receivedSums[from] = payload

	// Check if we have all n−1 peer aggregates.
	if len(e.receivedSums) < e.params.ParticipantCount-1 {
		return []Outbound{}, nil
	}

	// Final result: our local aggregate + Σ peer local aggregates.
	acc := make([]byte, mpc.FieldElementSize)
	copy(acc, e.localSum)

	for _, ls := range e.receivedSums {
		sum, err := mpc.FieldAdd(acc, ls)
		if err != nil {
			return nil, fmt.Errorf("sum engine: round-1 aggregate failed: %w", err)
		}
		acc = sum
	}

	// For average: multiply by modular inverse of n.
	if e.isAverage {
		n := e.params.ParticipantCount
		nBytes, err := mpc.EncodeFieldElementInt64(int64(n))
		if err != nil {
			return nil, fmt.Errorf("sum engine: encoding n failed: %w", err)
		}
		nInv, err := mpc.FieldInv(nBytes)
		if err != nil {
			return nil, fmt.Errorf("sum engine: inverting n failed: %w", err)
		}
		acc, err = mpc.FieldMul(acc, nInv)
		if err != nil {
			return nil, fmt.Errorf("sum engine: division by n failed: %w", err)
		}
	}

	fn := mpc.MPCFunctionSum
	if e.isAverage {
		fn = mpc.MPCFunctionAverage
	}

	var fe MPCFieldElement
	copy(fe[:], acc)
	e.result = MPCResult{Function: fn, Value: fe}
	e.resultReady = true

	return []Outbound{}, nil
}

// Result implements ParticipantEngine.
func (e *SumParticipantEngine) Result() (MPCResult, bool) {
	if !e.resultReady {
		return MPCResult{}, false
	}
	return e.result, true
}

// Reset implements ParticipantEngine.
func (e *SumParticipantEngine) Reset() {
	*e = SumParticipantEngine{isAverage: e.isAverage}
}

// isAdmitted returns true if pid is in the session participant list.
func (e *SumParticipantEngine) isAdmitted(pid [48]byte) bool {
	for _, p := range e.params.Participants {
		if p == pid {
			return true
		}
	}
	return false
}
