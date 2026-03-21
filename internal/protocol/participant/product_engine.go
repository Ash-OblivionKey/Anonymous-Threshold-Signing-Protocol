package participant

import (
	"errors"
	"fmt"
	"log"

	"umpc/internal/protocol/mpc"
)

// ProductParticipantEngine implements ParticipantEngine for the product function
// (x_0 * x_1 * ... * x_{n-1}) using an n-round additive-sharing relay protocol
// with Beaver triple-based multiplication.
//
// # Protocol (n participants, n-1 Beaver triples per participant)
//
// Round 0 — Input sharing (identical to SumParticipantEngine round 0)
//
//	Each participant i splits x_i into n additive shares and unicasts share j
//	to participant j. After this round, participant j holds [x_i]_j for all i.
//
// Rounds 1 .. n-1 — Multiplication (one per step k = 0..n-2)
//
//	Step k multiplies the running product [x_0*...*x_k]_j by [x_{k+1}]_j.
//	Protocol (standard Beaver multiplication):
//	  1. Participant j computes:
//	       d_j = [running]_j − triple[k].A_j
//	       e_j = [x_{k+1}]_j − triple[k].B_j
//	  2. Broadcasts (d_j ‖ e_j) — 64-byte payload (two field elements).
//	  3. After collecting n−1 peer broadcasts and adding own contribution:
//	       d = Σ d_m   (public)
//	       e = Σ e_m   (public)
//	  4. Updates running product share:
//	       [z]_j = c_j + d·b_j + e·a_j + (if j==0: d·e else 0)
//
// Round n — Final reconstruction
//
//	Each participant broadcasts their final running product share (32 bytes).
//	After collecting all n−1 peer shares: result = Σ [running]_j = x_0*...*x_{n-1}.
//
// # Privacy
//
// The coordinator relay sees 64-byte (d, e) masks in multiplication rounds.
// d and e are differences of shares from uniformly random Beaver triple
// components; they do not reveal individual inputs. See the threat model
// doc (threat-model-mpc.md) for the semi-honest security argument.
//
// # Setup
//
// Before OnInput, call SetTriples with n-1 AdditiveBeaverShares (one per
// multiplication step). These come from a trusted dealer (Phase 0.2 / 1.5).
//
// # Thread safety
//
// Not goroutine-safe. Caller must serialise all method calls.
type ProductParticipantEngine struct {
	sessionID []byte
	selfPID   [48]byte
	params    SessionParams
	selfIndex int

	// Triples: one per multiplication step (n-1 total).
	triples []mpc.AdditiveBeaverShare
	triplesSet bool

	// Round 0: input sharing (identical to sum engine).
	outRound0           []Outbound
	selfInputShare      []byte               // r_{selfIndex, selfIndex}
	receivedInputShares map[[48]byte][]byte  // pid -> [x_pid]_{selfIndex}

	// Current multiplication step (0..n-2).
	step           int
	runningProduct []byte // additive share of x_0 * ... * x_step

	// Per-step: self d, e and received d, e from peers.
	selfD     []byte
	selfE     []byte
	receivedDE map[[48]byte][2][]byte // pid -> {d_j, e_j}

	// Final reconstruction (same as sum engine round 1).
	finalShare     []byte
	receivedFinals map[[48]byte][]byte

	result      MPCResult
	resultReady bool
	initialized bool
	inputSet    bool
}

// NewProductEngine creates a ProductParticipantEngine.
// Call SetTriples before OnInput.
func NewProductEngine() *ProductParticipantEngine {
	return &ProductParticipantEngine{}
}

// SetTriples provides the Beaver triple shares for this participant's n-1
// multiplication steps. Must be called before OnInput.
//
// The caller (or dealer setup code) must ensure len(triples) == n-1 where
// n = SessionParams.ParticipantCount.
func (e *ProductParticipantEngine) SetTriples(triples []mpc.AdditiveBeaverShare) error {
	if !e.initialized {
		return errors.New("product engine: SetTriples called before InitSession")
	}
	if len(triples) != e.params.ParticipantCount-1 {
		return fmt.Errorf("product engine: need %d triples for %d participants, got %d",
			e.params.ParticipantCount-1, e.params.ParticipantCount, len(triples))
	}
	e.triples = triples
	e.triplesSet = true
	return nil
}

// InitSession implements ParticipantEngine.
func (e *ProductParticipantEngine) InitSession(sessionID []byte, selfPID [48]byte, params SessionParams) error {
	if e.initialized {
		return errors.New("product engine: InitSession called on already-initialised engine; call Reset first")
	}
	if params.ParticipantCount < 2 {
		return fmt.Errorf("product engine: ParticipantCount must be ≥ 2, got %d", params.ParticipantCount)
	}
	if len(params.Participants) != params.ParticipantCount {
		return fmt.Errorf("product engine: Participants length %d ≠ ParticipantCount %d",
			len(params.Participants), params.ParticipantCount)
	}
	selfIdx := -1
	for i, pid := range params.Participants {
		if pid == selfPID {
			selfIdx = i
			break
		}
	}
	if selfIdx < 0 {
		return errors.New("product engine: selfPID not found in SessionParams.Participants")
	}
	e.sessionID = sessionID
	e.selfPID = selfPID
	e.params = params
	e.selfIndex = selfIdx
	e.receivedInputShares = make(map[[48]byte][]byte, params.ParticipantCount-1)
	e.receivedDE = make(map[[48]byte][2][]byte)
	e.receivedFinals = make(map[[48]byte][]byte, params.ParticipantCount-1)
	e.initialized = true

	// Phase 1.3 transport encryption is not yet implemented.
	// Outbound payloads (round-0 input shares, round-k d‖e masks, final product
	// shares) are sent in plaintext through the coordinator relay.
	// Do not use with an untrusted relay until transport encryption is added.
	log.Printf("WARNING: ProductParticipantEngine session %x started without transport encryption "+
		"(Phase 1.3 pending). Share payloads are plaintext. Do not use with an untrusted relay.", sessionID)

	return nil
}

// OnInput implements ParticipantEngine.
func (e *ProductParticipantEngine) OnInput(in MPCInput) error {
	if !e.initialized {
		return errors.New("product engine: OnInput called before InitSession")
	}
	if !e.triplesSet {
		return errors.New("product engine: OnInput called before SetTriples")
	}
	if e.inputSet {
		return errors.New("product engine: OnInput called more than once")
	}
	if err := mpc.ValidateInputRange(
		in.Value[:],
		e.params.ParticipantCount,
		e.params.InputRange.MaxAbsValue,
		e.params.Function,
	); err != nil {
		return fmt.Errorf("product engine: %w", err)
	}
	if err := e.buildRound0(in.Value[:]); err != nil {
		return err
	}
	e.inputSet = true
	return nil
}

func (e *ProductParticipantEngine) buildRound0(inputBytes []byte) error {
	n := e.params.ParticipantCount
	shares, err := mpc.SplitAdditiveShares(inputBytes, n)
	if err != nil {
		return fmt.Errorf("product engine: share split failed: %w", err)
	}
	e.selfInputShare = shares[e.selfIndex]
	e.outRound0 = make([]Outbound, 0, n-1)
	for j, pid := range e.params.Participants {
		if j == e.selfIndex {
			continue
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
// After OnInput, returns round-0 unicast share messages.
func (e *ProductParticipantEngine) NextMessages() ([]Outbound, error) {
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
// Expects messages in the following order (determined by engine state):
//   - 32-byte payloads while collecting round-0 input shares.
//   - 64-byte payloads (d ‖ e) during each multiplication round.
//   - 32-byte payloads while collecting final product shares.
func (e *ProductParticipantEngine) HandleMessage(from [48]byte, msg []byte) ([]Outbound, error) {
	if !e.initialized || !e.inputSet {
		return nil, errors.New("product engine: HandleMessage called before OnInput")
	}
	if e.resultReady {
		return []Outbound{}, nil
	}
	if !e.isAdmitted(from) {
		return nil, fmt.Errorf("product engine: message from unknown peer %x", from)
	}

	// State determines expected message type.
	if len(e.receivedInputShares) < e.params.ParticipantCount-1 {
		// Round 0: collecting input shares.
		return e.handleRound0(from, msg)
	}
	if e.finalShare == nil {
		// Multiplication rounds 1..n-1.
		return e.handleMulRound(from, msg)
	}
	// Final round: collecting product shares.
	return e.handleFinalRound(from, msg)
}

func (e *ProductParticipantEngine) handleRound0(from [48]byte, msg []byte) ([]Outbound, error) {
	if len(msg) != mpc.FieldElementSize {
		return nil, fmt.Errorf("product engine: round-0 payload must be %d bytes, got %d",
			mpc.FieldElementSize, len(msg))
	}
	if _, exists := e.receivedInputShares[from]; exists {
		return nil, fmt.Errorf("product engine: duplicate round-0 share from %x", from)
	}
	share := make([]byte, mpc.FieldElementSize)
	copy(share, msg)
	e.receivedInputShares[from] = share

	if len(e.receivedInputShares) < e.params.ParticipantCount-1 {
		return []Outbound{}, nil
	}

	// All input shares collected — start multiplication step 0.
	// Initial running product = [x_0]_self (additive share of participant 0's input).
	e.runningProduct = e.inputShareOf(0)
	e.step = 0

	if e.params.ParticipantCount == 1 {
		// Degenerate case: product of one input is the input itself.
		e.finalShare = e.runningProduct
		var broadcastTo [48]byte
		return []Outbound{{To: broadcastTo, Round: e.params.ParticipantCount, Payload: e.finalShare}}, nil
	}

	return e.prepareMulStep()
}

// prepareMulStep prepares the broadcast for multiplication step e.step.
// Computes self's d and e, returns the outbound broadcast message.
func (e *ProductParticipantEngine) prepareMulStep() ([]Outbound, error) {
	triple := e.triples[e.step]
	nextInput := e.inputShareOf(e.step + 1)

	// d_self = running − triple.A
	d, err := mpc.FieldSub(e.runningProduct, triple.A[:])
	if err != nil {
		return nil, fmt.Errorf("product engine: computing d_self: %w", err)
	}
	// e_self = [x_{step+1}]_self − triple.B
	ev, err := mpc.FieldSub(nextInput, triple.B[:])
	if err != nil {
		return nil, fmt.Errorf("product engine: computing e_self: %w", err)
	}

	e.selfD = d
	e.selfE = ev

	// Payload: d ‖ e (64 bytes).
	payload := make([]byte, 2*mpc.FieldElementSize)
	copy(payload[:mpc.FieldElementSize], d)
	copy(payload[mpc.FieldElementSize:], ev)

	var broadcastTo [48]byte // broadcast
	return []Outbound{{
		To:      broadcastTo,
		Round:   e.step + 1, // rounds 1..n-1
		Payload: payload,
	}}, nil
}

func (e *ProductParticipantEngine) handleMulRound(from [48]byte, msg []byte) ([]Outbound, error) {
	if len(msg) != 2*mpc.FieldElementSize {
		return nil, fmt.Errorf("product engine: mult round payload must be %d bytes, got %d",
			2*mpc.FieldElementSize, len(msg))
	}
	if _, exists := e.receivedDE[from]; exists {
		return nil, fmt.Errorf("product engine: duplicate d+e from %x in step %d", from, e.step)
	}
	dj := make([]byte, mpc.FieldElementSize)
	ej := make([]byte, mpc.FieldElementSize)
	copy(dj, msg[:mpc.FieldElementSize])
	copy(ej, msg[mpc.FieldElementSize:])
	e.receivedDE[from] = [2][]byte{dj, ej}

	if len(e.receivedDE) < e.params.ParticipantCount-1 {
		return []Outbound{}, nil
	}

	// All n-1 peers' d+e received. Accumulate d and e (include own contribution).
	d := make([]byte, mpc.FieldElementSize)
	copy(d, e.selfD)
	ev := make([]byte, mpc.FieldElementSize)
	copy(ev, e.selfE)

	for _, de := range e.receivedDE {
		var err error
		d, err = mpc.FieldAdd(d, de[0])
		if err != nil {
			return nil, fmt.Errorf("product engine: accumulating d: %w", err)
		}
		ev, err = mpc.FieldAdd(ev, de[1])
		if err != nil {
			return nil, fmt.Errorf("product engine: accumulating e: %w", err)
		}
	}

	// Compute new running product share: [z]_j = c_j + d·b_j + e·a_j + (if j==0: d·e)
	triple := e.triples[e.step]

	db, err := mpc.FieldMul(d, triple.B[:])
	if err != nil {
		return nil, err
	}
	ea, err := mpc.FieldMul(ev, triple.A[:])
	if err != nil {
		return nil, err
	}
	z, err := mpc.FieldAdd(triple.C[:], db)
	if err != nil {
		return nil, err
	}
	z, err = mpc.FieldAdd(z, ea)
	if err != nil {
		return nil, err
	}
	if e.selfIndex == 0 {
		de, err := mpc.FieldMul(d, ev)
		if err != nil {
			return nil, err
		}
		z, err = mpc.FieldAdd(z, de)
		if err != nil {
			return nil, err
		}
	}
	e.runningProduct = z

	// Advance to next step.
	e.step++
	e.receivedDE = make(map[[48]byte][2][]byte)
	e.selfD = nil
	e.selfE = nil

	if e.step < e.params.ParticipantCount-1 {
		// More multiplications needed.
		return e.prepareMulStep()
	}

	// All multiplications done — broadcast final product share.
	e.finalShare = e.runningProduct
	var broadcastTo [48]byte
	return []Outbound{{
		To:      broadcastTo,
		Round:   e.params.ParticipantCount,
		Payload: e.finalShare,
	}}, nil
}

func (e *ProductParticipantEngine) handleFinalRound(from [48]byte, msg []byte) ([]Outbound, error) {
	if len(msg) != mpc.FieldElementSize {
		return nil, fmt.Errorf("product engine: final round payload must be %d bytes, got %d",
			mpc.FieldElementSize, len(msg))
	}
	if _, exists := e.receivedFinals[from]; exists {
		return nil, fmt.Errorf("product engine: duplicate final share from %x", from)
	}
	share := make([]byte, mpc.FieldElementSize)
	copy(share, msg)
	e.receivedFinals[from] = share

	if len(e.receivedFinals) < e.params.ParticipantCount-1 {
		return []Outbound{}, nil
	}

	// Sum all final shares (own + n-1 peer shares) = final product.
	acc := make([]byte, mpc.FieldElementSize)
	copy(acc, e.finalShare)

	for _, s := range e.receivedFinals {
		var err error
		acc, err = mpc.FieldAdd(acc, s)
		if err != nil {
			return nil, fmt.Errorf("product engine: final accumulation: %w", err)
		}
	}

	var fe MPCFieldElement
	copy(fe[:], acc)
	e.result = MPCResult{Function: mpc.MPCFunctionProduct, Value: fe}
	e.resultReady = true
	return []Outbound{}, nil
}

// Result implements ParticipantEngine.
func (e *ProductParticipantEngine) Result() (MPCResult, bool) {
	return e.result, e.resultReady
}

// Reset implements ParticipantEngine.
func (e *ProductParticipantEngine) Reset() {
	*e = ProductParticipantEngine{}
}

// inputShareOf returns this participant's additive share of participant idx's input.
func (e *ProductParticipantEngine) inputShareOf(idx int) []byte {
	pid := e.params.Participants[idx]
	if idx == e.selfIndex {
		return e.selfInputShare
	}
	return e.receivedInputShares[pid]
}

func (e *ProductParticipantEngine) isAdmitted(pid [48]byte) bool {
	for _, p := range e.params.Participants {
		if p == pid {
			return true
		}
	}
	return false
}
