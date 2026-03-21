package participant

// ParticipantEngine is the participant-side interface for all MPC protocols
// defined in Phases 2 and 3 of docs/mpc-coordinator-privacy-roadmap.md.
//
// The coordinator NEVER implements this interface. The coordinator acts as a
// blind relay: it forwards Outbound messages between participants and signals
// session lifecycle events (ready, abort). All cryptographic operations are
// performed by the participant engine running on the participant's own host.
//
// # Lifecycle
//
//  1. [ParticipantEngine.InitSession] — called once per session before any other method.
//  2. [ParticipantEngine.OnInput] — called once to register the local secret input.
//  3. [ParticipantEngine.NextMessages] — called after OnInput to obtain initial
//     outbound messages (e.g. share distribution in round 0).
//  4. [ParticipantEngine.HandleMessage] — called for each inbound relay message;
//     returns zero or more Outbound messages for the next step.
//  5. [ParticipantEngine.Result] — polled after HandleMessage; returns ok=true
//     only after the engine reaches a well-defined terminal state (final round
//     message processed). Callers must not poll in a tight loop.
//  6. [ParticipantEngine.Reset] — called to clear session state. The engine is
//     reusable after Reset (go back to step 1).
//
// # Contract invariants
//
//   - InitSession is called exactly once before any other method.
//   - OnInput is called exactly once per session.
//   - Result returns (_, false) until the last round message has been processed.
//   - Reset clears all session state; calling other methods after Reset without
//     a new InitSession call is undefined behaviour.
//
// # Thread safety
//
// Implementations are NOT required to be goroutine-safe. The caller is
// responsible for serialising all method calls on a single engine instance.
type ParticipantEngine interface {
	// InitSession initialises this engine for a new MPC session.
	//
	// sessionID is the coordinator-assigned session identifier; it must match
	// the value in all subsequent protocol messages for this session.
	// selfPID is the participant's own session pseudonym (48-byte compressed G1
	// point), used to tag outbound messages and ignore loopback relays.
	// params carries the agreed-upon session parameters (function, participant
	// count, input range, round deadline, wire version).
	InitSession(sessionID []byte, selfPID [48]byte, params SessionParams) error

	// OnInput registers the participant's local secret input for this session.
	// Must be called after InitSession and before the first MPC round.
	// Calling OnInput more than once per session is an error.
	OnInput(in MPCInput) error

	// HandleMessage delivers an inbound relay message from participant `from`
	// to this engine and advances the protocol state machine.
	//
	// from is the sender's session pseudonym.
	// msg is the (transport-decrypted) payload forwarded by the coordinator.
	//
	// Returns the set of Outbound messages the engine wants to send next, or
	// an empty slice if no immediate reply is needed. Returns an error if the
	// message is malformed, out-of-order, or the engine is not in a state
	// where it expects messages.
	HandleMessage(from [48]byte, msg []byte) ([]Outbound, error)

	// NextMessages returns any proactive Outbound messages the engine wants to
	// send in the current protocol state without waiting for an inbound trigger.
	// Typically called once after OnInput to kick off round 0.
	//
	// Returns an empty slice (not nil) when there are no pending messages.
	NextMessages() ([]Outbound, error)

	// Result returns the final computation result once the engine has reached
	// its terminal state (all required round messages processed).
	//
	// ok is false if the result is not yet available. Callers must not treat
	// ok=true before the last round completes; doing so is undefined behaviour.
	// Callers must not poll Result in a tight loop — check only after each
	// HandleMessage call returns.
	Result() (MPCResult, bool)

	// Reset clears all session state. The engine may be reused for a new
	// session after Reset by calling InitSession again.
	Reset()
}
