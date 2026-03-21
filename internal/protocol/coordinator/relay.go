package coordinator

import (
	"fmt"
	"sync"
	"time"

	"umpc/internal/protocol/messages"
)

// RelayRouter is the coordinator-side relay component for Phase 2 MPC sessions.
//
// Responsibilities:
//   - Maintain per-session message queues (one queue per admitted participant).
//   - Validate that the sender is admitted before enqueuing.
//   - Fan out broadcast messages to all admitted participants (excluding the sender).
//   - Signal session abort to all queues when a round deadline is exceeded.
//
// The coordinator does NOT decode, accumulate, or perform arithmetic on relay
// payloads. It is a pure message router.
//
// Thread safety: all exported methods are safe for concurrent use.
type RelayRouter struct {
	mu       sync.Mutex
	sessions map[string]*relaySession
}

type relaySession struct {
	// admitted maps 48-byte pseudonym keys to true for O(1) membership checks.
	admitted map[[48]byte]bool

	// orderedPIDs preserves the coordinator-assigned participant order for
	// fan-out operations and session-ready notifications.
	orderedPIDs [][48]byte

	// queues holds pending relay messages per recipient pseudonym.
	queues map[[48]byte][]messages.MPCRelayMessage

	// abort state (immutable once set)
	aborted     bool
	abortRound  int
	abortReason string
	abortMissing[][48]byte

	// roundDeadline is the per-round timeout configured at session registration.
	roundDeadline time.Duration

	// currentRound tracks the highest round index seen so far.
	currentRound int

	// abortTimer is the active round deadline timer (nil if no deadline).
	abortTimer *time.Timer

	// abortOnce ensures Abort is called at most once per session.
	abortOnce sync.Once
}

// NewRelayRouter creates an empty RelayRouter ready to accept sessions.
func NewRelayRouter() *RelayRouter {
	return &RelayRouter{
		sessions: make(map[string]*relaySession),
	}
}

// RegisterSession registers a new MPC session and initialises per-participant
// message queues. Must be called before any Forward or Poll calls for the session.
//
// roundDeadline is the per-round timeout; zero means no enforced deadline.
func (r *RelayRouter) RegisterSession(sessionID []byte, participants [][48]byte, roundDeadline time.Duration) {
	key := string(sessionID)
	r.mu.Lock()
	defer r.mu.Unlock()

	sess := &relaySession{
		admitted:      make(map[[48]byte]bool, len(participants)),
		orderedPIDs:   make([][48]byte, len(participants)),
		queues:        make(map[[48]byte][]messages.MPCRelayMessage, len(participants)),
		roundDeadline: roundDeadline,
	}
	for i, pid := range participants {
		sess.admitted[pid] = true
		sess.orderedPIDs[i] = pid
		sess.queues[pid] = nil
	}
	r.sessions[key] = sess
}

// Forward validates and enqueues a relay message for delivery.
//
// Broadcast rules: if msg.To is all-zero, the message is enqueued in every
// admitted participant's queue except the sender's own queue.
//
// Returns an error if the session is unknown, the sender is not admitted, or
// the session has been aborted.
func (r *RelayRouter) Forward(msg messages.MPCRelayMessage) error {
	key := string(msg.SessionID)
	r.mu.Lock()
	defer r.mu.Unlock()

	sess, ok := r.sessions[key]
	if !ok {
		return fmt.Errorf("relay: unknown session %x", msg.SessionID)
	}
	if sess.aborted {
		return fmt.Errorf("relay: session %x is aborted", msg.SessionID)
	}
	if !sess.admitted[msg.From] {
		return fmt.Errorf("relay: sender %x not admitted for session %x", msg.From, msg.SessionID)
	}

	// Advance round tracking and reset the deadline timer if this is a new round.
	if msg.Round > sess.currentRound {
		sess.currentRound = msg.Round
		if sess.abortTimer != nil {
			sess.abortTimer.Stop()
		}
		if sess.roundDeadline > 0 {
			// Copy session ID so the timer closure does not capture a
			// slice reference that the caller may reuse after Forward returns.
			sidCopy := make([]byte, len(msg.SessionID))
			copy(sidCopy, msg.SessionID)
			round := msg.Round
			sess.abortTimer = time.AfterFunc(sess.roundDeadline, func() {
				r.Abort(sidCopy, round, "round deadline exceeded", nil)
			})
		}
	}

	var zero [48]byte
	broadcast := msg.To == zero

	if broadcast {
		// Fan out to all admitted participants except the sender.
		for _, pid := range sess.orderedPIDs {
			if pid == msg.From {
				continue
			}
			sess.queues[pid] = append(sess.queues[pid], msg)
		}
	} else {
		// Unicast: validate recipient is admitted.
		if !sess.admitted[msg.To] {
			return fmt.Errorf("relay: recipient %x not admitted for session %x", msg.To, msg.SessionID)
		}
		sess.queues[msg.To] = append(sess.queues[msg.To], msg)
	}
	return nil
}

// Poll drains and returns all pending relay messages for the given participant.
//
// Returns a poll response that includes the abort state if the session has been
// aborted. Messages are removed from the queue on return (at-most-once delivery).
//
// Returns an error if the session is unknown or the pseudonym is not admitted.
func (r *RelayRouter) Poll(sessionID []byte, pid [48]byte) (messages.MPCRelayPollResponse, error) {
	key := string(sessionID)
	r.mu.Lock()
	defer r.mu.Unlock()

	sess, ok := r.sessions[key]
	if !ok {
		return messages.MPCRelayPollResponse{}, fmt.Errorf("relay: unknown session %x", sessionID)
	}
	if !sess.admitted[pid] {
		return messages.MPCRelayPollResponse{}, fmt.Errorf("relay: pseudonym %x not admitted for session %x", pid, sessionID)
	}

	resp := messages.MPCRelayPollResponse{}

	if sess.aborted {
		resp.Aborted = true
		resp.AbortRound = sess.abortRound
		resp.AbortReason = sess.abortReason
		resp.AbortMissing = sess.abortMissing
	}

	// Drain the queue.
	pending := sess.queues[pid]
	if len(pending) > 0 {
		resp.Messages = pending
		sess.queues[pid] = nil
	} else {
		resp.Messages = []messages.MPCRelayMessage{}
	}

	return resp, nil
}

// Abort marks the session as aborted and records the abort parameters.
// All subsequent Poll calls for any participant in the session will include
// the abort signal. Calling Abort more than once on the same session is a no-op.
func (r *RelayRouter) Abort(sessionID []byte, round int, reason string, missing [][48]byte) {
	key := string(sessionID)
	r.mu.Lock()
	sess, ok := r.sessions[key]
	r.mu.Unlock()
	if !ok {
		return
	}

	sess.abortOnce.Do(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		sess.aborted = true
		sess.abortRound = round
		sess.abortReason = reason
		sess.abortMissing = missing
		if sess.abortTimer != nil {
			sess.abortTimer.Stop()
		}
	})
}

// IsAborted returns true if the session has been aborted.
func (r *RelayRouter) IsAborted(sessionID []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess, ok := r.sessions[string(sessionID)]
	return ok && sess.aborted
}

// GetParticipants returns the ordered participant list for a session.
// Returns nil if the session is unknown.
func (r *RelayRouter) GetParticipants(sessionID []byte) [][48]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess, ok := r.sessions[string(sessionID)]
	if !ok {
		return nil
	}
	out := make([][48]byte, len(sess.orderedPIDs))
	copy(out, sess.orderedPIDs)
	return out
}
