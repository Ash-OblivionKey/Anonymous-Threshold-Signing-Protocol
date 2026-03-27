package messages

// MPCRelayMessage is the wire envelope for relay messages forwarded between
// participants by the coordinator. The coordinator inspects only the routing
// header (SessionID, From, To, Round) and forwards Payload verbatim.
type MPCRelayMessage struct {
	// Version is the wire protocol version.
	Version uint8 `json:"v"`

	// SessionID identifies the session this message belongs to.
	SessionID []byte `json:"sid"`

	// From is the 48-byte compressed G1 pseudonym of the sending participant.
	From [48]byte `json:"from"`

	// To is the 48-byte compressed G1 pseudonym of the intended recipient.
	// An all-zero value means broadcast to all admitted participants in this
	// session (excluding the sender).
	To [48]byte `json:"to"`

	// Round is the protocol round index.
	Round int `json:"round"`

	// Payload is the message body forwarded verbatim.
	Payload []byte `json:"payload"`
}

// MPCRelayPollRequest asks the coordinator for pending relay messages
// addressed to the given participant in the given session.
type MPCRelayPollRequest struct {
	// SessionID identifies the session to poll.
	SessionID []byte `json:"sid"`

	// PseudonymBytes is the polling participant's 48-byte pseudonym.
	// The coordinator validates that this pseudonym is admitted before
	// returning queued messages.
	PseudonymBytes [48]byte `json:"pid"`
}

// MPCRelayPollResponse returns zero or more pending relay messages.
// Messages are removed from the queue on delivery (at-most-once delivery;
// callers must handle potential message loss at the network layer).
type MPCRelayPollResponse struct {
	// Messages contains the relay messages pending for the polling participant.
	// Empty slice (not nil) when no messages are queued.
	Messages []MPCRelayMessage `json:"messages"`

	// Aborted is true if the session has been aborted by the coordinator.
	// When true, AbortReason and AbortRound are set.
	Aborted bool `json:"aborted,omitempty"`

	// AbortRound is the round at which the abort was triggered.
	AbortRound int `json:"abort_round,omitempty"`

	// AbortReason is a human-readable explanation for the abort (logging only).
	AbortReason string `json:"abort_reason,omitempty"`

	// AbortMissing lists pseudonyms of participants who failed to complete the
	// aborted round (may be empty for policy-driven aborts).
	AbortMissing [][48]byte `json:"abort_missing,omitempty"`
}

// SessionReadyNotification is broadcast by the coordinator to all admitted
// participants once the session is ready to begin.
type SessionReadyNotification struct {
	// Version is the wire protocol version for this session.
	Version uint8 `json:"v"`

	// SessionID identifies the session.
	SessionID []byte `json:"sid"`

	// Participants is the complete list of admitted participant pseudonyms
	// (48-byte compressed G1 points), in stable coordinator-assigned order.
	Participants [][48]byte `json:"participants"`

	// Function is the signing function identifier.
	Function string `json:"function"`
}
