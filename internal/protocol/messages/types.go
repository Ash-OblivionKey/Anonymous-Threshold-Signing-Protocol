// Package messages provides protocol message types and serialization
// for the UMPC protocol, including credential requests, pseudonym submissions,
// input submissions, and result distributions.
package messages

import (
	"github.com/cloudflare/circl/ecc/bls12381"
)

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

// MessageType represents the type of protocol message
type MessageType int

const (
	MessageTypeCredentialRequest MessageType = iota
	MessageTypeCredentialResponse
	MessageTypeSessionAnnouncement
	MessageTypePseudonymSubmission
	MessageTypeAdmissionResponse
	MessageTypeInputSubmission
	MessageTypeResultDistribution
	MessageTypeExecuteMPC
	MessageTypeError
	MessageTypeResultQuery

	// MessageTypeInputSubmissionResponse is the coordinator's acknowledgement
	// of a participant input share submission.
	MessageTypeInputSubmissionResponse

	// MessageTypeRelayForward is sent by a participant to relay a payload to
	// one or more other participants via the coordinator.
	MessageTypeRelayForward

	// MessageTypeRelayPoll is sent by a participant to retrieve pending relay
	// messages from the coordinator's per-session queue.
	MessageTypeRelayPoll

	// MessageTypeSessionReady is sent by the coordinator to all admitted
	// participants once the session is ready to begin (Phase 1.5 step 4).
	// The payload carries the admitted participant list and session parameters.
	MessageTypeSessionReady
)

// CryptographicMode represents the cryptographic mode (classical or post-quantum)
type CryptographicMode int

const (
	// CryptographicModeClassical uses classical cryptography (BLS12-381, PS signatures)
	CryptographicModeClassical CryptographicMode = iota
)

// Message represents a generic protocol message
type Message struct {
	Type      MessageType
	SessionID []byte
	Payload   []byte
	Timestamp int64
}

// CredentialRequest represents a request for credential issuance
type CredentialRequest struct {
	UserID            []byte
	Attributes        []byte
	CryptographicMode CryptographicMode
}

// CredentialResponse represents the response to credential request
type CredentialResponse struct {
	Credential        []byte // Encrypted credential
	Success           bool
	Error             string
	CryptographicMode CryptographicMode
}

// SessionAnnouncement represents a session announcement from coordinator
type SessionAnnouncement struct {
	SessionID       []byte
	MPCFunction     string
	MinParticipants int
	MaxParticipants int
	Deadline        int64 // Unix timestamp
	// RequiredAttributes encodes admission requirements (optional)
	RequiredAttributes []byte
	CryptographicMode CryptographicMode
}

// PseudonymSubmission represents a participant's pseudonym and ZK proof submission
type PseudonymSubmission struct {
	Pseudonym      *bls12381.G1
	PseudonymBytes [48]byte
	SessionID      []byte
	Attributes     []byte
	ExpiryTime     int64
	ZKProof        []byte // Serialized ZKProof

	CryptographicMode CryptographicMode
}

// AdmissionResponse represents the coordinator's response to pseudonym submission
type AdmissionResponse struct {
	Accepted            bool
	Reason              string
	SessionStatus       int
	CurrentParticipants int
}

// InputSubmission represents a participant's input share submission
type InputSubmission struct {
	PseudonymBytes [48]byte
	SessionID      []byte
	ShareIndex     int
	ShareValue     []byte
	ShareMAC       []byte
	// TotalShares is the total number of shares generated for the input (usually = participant count)
	// If zero, the coordinator will fall back to the current participant count.
	TotalShares int

	CryptographicMode CryptographicMode
}

// ResultDistribution represents the MPC computation result
type ResultDistribution struct {
	SessionID []byte
	Result    []byte
	Success   bool
	Error     string

	// Verification contains result verification data (optional)
	VerificationHash []byte // SHA-256 hash of result for verification

	// Metadata contains additional information about the computation
	ParticipantCount int
	MPCFunction      string
}

// ResultQuery represents a request to retrieve the latest MPC result
// The pseudonym is required to authorize access to the session result.
type ResultQuery struct {
	SessionID         []byte
	PseudonymBytes    [48]byte
	CryptographicMode CryptographicMode
}

// ErrorMessage represents an error message
type ErrorMessage struct {
	Code    int
	Message string
	Details string
}
