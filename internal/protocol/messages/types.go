// Package messages provides protocol message types and serialization
// for TSIG, including credential requests, pseudonym submissions,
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

	// MessageTypeKeyShareResponse is sent by the coordinator with a signer's FROST key share.
	MessageTypeKeyShareResponse
	// MessageTypeFROSTRound1Start signals signers to begin FROST Round 1.
	MessageTypeFROSTRound1Start
	// MessageTypeFROSTCommitment carries a signer's Round 1 nonce commitment (D_i, E_i).
	MessageTypeFROSTCommitment
	// MessageTypeFROSTCommitmentList is the full sorted commitment list from the coordinator.
	MessageTypeFROSTCommitmentList
	// MessageTypeFROSTPartialSig carries a signer's Round 2 partial signature z_i.
	MessageTypeFROSTPartialSig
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
	UserID     []byte
	Attributes []byte
	// KeyShareIndex is the intended FROST signer index (1…n) when policy binding is used.
	// Zero means no explicit index (legacy / issuer default).
	KeyShareIndex uint32 `json:"key_share_index,omitempty"`
	// SigningGroupID binds the credential to a threshold signing group (with KeyShareIndex).
	// Zero means no group binding (legacy).
	SigningGroupID [32]byte `json:"signing_group_id,omitempty"`
	// ExpiryTime is the requested Unix timestamp for credential expiry.
	// Zero means the issuer should use its own policy-determined default.
	ExpiryTime int64 `json:"expiry_time,omitempty"`
}

// CredentialResponse represents the response to credential request
type CredentialResponse struct {
	Credential        []byte // Encrypted credential
	Success           bool
	Error             string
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
}

// PseudonymSubmission represents a participant's pseudonym and ZK proof submission
type PseudonymSubmission struct {
	Pseudonym      *bls12381.G1
	PseudonymBytes [48]byte
	SessionID      []byte
	Attributes     []byte
	ExpiryTime     int64
	ZKProof        []byte // Serialized ZKProof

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

}

// ResultDistribution represents the MPC computation result
type ResultDistribution struct {
	SessionID []byte
	Result    []byte
	Success   bool
	Error     string

	// VerificationHash is the SHA-256 hash of Result for integrity checking.
	VerificationHash []byte

	// ParticipantCount is the number of participants admitted to the session
	// (those whose ZK proof bundles were verified and accepted).
	ParticipantCount int

	// SigningThreshold is the value t used in FROST: the number of key shares
	// that participated in threshold signing.  For the current artifact this
	// equals MinParticipants (t-of-t signing); it may be less than
	// ParticipantCount when more participants were admitted than the minimum.
	SigningThreshold int

	MPCFunction string
}

// ResultQuery represents a request to retrieve the latest signing result
// The pseudonym is required to authorize access to the session result.
type ResultQuery struct {
	SessionID         []byte
	PseudonymBytes    [48]byte
}

// KeyShareResponse carries a signer's FROST key share after admission.
// Sent by the coordinator once threshold participants are admitted.
type KeyShareResponse struct {
	SessionID      []byte
	Index          uint16   // signer's index in the t-of-n group
	SecretShare    []byte   // serialized scalar s_i — KEEP PRIVATE
	GroupPublicKey []byte   // serialized group PK (public)
	VSSCommitments [][]byte // VSS commitments C_j = a_j·G (public)
	MessageToSign  []byte   // the message all signers will sign
	// SigningGroupID is the 32-byte policy group ID agreed by all t admitted signers.
	// Signers MUST verify this matches their credential's SigningGroupID field before
	// proceeding with Round 1. Zero value means no policy prefix was bound (legacy).
	SigningGroupID []byte
}

// FROSTRound1Start signals signers to begin Round 1 (generate nonce + send commitment).
type FROSTRound1Start struct {
	SessionID     []byte
	MessageToSign []byte
}

// FROSTCommitment is sent by a signer to submit their Round 1 nonce commitment.
type FROSTCommitment struct {
	SessionID []byte
	Index     uint16
	Hiding    []byte // D_i = d_i·G, serialized
	Binding   []byte // E_i = e_i·G, serialized
	// PseudonymBytes identifies the submitting participant (48-byte BLS12-381 G1 point).
	// Required by the coordinator to authenticate that the participant submitting index i
	// was assigned that index at key distribution. Not included in FROSTCommitmentList
	// broadcasts (stripped server-side).
	PseudonymBytes []byte
}

// FROSTCommitmentList is sent by the coordinator once all t commitments are collected.
type FROSTCommitmentList struct {
	SessionID   []byte
	Commitments []FROSTCommitment // full list, sorted by Index (RFC 9591 §4.3)
}

// FROSTPartialSig is sent by a signer to submit their Round 2 partial signature.
type FROSTPartialSig struct {
	SessionID []byte
	Index     uint16
	ZI        []byte // z_i scalar, serialized
	// PseudonymBytes identifies the submitting participant (48-byte BLS12-381 G1 point).
	// Required by the coordinator to authenticate that the participant submitting index i
	// was assigned that index at key distribution.
	PseudonymBytes []byte
}

// ErrorMessage represents an error message
type ErrorMessage struct {
	Code    int
	Message string
	Details string
}
