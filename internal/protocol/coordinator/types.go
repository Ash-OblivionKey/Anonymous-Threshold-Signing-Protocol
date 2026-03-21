// Package coordinator provides the coordinator logic for managing MPC sessions,
// participant admission, and protocol flow orchestration.
// The coordinator verifies ZK proofs, manages sessions, and executes MPC computations.
package coordinator

import (
	"sync"
	"time"

	"github.com/cloudflare/circl/ecc/bls12381"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/protocol/messages"
	"umpc/internal/protocol/mpc"
	"umpc/internal/protocol/transport"
)

// ============================================================================
// SESSION TYPES
// ============================================================================

// Session represents an MPC session managed by the coordinator
type Session struct {
	// SessionID is the unique identifier for this session
	SessionID []byte

	// Status indicates the current state of the session
	Status SessionStatus

	// MinParticipants is the minimum number of participants required
	MinParticipants int

	// MaxParticipants is the maximum number of participants allowed
	MaxParticipants int

	// Participants is the set of admitted pseudonyms for this session
	Participants map[string]*Participant

	// ParticipantMutex protects the Participants map
	ParticipantMutex sync.RWMutex

	// CreatedAt is when the session was created
	CreatedAt time.Time

	// StartedAt is when the session started (when min participants reached)
	StartedAt *time.Time

	// Deadline is the Unix timestamp when the session expires (0 means no deadline)
	Deadline int64

	// MPCFunction is a description of the MPC function to compute (optional)
	MPCFunction string

	// PublicParams contains public parameters needed for verification
	PublicParams interface{}

	// RequiredAttributes encodes session admission requirements (optional)
	RequiredAttributes []byte

	// RevocationList holds revoked credential tags (optional, empty means no revocations)
	RevocationList *credential.RevocationList

	// LastResult stores the last computed MPC result (if any)
	LastResult *messages.ResultDistribution

	// ResultMutex protects LastResult
	ResultMutex sync.RWMutex
}

// SessionStatus represents the state of a session
type SessionStatus int

const (
	SessionStatusOpen      SessionStatus = iota // Accepting participants
	SessionStatusReady                          // Ready to start (min participants reached)
	SessionStatusRunning                        // MPC computation in progress
	SessionStatusCompleted                      // MPC computation completed
	SessionStatusCancelled                      // Session cancelled
)

// Participant represents an admitted participant in a session
type Participant struct {
	// Pseudonym is the participant's pseudonym for this session
	Pseudonym *bls12381.G1

	// PseudonymBytes is the serialized pseudonym (for duplicate detection)
	PseudonymBytes [48]byte

	// AdmittedAt is when the participant was admitted
	AdmittedAt time.Time

	// ZKProof is the ZK proof submitted by the participant
	ZKProof interface{} // Will be zkproof.ZKProof

	// Verified indicates whether the ZK proof was verified
	Verified bool

	// CallbackURL is an optional URL where results should be sent (for push-based delivery)
	// If empty, participant must poll for results
	CallbackURL string
}

// ============================================================================
// ADMISSION TYPES
// ============================================================================

// AdmissionRequest represents a request to join a session
type AdmissionRequest struct {
	// Pseudonym is the participant's pseudonym
	Pseudonym *bls12381.G1

	// PseudonymBytes is the serialized pseudonym
	PseudonymBytes [48]byte

	// SessionID is the session identifier
	SessionID []byte

	// Attributes and expiry presented by the participant (bound in credential signature)
	Attributes []byte
	ExpiryTime int64

	// ZKProof is the complete ZK proof bundle
	ZKProof interface{} // Will be zkproof.ZKProof
}

// AdmissionResponse represents the coordinator's response to an admission request
type AdmissionResponse struct {
	// Accepted indicates whether the participant was admitted
	Accepted bool

	// Reason provides explanation if not accepted
	Reason string

	// SessionStatus provides current session status
	SessionStatus SessionStatus

	// CurrentParticipants is the current number of participants
	CurrentParticipants int
}

// ============================================================================
// PROTOCOL FLOW TYPES
// ============================================================================

// ProtocolFlow represents the end-to-end protocol flow
type ProtocolFlow struct {
	// Coordinator state
	Coordinator *Session

	// MPC engine (can be nil if not initialized)
	MPCEngine mpc.MPCEngine

	// Issuer key pair (for ZK proof verification; only public keys needed on coordinator)
	IssuerKeyPair *classical.PSKeyPair

	// Cryptographic mode for this flow
	CryptographicMode messages.CryptographicMode

	// Revocation list used for admission checks (optional)
	RevocationList *credential.RevocationList

	// ExecutionMutex prevents concurrent automatic MPC executions
	ExecutionMutex sync.Mutex
	// ExecutingMPC tracks if MPC is currently being executed (prevents duplicate executions)
	ExecutingMPC bool

	// ExecutionError stores the last error from automatic MPC execution (if any)
	// Protected by ExecutionMutex
	ExecutionError error
	// ExecutionErrorTime records when the execution error occurred
	ExecutionErrorTime time.Time

	// MACKey is the per-session MAC key used for authenticated shares (optional).
	MACKey []byte
}

// ============================================================================
// MESSAGE HANDLER TYPES
// ============================================================================

// MessageHandlers contains all message handlers for the protocol
type MessageHandlers struct {
	// Protocol flow instance
	Flow *ProtocolFlow

	// Issuer (for credential requests)
	Issuer *IssuerService

	// RelayRouter handles Phase 2+ relay message routing between participants.
	RelayRouter *RelayRouter
}

// IssuerService represents the credential issuer service
type IssuerService struct {
	// Classical issuer key pair (PS-BLS12-381)
	ClassicalKeyPair *classical.PSKeyPair

	// Revocation list for tracking revoked credentials
	RevocationList *credential.RevocationList
}

// NewIssuerService creates a new issuer service instance with an empty revocation list.
// The issuer service can be configured with classical and/or post-quantum key pairs
// for credential issuance.
func NewIssuerService() *IssuerService {
	return &IssuerService{
		RevocationList: credential.NewRevocationList(),
	}
}

// SetClassicalKeyPair sets the classical issuer key pair (PS-BLS12-381) for credential issuance.
// This enables the issuer to issue classical credentials using Pointcheval-Sanders signatures.
func (is *IssuerService) SetClassicalKeyPair(keyPair *classical.PSKeyPair) {
	is.ClassicalKeyPair = keyPair
}

// HasClassicalKeyPair returns whether a classical issuer key pair is configured.
func (is *IssuerService) HasClassicalKeyPair() bool {
	return is.ClassicalKeyPair != nil
}

// ============================================================================
// DISTRIBUTION TYPES
// ============================================================================

// DistributionStatus tracks the status of result distribution to a participant
type DistributionStatus int

const (
	DistributionStatusPending DistributionStatus = iota
	DistributionStatusDelivered
	DistributionStatusFailed
	DistributionStatusRetrying
)

// DistributionRecord tracks result distribution to a single participant
type DistributionRecord struct {
	PseudonymBytes    [48]byte
	CryptographicMode messages.CryptographicMode
	// CallbackURL is the participant's push-delivery endpoint (may be empty).
	// When empty, the result is available via polling (HandleResultQuery).
	CallbackURL string
	Status      DistributionStatus
	Attempts    int
	LastAttempt time.Time
	Error       string
}

// DistributionResult contains the overall distribution status
type DistributionResult struct {
	SessionID        []byte
	TotalRecipients  int
	DeliveredCount   int
	FailedCount      int
	PendingCount     int
	Records          []DistributionRecord
	DistributionTime time.Time
}

// ============================================================================
// ADDITIONAL TYPES (from handlers.go and flow.go)
// ============================================================================

// CredentialRequest represents a request for a credential
type CredentialRequest struct {
	UserID    []byte
	SessionID []byte
}

// ErrorMessage represents an error message response
type ErrorMessage struct {
	Code    int
	Message string
	Details string
}

// Message represents a protocol message (from transport layer)
type Message struct {
	Type      interface{} // messages.MessageType
	SessionID []byte
	Payload   []byte
	Timestamp int64
}

// InputSubmission represents an input submission (from messages package)
type InputSubmission struct {
	SessionID         []byte
	ShareIndex        int
	ShareValue        []byte
	PseudonymBytes    [48]byte
	TotalShares       int
	CryptographicMode interface{} // messages.CryptographicMode
}

// ResultDistribution represents MPC result distribution (from messages package)
type ResultDistribution struct {
	SessionID        []byte
	Result           []byte
	Success          bool
	Error            string
	ParticipantCount int
	MPCFunction      string
	VerificationHash []byte
}

// PseudonymSubmission represents a pseudonym submission (from messages package)
type PseudonymSubmission struct {
	Pseudonym         interface{} // *classical.G1
	PseudonymBytes    [48]byte
	SessionID         []byte
	Attributes        []byte
	ExpiryTime        int64
	ZKProof           []byte
	CryptographicMode interface{} // messages.CryptographicMode
}

// SessionAnnouncement represents a session announcement (from messages package)
type SessionAnnouncement struct {
	SessionID          []byte
	MinParticipants    int
	MaxParticipants    int
	MPCFunction        string
	RequiredAttributes []byte
}

// Transport represents the transport layer (re-exported for coordinator handlers)
type Transport = transport.Transport
