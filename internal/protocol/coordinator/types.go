// Package coordinator provides the coordinator logic for managing MPC sessions,
// participant admission, and protocol flow orchestration.
// The coordinator verifies ZK proofs, manages sessions, and executes MPC computations.
package coordinator

import (
	"sync"
	"time"

	"github.com/cloudflare/circl/ecc/bls12381"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/protocol/messages"
	"tsig/internal/protocol/transport"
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

	// LastResult stores the last signing result (if any)
	LastResult *messages.ResultDistribution

	// ResultMutex protects LastResult
	ResultMutex sync.RWMutex

	// --- FROST distributed signing state ---

	// FROSTGroupPK is the group public key from TrustedDealerKeyGen (public).
	FROSTGroupPK []byte

	// FROSTKeyShares maps pseudonym key → serialized key share for that signer.
	// Set after TrustedDealerKeyGen; cleared as shares are handed out.
	FROSTKeyShares map[string][]byte

	// FROSTMessageToSign is the message being signed this round (= SessionID unless overridden).
	FROSTMessageToSign []byte

	// FROSTCommitments maps signer index → received Round 1 commitment.
	FROSTCommitments map[uint16]*messages.FROSTCommitment

	// FROSTCommitmentListReady is the sorted full commitment list once Round 1 completes (for GET /frost/commitment-list).
	FROSTCommitmentListReady *messages.FROSTCommitmentList

	// FROSTPartialSigs maps signer index → received Round 2 partial signature.
	FROSTPartialSigs map[uint16]*messages.FROSTPartialSig

	// FROSTSigningGroupID is the SigningGroupID agreed by all t admitted signers at keygen.
	// Set by PrepareFROSTKeys from participant credentials; included in KeyShareResponse
	// so each signer can verify their credential's SigningGroupID matches the group.
	// Zero value means no policy prefix was present (legacy credentials).
	FROSTSigningGroupID [32]byte

	// FROSTMu protects all FROST round state above.
	FROSTMu sync.Mutex

	// RelayQueues stores pending MPC relay messages per recipient pseudonym key (string(48 bytes)).
	RelayQueues map[string][]messages.MPCRelayMessage
	// RelayMu protects RelayQueues.
	RelayMu sync.Mutex
}

// SessionStatus represents the state of a session
type SessionStatus int

const (
	SessionStatusOpen      SessionStatus = iota // Accepting participants
	SessionStatusReady                          // Ready to start (min participants reached)
	// Value 2 is intentionally skipped (blank) to preserve the numeric values
	// of all subsequent constants. The FROST flow transitions directly from
	// Ready → FROSTKeyDist; there is no "running" intermediate state.
	_                                           // reserved (value 2; never set by coordinator)
	SessionStatusFROSTKeyDist                   // distributing FROST key shares to signers
	SessionStatusFROSTRound1                    // collecting Round 1 commitments
	SessionStatusFROSTRound2                    // collecting Round 2 partial signatures
	SessionStatusCompleted                      // signing finished (aggregate done or legacy complete)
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

	// SigningGroupID is extracted from the credential's policy prefix at admission time.
	// Used by PrepareFROSTKeys to verify all t signers belong to the same signing group.
	// Zero value means the credential carried no policy prefix (legacy credential).
	SigningGroupID [32]byte

	// KeyShareIndex is the policy-bound FROST signer index from the credential (DecodePolicyAttrs).
	// Zero means legacy / no explicit index; non-zero must match coordinator-assigned order in PrepareFROSTKeys.
	KeyShareIndex uint32

	// AssignedFROSTIndex is the coordinator-assigned FROST signer index (1…t) set by
	// PrepareFROSTKeys. It is used to authenticate Round 1 and Round 2 submissions:
	// a commitment or partial signature at index i must come from the participant whose
	// AssignedFROSTIndex is i. Zero means keys have not been distributed yet.
	AssignedFROSTIndex uint16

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

// ProtocolFlow represents the end-to-end protocol flow (admission + FROST signing).
//
// # Single-session limitation
//
// ProtocolFlow holds exactly one active session via the Coordinator pointer.
// Calling InitializeSessionWithDeadline while a session is still active returns
// an error — the coordinator is not multi-session capable.
//
// This is an intentional constraint for the research prototype: supporting
// concurrent sessions would require a session registry (map[sessionID]*Session)
// with appropriate locking, which is deferred.  Operators who need concurrent
// signing ceremonies must run separate coordinator instances.
type ProtocolFlow struct {
	Coordinator *Session

	// Issuer verification keys (Path-B preferred). Accepted types:
	//   *classical.PSKeyPair2Public, *classical.PSKeyPair2, *classical.PSKeyPair (legacy)
	IssuerKeyPair interface{}

	// Revocation list used for admission checks (optional)
	RevocationList *credential.RevocationList
}

// ============================================================================
// MESSAGE HANDLER TYPES
// ============================================================================

// MessageHandlers contains all message handlers for the protocol
type MessageHandlers struct {
	Flow   *ProtocolFlow
	Issuer *IssuerService
}

// IssuerService represents the credential issuer service
type IssuerService struct {
	// Classical issuer key pair (PS-BLS12-381)
	ClassicalKeyPair *classical.PSKeyPair

	// Revocation list for tracking revoked credentials
	RevocationList *credential.RevocationList
}

// NewIssuerService creates a new issuer service instance with an empty revocation list.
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
	PseudonymBytes [48]byte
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
	SessionID      []byte
	ShareIndex     int
	ShareValue     []byte
	PseudonymBytes [48]byte
	TotalShares    int
}

// ResultDistribution represents signing result distribution (from messages package)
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
	Pseudonym      interface{} // *classical.G1
	PseudonymBytes [48]byte
	SessionID      []byte
	Attributes     []byte
	ExpiryTime     int64
	ZKProof        []byte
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
