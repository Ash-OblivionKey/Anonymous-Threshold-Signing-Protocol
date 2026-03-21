// Package protocol provides a compatibility facade that re-exports protocol
// subpackages (messages, transport, coordinator) so existing tests and callers
// that import "umpc/internal/protocol" continue to work.
package protocol

// Compatibility facade that re-exports the protocol subpackages (messages, transport, coordinator)
// so existing tests and callers that import "umpc/internal/protocol" continue to work.

import (
	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol/coordinator"
	"umpc/internal/protocol/messages"
	"umpc/internal/protocol/transport"
)

// --- Message layer (delegates to messages package) ---

type Message = messages.Message
type MessageType = messages.MessageType

const (
	MessageTypeCredentialRequest   = messages.MessageTypeCredentialRequest
	MessageTypeCredentialResponse  = messages.MessageTypeCredentialResponse
	MessageTypeSessionAnnouncement = messages.MessageTypeSessionAnnouncement
	MessageTypePseudonymSubmission = messages.MessageTypePseudonymSubmission
	MessageTypeAdmissionResponse   = messages.MessageTypeAdmissionResponse
	MessageTypeInputSubmission     = messages.MessageTypeInputSubmission
	MessageTypeResultDistribution  = messages.MessageTypeResultDistribution
	MessageTypeExecuteMPC          = messages.MessageTypeExecuteMPC
	MessageTypeError               = messages.MessageTypeError
	MessageTypeResultQuery         = messages.MessageTypeResultQuery
)

type CryptographicMode = messages.CryptographicMode

const (
	CryptographicModeClassical = messages.CryptographicModeClassical
)

type SessionAnnouncement = messages.SessionAnnouncement
type PseudonymSubmission = messages.PseudonymSubmission
type AdmissionResponse = messages.AdmissionResponse
type CredentialRequest = messages.CredentialRequest
type CredentialResponse = messages.CredentialResponse
type InputSubmission = messages.InputSubmission
type ResultDistribution = messages.ResultDistribution
type ResultQuery = messages.ResultQuery
type ErrorMessage = messages.ErrorMessage

func SerializeMessage(msg *Message) ([]byte, error)    { return messages.SerializeMessage(msg) }
func DeserializeMessage(data []byte) (*Message, error) { return messages.DeserializeMessage(data) }
func SerializeSessionAnnouncement(ann *SessionAnnouncement) ([]byte, error) {
	return messages.SerializeSessionAnnouncement(ann)
}
func DeserializeSessionAnnouncement(data []byte) (*SessionAnnouncement, error) {
	return messages.DeserializeSessionAnnouncement(data)
}
func SerializeAdmissionResponse(resp *AdmissionResponse) ([]byte, error) {
	return messages.SerializeAdmissionResponse(resp)
}
func DeserializeAdmissionResponse(data []byte) (*AdmissionResponse, error) {
	return messages.DeserializeAdmissionResponse(data)
}
func SerializePseudonymSubmission(sub *PseudonymSubmission) ([]byte, error) {
	return messages.SerializePseudonymSubmission(sub)
}
func DeserializePseudonymSubmission(data []byte) (*PseudonymSubmission, error) {
	return messages.DeserializePseudonymSubmission(data)
}
func SerializeResultQuery(query *ResultQuery) ([]byte, error) {
	return messages.SerializeResultQuery(query)
}
func DeserializeResultQuery(data []byte) (*ResultQuery, error) {
	return messages.DeserializeResultQuery(data)
}
func SerializeZKProof(proof *zkproof.ZKProof) ([]byte, error) {
	return messages.SerializeZKProof(proof)
}
func DeserializeZKProof(data []byte) (*zkproof.ZKProof, error) {
	return messages.DeserializeZKProof(data)
}
func SerializeSingleProof(proof *zkproof.Proof) ([]byte, error) {
	return messages.SerializeSingleProof(proof)
}

// --- Transport layer (delegates to transport package) ---

type Transport = transport.Transport
type MessageHandler = transport.MessageHandler

func NewTransport() *Transport { return transport.NewTransport() }

// --- Coordinator/flow layer (delegates to coordinator package) ---

type ProtocolFlow = coordinator.ProtocolFlow
type MessageHandlers = coordinator.MessageHandlers
type DistributionStatus = coordinator.DistributionStatus
type DistributionRecord = coordinator.DistributionRecord
type DistributionResult = coordinator.DistributionResult
type RecipientInfo = coordinator.RecipientInfo

const (
	DistributionStatusPending   = coordinator.DistributionStatusPending
	DistributionStatusDelivered = coordinator.DistributionStatusDelivered
	DistributionStatusFailed    = coordinator.DistributionStatusFailed
	DistributionStatusRetrying  = coordinator.DistributionStatusRetrying
)

func NewProtocolFlow(issuerKP *classical.PSKeyPair) *ProtocolFlow {
	return coordinator.NewProtocolFlow(issuerKP)
}
func NewMessageHandlers(flow *ProtocolFlow) *MessageHandlers {
	return coordinator.NewMessageHandlers(flow)
}
func DistributeResult(result *ResultDistribution, session *coordinator.Session) (*DistributionResult, error) {
	return coordinator.DistributeResult(result, session)
}
func GetResultRecipients(session *coordinator.Session) ([]coordinator.RecipientInfo, error) {
	return coordinator.GetResultRecipients(session)
}
func ValidateDistributionResult(distResult *DistributionResult) error {
	return coordinator.ValidateDistributionResult(distResult)
}
func RetryFailedDistributions(result *ResultDistribution, distResult *DistributionResult, maxRetries int) (*DistributionResult, error) {
	return coordinator.RetryFailedDistributions(result, distResult, maxRetries)
}
func GetDistributionErrors(distResult *DistributionResult) []string {
	return coordinator.GetDistributionErrors(distResult)
}
func HasDistributionFailures(distResult *DistributionResult) bool {
	return coordinator.HasDistributionFailures(distResult)
}
