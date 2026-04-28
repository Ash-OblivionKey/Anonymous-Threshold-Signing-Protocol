package coordinator

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"tsig/internal/protocol/messages"
	"tsig/internal/protocol/transport"
)

// ============================================================================
// DISTRIBUTION LOGIC
// ============================================================================

// DistributeResult distributes a signing result to all participants in a session
// Enhanced with verification, delivery tracking, and error handling
func DistributeResult(result *messages.ResultDistribution, session *Session) (*DistributionResult, error) {
	if result == nil {
		return nil, errors.New("result cannot be nil")
	}

	if session == nil {
		return nil, errors.New("session cannot be nil")
	}

	// Verify session ID matches
	if err := verifySessionIDMatch(result.SessionID, session.SessionID); err != nil {
		return nil, fmt.Errorf("session ID verification failed: %w", err)
	}

	// Verify result is successful
	if !result.Success {
		return nil, fmt.Errorf("cannot distribute failed result: %s", result.Error)
	}

	// Verify result is not empty
	if len(result.Result) == 0 {
		return nil, errors.New("cannot distribute empty result")
	}

	// Verify session has minimum participants
	participantCount := session.GetParticipantCount()
	if participantCount < session.MinParticipants {
		return nil, fmt.Errorf("session does not have minimum participants: have %d, need %d",
			participantCount, session.MinParticipants)
	}

	// SigningThreshold is the size of the coalition that produced the signature (t).
	// It must equal session.MinParticipants regardless of how many participants were
	// admitted in total (ParticipantCount may be > MinParticipants when admission
	// allows more participants than the minimum required for signing).
	if result.SigningThreshold != session.MinParticipants {
		return nil, fmt.Errorf("signing threshold mismatch: result has %d, session threshold is %d",
			result.SigningThreshold, session.MinParticipants)
	}

	// Verify result authenticity
	if err := verifyResultAuthenticity(result); err != nil {
		return nil, fmt.Errorf("result authenticity verification failed: %w", err)
	}

	// Get recipients
	recipients, err := GetResultRecipients(session)
	if err != nil {
		return nil, fmt.Errorf("failed to get recipients: %w", err)
	}

	if len(recipients) == 0 {
		return nil, errors.New("no recipients to distribute result to")
	}

	// Create distribution records
	records := make([]DistributionRecord, len(recipients))
	for i, recipient := range recipients {
		records[i] = DistributionRecord{
			PseudonymBytes: recipient.PseudonymBytes,
			CallbackURL:    recipient.CallbackURL,
			Status:         DistributionStatusPending,
			Attempts:       0,
			LastAttempt:    time.Time{},
		}
	}

	// Distribute result to each participant
	deliveredCount := 0
	failedCount := 0
	pendingCount := len(recipients)

	for i := range records {
		err := distributeToParticipant(result, &records[i])
		if err != nil {
			records[i].Status = DistributionStatusFailed
			records[i].Error = err.Error()
			failedCount++
			pendingCount--
		} else {
			records[i].Status = DistributionStatusDelivered
			deliveredCount++
			pendingCount--
		}
		records[i].Attempts++
		records[i].LastAttempt = time.Now()
	}

	// Create distribution result
	distResult := &DistributionResult{
		SessionID:        result.SessionID,
		TotalRecipients:  len(recipients),
		DeliveredCount:   deliveredCount,
		FailedCount:      failedCount,
		PendingCount:     pendingCount,
		Records:          records,
		DistributionTime: time.Now(),
	}

	// If all distributions failed, return error
	if failedCount == len(recipients) {
		return distResult, fmt.Errorf("failed to distribute result to any participant (%d failures)", failedCount)
	}

	// If some distributions failed, log warning but don't fail overall
	if failedCount > 0 {
		log.Printf("WARNING: Failed to distribute result to %d out of %d participants", failedCount, len(recipients))
	}

	return distResult, nil
}

// verifySessionIDMatch verifies that two session IDs match using sessionIDEqual.
func verifySessionIDMatch(resultSessionID, sessionSessionID []byte) error {
	if !sessionIDEqual(resultSessionID, sessionSessionID) {
		return errors.New("session ID mismatch")
	}
	return nil
}

// verifyResultAuthenticity checks optional integrity data on distributed results.
func verifyResultAuthenticity(result *messages.ResultDistribution) error {
	if len(result.VerificationHash) == 0 {
		return nil
	}
	if len(result.VerificationHash) != 32 {
		return errors.New("verification hash must be 32 bytes when set")
	}
	sum := sha256.Sum256(result.Result)
	if subtle.ConstantTimeCompare(sum[:], result.VerificationHash) != 1 {
		return errors.New("verification hash does not match result payload")
	}
	return nil
}

// distributeToParticipant distributes result to a single participant.
// If the participant registered a CallbackURL, the result is pushed to that
// endpoint via the transport layer. Otherwise delivery is poll-based: the
// result is available through HandleResultQuery (stored in session.LastResult
// after distributed FROST completes in FinalizeDistributedFROSTSigning).
func distributeToParticipant(result *messages.ResultDistribution, record *DistributionRecord) error {
	if record.PseudonymBytes == [48]byte{} {
		return errors.New("invalid pseudonym bytes")
	}
	if len(result.Result) == 0 {
		return errors.New("result is empty")
	}
	if len(result.Result) > 1024*1024 {
		return fmt.Errorf("result too large: %d bytes (max 1MB)", len(result.Result))
	}

	// Push delivery: use the participant's registered callback URL.
	if record.CallbackURL != "" {
		return pushResultToParticipant(result, record.CallbackURL)
	}

	// Poll-based delivery: result is already stored in session.LastResult.
	// The participant retrieves it by calling HandleResultQuery.
	return nil
}

// pushResultToParticipant sends result to participant via callback URL.
// TLS configuration is picked up from the TSIG_TLS_* environment variables so
// the outgoing connection uses the same trust roots as the coordinator's server.
// In environments without those variables set the transport falls back to plain
// HTTP (research / lab mode only).
func pushResultToParticipant(result *messages.ResultDistribution, callbackURL string) error {
	if callbackURL == "" {
		return errors.New("callback URL is empty")
	}

	// Serialize result distribution
	resultData, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("failed to serialize result: %w", err)
	}

	// Create message
	msg := &messages.Message{
		Type:      messages.MessageTypeResultDistribution,
		SessionID: result.SessionID,
		Payload:   resultData,
		Timestamp: time.Now().UnixNano(),
	}

	// Build a transport that inherits TLS settings from the environment
	// (TSIG_TLS_CA_FILE, TSIG_TLS_INSECURE_SKIP_VERIFY) so that the outgoing
	// connection trusts the same roots as the coordinator's listener.
	// Only apply the TLS config when at least one relevant env var is set;
	// without them the transport falls back to plain HTTP (research / lab mode)
	// so that http:// callback URLs in tests continue to work.
	t := transport.NewTransport()
	caFile, insecureSkipVerify := transport.ClientTLSOptionsFromEnv()
	if caFile != "" || insecureSkipVerify {
		if err := t.ConfigureClientTLS(caFile, insecureSkipVerify); err != nil {
			return fmt.Errorf("failed to configure TLS for result push: %w", err)
		}
	}

	_, err = t.SendMessage(callbackURL, msg)
	if err != nil {
		return fmt.Errorf("failed to send result to callback URL: %w", err)
	}

	return nil
}

// RecipientInfo contains recipient pseudonym information for result distribution
type RecipientInfo struct {
	PseudonymBytes [48]byte
	// CallbackURL is copied from Participant.CallbackURL; may be empty.
	CallbackURL string
}

// GetResultRecipients returns the list of participants who should receive the result
func GetResultRecipients(session *Session) ([]RecipientInfo, error) {
	if session == nil {
		return nil, errors.New("session cannot be nil")
	}

	session.ParticipantMutex.RLock()
	defer session.ParticipantMutex.RUnlock()

	recipients := make([]RecipientInfo, 0, len(session.Participants))
	for pidBytesStr, p := range session.Participants {
		pidBytes := []byte(pidBytesStr)
		if len(pidBytes) != 48 {
			continue
		}
		recipient := RecipientInfo{
			CallbackURL: p.CallbackURL,
		}
		copy(recipient.PseudonymBytes[:], pidBytes)
		recipients = append(recipients, recipient)
	}

	return recipients, nil
}

// RetryFailedDistributions retries distribution to participants who previously failed
// maxRetries specifies maximum number of retry attempts
func RetryFailedDistributions(
	result *messages.ResultDistribution,
	distResult *DistributionResult,
	maxRetries int,
) (*DistributionResult, error) {
	if result == nil {
		return nil, errors.New("result cannot be nil")
	}

	if distResult == nil {
		return nil, errors.New("distribution result cannot be nil")
	}

	if maxRetries < 1 {
		return nil, errors.New("max retries must be at least 1")
	}

	// Find failed distributions
	failedRecords := make([]*DistributionRecord, 0)
	for i := range distResult.Records {
		if distResult.Records[i].Status == DistributionStatusFailed {
			failedRecords = append(failedRecords, &distResult.Records[i])
		}
	}

	if len(failedRecords) == 0 {
		return distResult, nil // No failures to retry
	}

	// Retry failed distributions
	retriedCount := 0
	for _, record := range failedRecords {
		if record.Attempts >= maxRetries {
			continue // Already exceeded max retries
		}

		record.Status = DistributionStatusRetrying
		err := distributeToParticipant(result, record)
		record.Attempts++
		record.LastAttempt = time.Now()

		if err != nil {
			record.Status = DistributionStatusFailed
			record.Error = err.Error()
		} else {
			record.Status = DistributionStatusDelivered
			record.Error = ""
			retriedCount++
			distResult.DeliveredCount++
			distResult.FailedCount--
		}
	}

	// Update distribution result
	distResult.DistributionTime = time.Now()

	return distResult, nil
}

// ValidateDistributionResult validates a distribution result
func ValidateDistributionResult(distResult *DistributionResult) error {
	if distResult == nil {
		return errors.New("distribution result cannot be nil")
	}

	if len(distResult.SessionID) == 0 {
		return errors.New("session ID cannot be empty")
	}

	if distResult.TotalRecipients < 1 {
		return errors.New("total recipients must be at least 1")
	}

	if distResult.DeliveredCount+distResult.FailedCount+distResult.PendingCount != distResult.TotalRecipients {
		return fmt.Errorf("distribution counts don't match: delivered=%d, failed=%d, pending=%d, total=%d",
			distResult.DeliveredCount, distResult.FailedCount, distResult.PendingCount, distResult.TotalRecipients)
	}

	if len(distResult.Records) != distResult.TotalRecipients {
		return fmt.Errorf("record count mismatch: expected %d, got %d",
			distResult.TotalRecipients, len(distResult.Records))
	}

	return nil
}

// GetDistributionErrors returns all errors from failed distributions
func GetDistributionErrors(distResult *DistributionResult) []string {
	if distResult == nil {
		return nil
	}

	errors := make([]string, 0)
	for _, record := range distResult.Records {
		if record.Status == DistributionStatusFailed && record.Error != "" {
			pseudonymStr := fmt.Sprintf("%x", record.PseudonymBytes)
			errors = append(errors, fmt.Sprintf("Pseudonym %s: %s", pseudonymStr, record.Error))
		}
	}

	return errors
}

// HasDistributionFailures checks if there are any distribution failures
func HasDistributionFailures(distResult *DistributionResult) bool {
	if distResult == nil {
		return false
	}
	return distResult.FailedCount > 0
}

