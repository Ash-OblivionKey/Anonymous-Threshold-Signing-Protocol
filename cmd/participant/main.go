package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol/messages"
	"umpc/internal/protocol/mpc"
	"umpc/internal/protocol/transport"
)

var (
	coordinatorURL     = flag.String("coordinator", "http://localhost:8080", "Coordinator service URL")
	credentialFile     = flag.String("credential", "credential.json", "Path to credential file")
	sessionID          = flag.String("session", "", "Session ID to join")
	inputValue         = flag.String("input", "", "Input value for MPC (hex encoded; canonical field element(s) or raw bytes)")
	command            = flag.String("command", "join", "Command: join, submit-input, get-result, generate-credential")
	masterPassword     = flag.String("password", "", "Master password for credential encryption (optional)")
	userID             = flag.String("user-id", "", "User ID for credential generation")
	issuerPKFile       = flag.String("issuer-pk", "", "Path to issuer public key file")
	outputFile         = flag.String("output", "", "Output file for results")
	participantCount   = flag.Int("participants", 2, "Number of participants in session (default: 2, should query coordinator in production)")
	revocationListFile = flag.String("revocation-list", "", "Path to revocation list file (optional)")
	verbose            = flag.Bool("verbose", false, "Verbose output")
	tlsCAFile          = flag.String("tls-ca", "", "PEM CA file to verify coordinator TLS (optional; or env "+transport.EnvTLSCAFile+")")
	tlsInsecure        = flag.Bool("tls-insecure", false, "Skip TLS certificate verification (development only; or env "+transport.EnvTLSInsecureSkipVerify+"=1)")
)

func main() {
	flag.Parse()

	if *verbose {
		log.SetFlags(log.LstdFlags | log.Lshortfile)
	} else {
		log.SetOutput(io.Discard)
	}

	switch *command {
	case "join":
		if err := joinSession(); err != nil {
			fmt.Fprintf(os.Stderr, "Error joining session: %v\n", err)
			os.Exit(1)
		}
	case "submit-input":
		if err := submitInput(); err != nil {
			fmt.Fprintf(os.Stderr, "Error submitting input: %v\n", err)
			os.Exit(1)
		}
	case "get-result":
		if err := getResult(); err != nil {
			fmt.Fprintf(os.Stderr, "Error getting result: %v\n", err)
			os.Exit(1)
		}
	case "generate-credential":
		if err := generateCredential(); err != nil {
			fmt.Fprintf(os.Stderr, "Error generating credential: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", *command)
		fmt.Fprintf(os.Stderr, "Available commands: join, submit-input, get-result, generate-credential\n")
		os.Exit(1)
	}
}

// configureParticipantTransport sets TLS client options when using https:// coordinator
// or when -tls-ca / -tls-insecure / UMPC_TLS_* env vars are set.
func configureParticipantTransport(t *transport.Transport) error {
	ca, insecureEnv := transport.ClientTLSOptionsFromEnv()
	if *tlsCAFile != "" {
		ca = *tlsCAFile
	}
	insecure := *tlsInsecure || insecureEnv
	if ca != "" || insecure {
		return t.ConfigureClientTLS(ca, insecure)
	}
	return nil
}

// joinSession joins an MPC session by submitting pseudonym and ZK proof
func joinSession() error {
	if *sessionID == "" {
		return fmt.Errorf("session ID is required (use -session flag)")
	}

	// Load credential
	cred, err := loadCredential(*credentialFile)
	if err != nil {
		return fmt.Errorf("failed to load credential: %w", err)
	}

	var revocationList *credential.RevocationList
	if *revocationListFile != "" {
		revocationList, err = loadRevocationList(*revocationListFile)
		if err != nil {
			return fmt.Errorf("failed to load revocation list: %w", err)
		}
	}

	// Debug: Check secret key uniqueness
	if *verbose {
		fmt.Printf("DEBUG: SecretKey (first 8 bytes): %x\n", cred.SecretKey[:8])
		fmt.Printf("DEBUG: CredentialID (first 8 bytes): %x\n", cred.CredentialID[:8])
	}

	sessionIDBytes := []byte(*sessionID)

	// Derive pseudonym
	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionIDBytes)
	if err != nil {
		return fmt.Errorf("failed to derive pseudonym: %w", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		return fmt.Errorf("failed to serialize pseudonym: %w", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	// Debug: Check pseudonym bytes
	if *verbose {
		fmt.Printf("DEBUG: Pseudonym bytes (first 8): %x\n", pidBytes[:8])
		fmt.Printf("DEBUG: Pseudonym bytes (full): %x\n", pidBytes)
	}

	// Generate ZK proofs (all three: cred, deriv, unique)
	credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionIDBytes)
	if err != nil {
		return fmt.Errorf("failed to generate credential proof: %w", err)
	}

	derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionIDBytes)
	if err != nil {
		return fmt.Errorf("failed to generate derivation proof: %w", err)
	}

	uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionIDBytes)
	if err != nil {
		return fmt.Errorf("failed to generate uniqueness proof: %w", err)
	}

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, revocationList)
	if err != nil {
		return fmt.Errorf("failed to generate non-revocation proof: %w", err)
	}

	// Combine all proofs into ZKProof bundle
	zkProof := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
		NonRevProof: nonRevProof,
	}

	zkProofBytes, err := messages.SerializeZKProof(zkProof)
	if err != nil {
		return fmt.Errorf("failed to serialize ZK proof: %w", err)
	}

	// Create submission
	submission := &messages.PseudonymSubmission{
		Pseudonym:         derivData.Pseudonym,
		PseudonymBytes:    pidBytes,
		SessionID:         sessionIDBytes,
		Attributes:        cred.Attributes,
		ExpiryTime:        cred.ExpiryTime,
		ZKProof:           zkProofBytes,
		CryptographicMode: messages.CryptographicModeClassical,
	}

	// Serialize and send
	subData, err := messages.SerializePseudonymSubmission(submission)
	if err != nil {
		return fmt.Errorf("failed to serialize submission: %w", err)
	}

	transport := transport.NewTransport()
	transport.SetBaseURL(*coordinatorURL)
	if err := configureParticipantTransport(transport); err != nil {
		return fmt.Errorf("TLS client: %w", err)
	}

	subMsg := &messages.Message{
		Type:      messages.MessageTypePseudonymSubmission,
		SessionID: sessionIDBytes,
		Payload:   subData,
		Timestamp: time.Now().UnixNano(),
	}

	responseMsg, err := transport.SendMessage(fmt.Sprintf("%s/message", *coordinatorURL), subMsg)
	if err != nil {
		return fmt.Errorf("failed to send submission: %w", err)
	}

	if responseMsg == nil {
		return fmt.Errorf("no response from coordinator")
	}

	// Parse admission response
	if responseMsg.Type == messages.MessageTypeAdmissionResponse {
		var admissionResp messages.AdmissionResponse
		if err := json.Unmarshal(responseMsg.Payload, &admissionResp); err != nil {
			return fmt.Errorf("failed to parse admission response: %w", err)
		}

		if admissionResp.Accepted {
			fmt.Printf("Successfully joined session: %s\n", *sessionID)
			fmt.Printf("   Current participants: %d\n", admissionResp.CurrentParticipants)
			fmt.Printf("   Pseudonym: %x...\n", pidBytes[:16])
		} else {
			return fmt.Errorf("admission rejected: %s", admissionResp.Reason)
		}
	} else if responseMsg.Type == messages.MessageTypeError {
		var errorMsg messages.ErrorMessage
		if err := json.Unmarshal(responseMsg.Payload, &errorMsg); err == nil {
			return fmt.Errorf("coordinator error: %s (code: %d)", errorMsg.Message, errorMsg.Code)
		}
		return fmt.Errorf("coordinator returned error message")
	}

	return nil
}

// submitInput submits MPC input to the coordinator
func submitInput() error {
	if *sessionID == "" {
		return fmt.Errorf("session ID is required (use -session flag)")
	}

	if *inputValue == "" {
		return fmt.Errorf("input value is required (use -input flag)")
	}

	// Load credential
	cred, err := loadCredential(*credentialFile)
	if err != nil {
		return fmt.Errorf("failed to load credential: %w", err)
	}

	sessionIDBytes := []byte(*sessionID)

	// Derive pseudonym
	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionIDBytes)
	if err != nil {
		return fmt.Errorf("failed to derive pseudonym: %w", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		return fmt.Errorf("failed to serialize pseudonym: %w", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	// Parse input value (hex encoded)
	inputBytes, err := parseHexInput(*inputValue)
	if err != nil {
		return fmt.Errorf("failed to parse input: %w", err)
	}

	normalizedInput := inputBytes
	if len(inputBytes)%mpc.FieldElementSize != 0 {
		normalizedInput, err = mpc.EncodeFieldElementsFromBytes(inputBytes)
		if err != nil {
			return fmt.Errorf("failed to encode input bytes: %w", err)
		}
	} else if err := mpc.ValidateInput(inputBytes, 0, 0); err != nil {
		normalizedInput, err = mpc.EncodeFieldElementsFromBytes(inputBytes)
		if err != nil {
			return fmt.Errorf("failed to encode input bytes: %w", err)
		}
	}

	// Validate input
	if err := mpc.ValidateInput(normalizedInput, 0, 0); err != nil {
		return fmt.Errorf("input validation failed: %w", err)
	}

	// Get participant count from flag (default: 2)
	// NOTE: In production, this should query the coordinator for the actual current participant count
	// The coordinator will validate that all required shares are received regardless of this value
	// This is a fallback for cases where the participant count is known or can be estimated
	if *participantCount < 2 {
		return fmt.Errorf("participant count must be at least 2, got %d", *participantCount)
	}

	// Prepare MPC input
	mpcInput, err := mpc.PrepareMPCInput(normalizedInput, derivData.Pseudonym, pidBytes, sessionIDBytes, *participantCount)
	if err != nil {
		return fmt.Errorf("failed to prepare MPC input: %w", err)
	}

	// Submit all shares
	transport := transport.NewTransport()
	transport.SetBaseURL(*coordinatorURL)
	if err := configureParticipantTransport(transport); err != nil {
		return fmt.Errorf("TLS client: %w", err)
	}

	for _, share := range mpcInput.Shares {
		inputShare, err := mpc.TagShareWithPseudonym(share, derivData.Pseudonym, pidBytes, sessionIDBytes)
		if err != nil {
			return fmt.Errorf("failed to tag share: %w", err)
		}

		inputSubmission := &messages.InputSubmission{
			PseudonymBytes:    pidBytes,
			SessionID:         sessionIDBytes,
			ShareIndex:        inputShare.ShareIndex,
			ShareValue:        inputShare.ShareValue,
			ShareMAC:          inputShare.ShareMAC,
			CryptographicMode: messages.CryptographicModeClassical,
		}

		inputData, err := json.Marshal(inputSubmission)
		if err != nil {
			return fmt.Errorf("failed to serialize input: %w", err)
		}

		inputMsg := &messages.Message{
			Type:      messages.MessageTypeInputSubmission,
			SessionID: sessionIDBytes,
			Payload:   inputData,
			Timestamp: time.Now().UnixNano(),
		}

		_, err = transport.SendMessage(fmt.Sprintf("%s/message", *coordinatorURL), inputMsg)
		if err != nil {
			return fmt.Errorf("failed to send input share: %w", err)
		}

		time.Sleep(50 * time.Millisecond) // Small delay between shares
	}

	fmt.Printf("Successfully submitted input for session: %s\n", *sessionID)
	fmt.Printf("   Input: %x\n", inputBytes)
	fmt.Printf("   Shares submitted: %d\n", len(mpcInput.Shares))

	return nil
}

// getResult retrieves the latest MPC result from the coordinator via ResultQuery.
// Results are also distributed automatically after execution; this command allows re-fetching.
func getResult() error {
	if *sessionID == "" {
		return fmt.Errorf("session ID is required (use -session flag)")
	}

	cred, err := loadCredential(*credentialFile)
	if err != nil {
		return fmt.Errorf("failed to load credential: %w", err)
	}

	sessionIDBytes := []byte(*sessionID)
	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionIDBytes)
	if err != nil {
		return fmt.Errorf("failed to derive pseudonym: %w", err)
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		return fmt.Errorf("failed to serialize pseudonym: %w", err)
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	query := &messages.ResultQuery{
		SessionID:         sessionIDBytes,
		PseudonymBytes:    pidBytes,
		CryptographicMode: messages.CryptographicModeClassical,
	}

	queryData, err := messages.SerializeResultQuery(query)
	if err != nil {
		return fmt.Errorf("failed to serialize result query: %w", err)
	}

	queryMsg := &messages.Message{
		Type:      messages.MessageTypeResultQuery,
		SessionID: sessionIDBytes,
		Payload:   queryData,
		Timestamp: time.Now().UnixNano(),
	}

	transport := transport.NewTransport()
	transport.SetBaseURL(*coordinatorURL)
	if err := configureParticipantTransport(transport); err != nil {
		return fmt.Errorf("TLS client: %w", err)
	}

	resp, err := transport.SendMessage(fmt.Sprintf("%s/message", *coordinatorURL), queryMsg)
	if err != nil {
		return fmt.Errorf("failed to send result query: %w", err)
	}

	switch resp.Type {
	case messages.MessageTypeError:
		var errMsg messages.ErrorMessage
		if err := json.Unmarshal(resp.Payload, &errMsg); err != nil {
			return fmt.Errorf("result query failed (unparseable error): %s", string(resp.Payload))
		}
		return fmt.Errorf("result query failed: %s", errMsg.Message)
	case messages.MessageTypeResultDistribution:
		var result messages.ResultDistribution
		if err := json.Unmarshal(resp.Payload, &result); err != nil {
			return fmt.Errorf("failed to parse result distribution: %w", err)
		}
		if !result.Success {
			return fmt.Errorf("result not available: %s", result.Error)
		}

		if len(result.VerificationHash) == 32 {
			var verification mpc.ResultVerification
			copy(verification.ResultHash[:], result.VerificationHash)
			verification.ParticipantCount = result.ParticipantCount
			verification.SessionID = result.SessionID
			if result.MPCFunction != "" {
				if fn, err := mpc.ValidateMPCFunction(result.MPCFunction); err == nil {
					verification.MPCFunction = fn
				}
			}
			if err := mpc.VerifyResult(result.Result, &verification); err != nil {
				return fmt.Errorf("result verification failed: %w", err)
			}
		}

		if *outputFile != "" {
			if err := os.WriteFile(*outputFile, []byte(fmt.Sprintf("%x", result.Result)), 0o644); err != nil {
				return fmt.Errorf("failed to write result to file: %w", err)
			}
			fmt.Printf("Result saved to %s\n", *outputFile)
		} else {
			fmt.Printf("Result (%s): %x\n", result.MPCFunction, result.Result)
		}
		return nil
	default:
		return fmt.Errorf("unexpected response type: %v", resp.Type)
	}
}

// loadCredential loads a credential from file
// Supports both plain and encrypted credentials
func loadCredential(filename string) (*credential.Credential, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read credential file: %w", err)
	}

	// Try to load as encrypted credential first
	var encCred credential.EncryptedCredential
	unmarshalErr := json.Unmarshal(data, &encCred)
	if unmarshalErr == nil && len(encCred.EncryptedSecretKey) > 0 {
		// Encrypted credential - use password from flag or prompt
		password := *masterPassword
		if password == "" {
			fmt.Print("Enter password to decrypt credential: ")
			fmt.Scanln(&password)
		}

		if *verbose {
			fmt.Printf("DEBUG: Decrypting credential with password length: %d\n", len(password))
			fmt.Printf("DEBUG: EncryptedSecretKey length: %d\n", len(encCred.EncryptedSecretKey))
			fmt.Printf("DEBUG: Salt length: %d\n", len(encCred.Salt))
			fmt.Printf("DEBUG: Nonce length: %d\n", len(encCred.Nonce))
		}

		cred, err := credential.DecryptCredential(&encCred, []byte(password))
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt credential: %w", err)
		}

		// Verify secret key is not all zeros
		allZero := true
		for _, b := range cred.SecretKey {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return nil, fmt.Errorf("decrypted credential has zero secret key - decryption may have failed or wrong password")
		}

		if *verbose {
			fmt.Printf("DEBUG: Successfully decrypted credential\n")
		}

		return cred, nil
	}

	if *verbose {
		if unmarshalErr != nil {
			fmt.Printf("DEBUG: Failed to unmarshal as encrypted credential: %v\n", unmarshalErr)
		} else {
			fmt.Printf("DEBUG: EncryptedSecretKey length is 0, trying plain credential\n")
		}
	}

	// Try to load as plain credential
	var cred credential.Credential
	if err := json.Unmarshal(data, &cred); err != nil {
		return nil, fmt.Errorf("failed to parse credential: %w", err)
	}

	// Check if secret key is all zeros (plain credentials don't serialize secret keys)
	allZero := true
	for _, b := range cred.SecretKey {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, fmt.Errorf("credential has zero secret key - credential must be encrypted with -password flag when issuing")
	}

	return &cred, nil
}

// loadRevocationList loads a revocation list from file (hex-encoded tags).
func loadRevocationList(filename string) (*credential.RevocationList, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read revocation list: %w", err)
	}

	var payload struct {
		RevocationTags []string `json:"revocation_tags"`
		CredentialIDs  []string `json:"credential_ids"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("failed to parse revocation list: %w", err)
	}

	tags := payload.RevocationTags
	if len(tags) == 0 {
		tags = payload.CredentialIDs
	}

	rl := credential.NewRevocationList()
	for _, tagHex := range tags {
		var tag [32]byte
		if _, err := fmt.Sscanf(tagHex, "%x", &tag); err == nil {
			rl.Add(tag)
		}
	}

	return rl, nil
}

// generateCredential generates a new credential (helper command)
// Note: In production, this would be done by the issuer service
func generateCredential() error {
	if *userID == "" {
		return fmt.Errorf("user ID is required (use -user-id flag)")
	}

	if *credentialFile == "" {
		return fmt.Errorf("credential file path is required (use -credential flag)")
	}

	// Generate issuer key pair (in production, issuer would have this)
	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		return fmt.Errorf("failed to generate issuer key pair: %w", err)
	}

	// Issue credential
	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix() // 1 year expiry
	cred, err := credential.IssueCredential(issuerKeyPair, []byte(*userID), attributes, expiryTime)
	if err != nil {
		return fmt.Errorf("failed to issue credential: %w", err)
	}

	// Save credential (encrypted if password provided)
	if *masterPassword != "" {
		encCred, err := credential.EncryptCredential(cred, []byte(*masterPassword))
		if err != nil {
			return fmt.Errorf("failed to encrypt credential: %w", err)
		}

		data, err := json.Marshal(encCred)
		if err != nil {
			return fmt.Errorf("failed to serialize encrypted credential: %w", err)
		}

		if err := os.WriteFile(*credentialFile, data, 0600); err != nil {
			return fmt.Errorf("failed to write credential file: %w", err)
		}

		fmt.Printf("Encrypted credential saved to: %s\n", *credentialFile)
	} else {
		// Save plain credential (for testing only)
		data, err := json.Marshal(cred)
		if err != nil {
			return fmt.Errorf("failed to serialize credential: %w", err)
		}

		if err := os.WriteFile(*credentialFile, data, 0600); err != nil {
			return fmt.Errorf("failed to write credential file: %w", err)
		}

		fmt.Printf("WARNING: Plain credential saved to: %s (not encrypted - use -password flag for encryption)\n", *credentialFile)
	}

	// Save issuer public key if requested
	if *issuerPKFile != "" {
		publicXBytes, err := classical.G2ToBytes(issuerKeyPair.PublicX)
		if err != nil {
			return fmt.Errorf("failed to serialize issuer public key X: %w", err)
		}
		publicYBytes, err := classical.G2ToBytes(issuerKeyPair.PublicY)
		if err != nil {
			return fmt.Errorf("failed to serialize issuer public key Y: %w", err)
		}

		publicKeyData := map[string]interface{}{
			"version":               "1.0",
			"algorithm":              "PS-BLS12-381",
			"public_x_standalone": base64.StdEncoding.EncodeToString(publicXBytes),
			"public_y_standalone": base64.StdEncoding.EncodeToString(publicYBytes),
			"created_at":             time.Now().Unix(),
		}

		pkData, err := json.MarshalIndent(publicKeyData, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to serialize issuer public key: %w", err)
		}

		if err := os.WriteFile(*issuerPKFile, pkData, 0644); err != nil {
			return fmt.Errorf("failed to write issuer public key file: %w", err)
		}

		fmt.Printf("Issuer public key saved to: %s\n", *issuerPKFile)
	}

	return nil
}

// parseHexInput parses hex-encoded input string
func parseHexInput(hexStr string) ([]byte, error) {
	// Simple hex parsing (can be enhanced)
	// For now, assume it's a single byte value
	var result []byte

	// Try to parse as single byte
	if len(hexStr) == 2 {
		var b byte
		if _, err := fmt.Sscanf(hexStr, "%02x", &b); err == nil {
			return []byte{b}, nil
		}
	}

	// Try to parse as hex string
	result = make([]byte, 0)
	for i := 0; i < len(hexStr); i += 2 {
		if i+1 >= len(hexStr) {
			return nil, fmt.Errorf("invalid hex string length")
		}
		var b byte
		if _, err := fmt.Sscanf(hexStr[i:i+2], "%02x", &b); err != nil {
			return nil, fmt.Errorf("invalid hex character at position %d: %w", i, err)
		}
		result = append(result, b)
	}

	return result, nil
}
