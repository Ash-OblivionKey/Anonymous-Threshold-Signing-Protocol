package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol/frost"
	"tsig/internal/protocol/messages"
	"tsig/internal/protocol/transport"
)

var (
	coordinatorURL     = flag.String("coordinator", "http://localhost:8080", "Coordinator service URL")
	credentialFile     = flag.String("credential", "credential.json", "Path to credential file")
	sessionID          = flag.String("session", "", "Session ID to join")
	command            = flag.String("command", "join", "Command: join, participate, get-result, generate-credential (submit-input removed; use participate)")
	masterPassword     = flag.String("password", "", "Master password for credential encryption (optional)")
	userID             = flag.String("user-id", "", "User ID for credential generation")
	issuerPKFile       = flag.String("issuer-pk", "", "Path to issuer public key file")
	outputFile         = flag.String("output", "", "Output file for results")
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
	case "participate":
		if err := participateFROST(); err != nil {
			fmt.Fprintf(os.Stderr, "Error in FROST participate: %v\n", err)
			os.Exit(1)
		}
	case "submit-input":
		fmt.Fprintf(os.Stderr, "submit-input is removed. Use distributed FROST: signer -command participate ...\n")
		os.Exit(1)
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
		fmt.Fprintf(os.Stderr, "Available commands: join, participate, get-result, generate-credential\n")
		os.Exit(1)
	}
}

// configureParticipantTransport sets TLS client options when using https:// coordinator
// or when -tls-ca / -tls-insecure / TSIG_TLS_* env vars are set.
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
		Pseudonym:      derivData.Pseudonym,
		PseudonymBytes: pidBytes,
		SessionID:      sessionIDBytes,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zkProofBytes,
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

// signerHTTPClient returns an HTTP client with optional TLS (same rules as /message client).
func signerHTTPClient() (*http.Client, error) {
	ca, insecureEnv := transport.ClientTLSOptionsFromEnv()
	caFile := ca
	if *tlsCAFile != "" {
		caFile = *tlsCAFile
	}
	insecure := *tlsInsecure || insecureEnv
	if caFile != "" || insecure {
		cfg, err := transport.LoadClientTLSConfig(caFile, insecure)
		if err != nil {
			return nil, err
		}
		return &http.Client{
			Transport: &http.Transport{TLSClientConfig: cfg},
			Timeout:   120 * time.Second,
		}, nil
	}
	return &http.Client{Timeout: 120 * time.Second}, nil
}

// participateFROST runs distributed FROST after admission: key share → Round 1 → Round 2.
func participateFROST() error {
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

	client, err := signerHTTPClient()
	if err != nil {
		return fmt.Errorf("HTTP client: %w", err)
	}
	base := strings.TrimSuffix(*coordinatorURL, "/")

	// 1) Key share
	keyShareBody, err := json.Marshal(map[string]string{
		"session_id":      base64.StdEncoding.EncodeToString(sessionIDBytes),
		"pseudonym_bytes": base64.StdEncoding.EncodeToString(pidBytes[:]),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, base+"/frost/key-share", bytes.NewReader(keyShareBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("key-share request: %w", err)
	}
	defer resp.Body.Close()
	ksBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("key-share: HTTP %d: %s", resp.StatusCode, string(ksBody))
	}
	ksResp, err := messages.DeserializeKeyShareResponse(ksBody)
	if err != nil {
		return fmt.Errorf("deserialize key share: %w", err)
	}

	// Verify SigningGroupID: signer's credential must belong to the same group the
	// coordinator used for keygen. Reject early rather than producing a partial sig
	// that will fail aggregation.
	if len(ksResp.SigningGroupID) == 32 {
		var respGID [32]byte
		copy(respGID[:], ksResp.SigningGroupID)
		var credGID [32]byte
		if _, gid, _, ok := credential.DecodePolicyAttrs(cred.Attributes); ok {
			credGID = gid
		}
		if respGID != credGID {
			return fmt.Errorf("SigningGroupID mismatch: coordinator group %x, credential group %x",
				respGID[:8], credGID[:8])
		}
	}
	if *verbose && len(ksResp.SigningGroupID) > 0 {
		fmt.Printf("SigningGroupID: %x\n", ksResp.SigningGroupID)
	}

	gpk, err := frost.GroupPublicKeyFromParts(ksResp.GroupPublicKey, ksResp.VSSCommitments)
	if err != nil {
		return fmt.Errorf("group public key: %w", err)
	}
	keyShare, err := frost.KeyShareFromDealerResponse(ksResp.Index, ksResp.SecretShare, gpk)
	if err != nil {
		return fmt.Errorf("key share: %w", err)
	}
	msg := ksResp.MessageToSign
	if len(msg) == 0 {
		return fmt.Errorf("empty message to sign from coordinator")
	}

	// 2) Round 1
	nonce, comm, err := frost.Commit(keyShare.Index, keyShare, rand.Reader)
	if err != nil {
		return fmt.Errorf("FROST round 1 commit: %w", err)
	}
	hiding, err := comm.Hiding.MarshalBinary()
	if err != nil {
		return err
	}
	binding, err := comm.Binding.MarshalBinary()
	if err != nil {
		return err
	}
	commBody, err := messages.SerializeFROSTCommitment(&messages.FROSTCommitment{
		SessionID: sessionIDBytes,
		Index:     comm.Index,
		Hiding:    hiding,
		Binding:   binding,
	})
	if err != nil {
		return err
	}
	req2, err := http.NewRequest(http.MethodPost, base+"/frost/commitment", bytes.NewReader(commBody))
	if err != nil {
		return err
	}
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := client.Do(req2)
	if err != nil {
		return fmt.Errorf("commitment request: %w", err)
	}
	defer resp2.Body.Close()
	commRespBody, _ := io.ReadAll(io.LimitReader(resp2.Body, 4096))
	if resp2.StatusCode != http.StatusOK {
		return fmt.Errorf("commitment: HTTP %d: %s", resp2.StatusCode, string(commRespBody))
	}

	// 3) Poll commitment list
	q := url.Values{}
	q.Set("session_id", base64.StdEncoding.EncodeToString(sessionIDBytes))
	listURL := base + "/frost/commitment-list?" + q.Encode()
	var list *messages.FROSTCommitmentList
	for i := 0; i < 300; i++ {
		reqL, err := http.NewRequest(http.MethodGet, listURL, nil)
		if err != nil {
			return err
		}
		respL, err := client.Do(reqL)
		if err != nil {
			return fmt.Errorf("commitment-list: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(respL.Body, 4<<20))
		respL.Body.Close()
		if err != nil {
			return err
		}
		if respL.StatusCode != http.StatusOK {
			return fmt.Errorf("commitment-list: HTTP %d: %s", respL.StatusCode, string(body))
		}
		var poll map[string]interface{}
		if err := json.Unmarshal(body, &poll); err == nil {
			if st, ok := poll["status"].(string); ok && st == "waiting" {
				time.Sleep(1 * time.Second)
				continue
			}
		}
		list, err = messages.DeserializeFROSTCommitmentList(body)
		if err != nil {
			return fmt.Errorf("deserialize commitment list: %w", err)
		}
		break
	}
	if list == nil {
		return fmt.Errorf("timed out waiting for commitment list")
	}

	// 4) Round 2
	nComm := make([]frost.NonceCommitment, len(list.Commitments))
	for i, c := range list.Commitments {
		nc, err := frost.NonceCommitmentFromBytes(c.Index, c.Hiding, c.Binding)
		if err != nil {
			return fmt.Errorf("commitment %d: %w", i, err)
		}
		nComm[i] = nc
	}
	ps, err := frost.Sign(msg, keyShare, gpk, nonce, nComm)
	if err != nil {
		return fmt.Errorf("FROST round 2 sign: %w", err)
	}
	zb, err := ps.ZI.MarshalBinary()
	if err != nil {
		return err
	}
	sigBody, err := messages.SerializeFROSTPartialSig(&messages.FROSTPartialSig{
		SessionID: sessionIDBytes,
		Index:     ps.Index,
		ZI:        zb,
	})
	if err != nil {
		return err
	}
	req3, err := http.NewRequest(http.MethodPost, base+"/frost/partial-sig", bytes.NewReader(sigBody))
	if err != nil {
		return err
	}
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := client.Do(req3)
	if err != nil {
		return fmt.Errorf("partial-sig request: %w", err)
	}
	defer resp3.Body.Close()
	psBody, _ := io.ReadAll(io.LimitReader(resp3.Body, 4096))
	if resp3.StatusCode != http.StatusOK {
		return fmt.Errorf("partial-sig: HTTP %d: %s", resp3.StatusCode, string(psBody))
	}

	fmt.Println("FROST participation complete. Use get-result to fetch the aggregated signature.")
	return nil
}

// getResult retrieves the latest signing result from the coordinator via ResultQuery.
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
		SessionID:      sessionIDBytes,
		PseudonymBytes: pidBytes,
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
	if resp == nil {
		return fmt.Errorf("no response from coordinator")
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
		s := strings.TrimSpace(tagHex)
		s = strings.TrimPrefix(s, "0x")
		raw, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("revocation tag %q: %w", tagHex, err)
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("revocation tag %q: want 32 bytes, got %d", tagHex, len(raw))
		}
		var tag [32]byte
		copy(tag[:], raw)
		rl.Add(tag)
	}

	return rl, nil
}

// generateCredential generates a new credential (helper command).
// Demo defaults: a fresh issuer key pair each run, attributes "authorized", 1-year expiry.
// For reproducible verification against a fixed coordinator issuer key, use cmd/issuer or persist keys.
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

	attributes := []byte("authorized")                         // demo default
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix() // demo: 1-year expiry
	cred, err := credential.IssueCredential(issuerKeyPair, []byte(*userID), attributes, expiryTime, 0, [32]byte{})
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
