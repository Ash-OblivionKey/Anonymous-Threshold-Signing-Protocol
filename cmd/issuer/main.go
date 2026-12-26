package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
)

var (
	keyFile        = flag.String("key-file", "issuer_keypair.json", "Path to issuer key pair file")
	userID         = flag.String("user-id", "", "User ID to issue credential for")
	attributes     = flag.String("attributes", "authorized", "Credential attributes")
	outputFile     = flag.String("output", "", "Output file for credential (default: credential_<user-id>.json)")
	password       = flag.String("password", "", "Password for credential encryption (optional)")
	command        = flag.String("command", "issue", "Command: issue, generate-keys, revoke")
	revocationFile = flag.String("revocation-list", "revocation_list.json", "Path to revocation list file")
	credentialID   = flag.String("credential-id", "", "Revocation tag to revoke (hex, legacy flag)")
	revocationTag  = flag.String("revocation-tag", "", "Revocation tag to revoke (hex)")
	verbose        = flag.Bool("verbose", false, "Verbose output")
	issuanceRequestFile = flag.String("issuance-request", "", "Path to Path-B issuance request JSON")
	issuanceSignatureOut = flag.String("issuance-signature-out", "", "Output file for Path-B blind signature JSON")
)

func main() {
	flag.Parse()

	if *verbose {
		log.SetFlags(log.LstdFlags | log.Lshortfile)
	} else {
		log.SetOutput(io.Discard)
	}

	switch *command {
	case "issue":
		if err := issueCredential(); err != nil {
			fmt.Fprintf(os.Stderr, "Error issuing credential: %v\n", err)
			os.Exit(1)
		}
	case "generate-keys":
		if err := generateKeys(); err != nil {
			fmt.Fprintf(os.Stderr, "Error generating keys: %v\n", err)
			os.Exit(1)
		}
	case "revoke":
		if err := revokeCredential(); err != nil {
			fmt.Fprintf(os.Stderr, "Error revoking credential: %v\n", err)
			os.Exit(1)
		}
	case "blind-sign":
		if err := blindSignIssuanceRequest(); err != nil {
			fmt.Fprintf(os.Stderr, "Error blind-signing issuance request: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", *command)
		fmt.Fprintf(os.Stderr, "Available commands: issue, blind-sign, generate-keys, revoke\n")
		os.Exit(1)
	}
}

type issuanceRequestWire struct {
	KeyCommitment  string `json:"key_commitment"`
	ProofCommitment string `json:"proof_commitment"`
	ProofResponse string `json:"proof_response"`
	Attributes string `json:"attributes"`
	ExpiryTime int64 `json:"expiry_time"`
	KeyShareIndex uint32 `json:"key_share_index"`
	SigningGroupID string `json:"signing_group_id"`
}

type issuanceSignatureWire struct {
	Sigma1 string `json:"sigma1"`
	Sigma2 string `json:"sigma2"`
}

// issueCredential issues a new credential to a user
func issueCredential() error {
	if *userID == "" {
		return fmt.Errorf("user ID is required (use -user-id flag)")
	}

	// Load issuer key pair
	keyPair, err := loadIssuerKeyPair(*keyFile)
	if err != nil {
		return fmt.Errorf("failed to load issuer key pair: %w", err)
	}

	// Issue credential
	attributesBytes := []byte(*attributes)
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix() // 1 year expiry
	cred, err := credential.IssueCredential(keyPair, []byte(*userID), attributesBytes, expiryTime, 0, [32]byte{})
	if err != nil {
		return fmt.Errorf("failed to issue credential: %w", err)
	}

	// Determine output file
	output := *outputFile
	if output == "" {
		output = fmt.Sprintf("credential_%s.json", *userID)
	}

	// Save credential (encrypted if password provided)
	if *password != "" {
		encCred, err := credential.EncryptCredential(cred, []byte(*password))
		if err != nil {
			return fmt.Errorf("failed to encrypt credential: %w", err)
		}

		data, err := json.Marshal(encCred)
		if err != nil {
			return fmt.Errorf("failed to serialize encrypted credential: %w", err)
		}

		if err := os.WriteFile(output, data, 0600); err != nil {
			return fmt.Errorf("failed to write credential file: %w", err)
		}

		fmt.Printf("Encrypted credential issued and saved to: %s\n", output)
	} else {
		// Save plain credential (for testing only)
		// Note: Credential contains G1/G2 points which may not serialize well
		// In production, would use proper binary serialization
		fmt.Println("WARNING: Plain credential serialization may not work correctly")
		fmt.Println("   Use -password flag to encrypt credential before saving")

		// Try to save credential ID and metadata (simplified)
		credData := map[string]interface{}{
			"credential_id": fmt.Sprintf("%x", cred.CredentialID),
			"issuer_id":     fmt.Sprintf("%x", cred.IssuerID),
			"expiry_time":   cred.ExpiryTime,
			"attributes":    string(cred.Attributes),
		}

		data, err := json.Marshal(credData)
		if err != nil {
			return fmt.Errorf("failed to serialize credential metadata: %w", err)
		}

		if err := os.WriteFile(output, data, 0600); err != nil {
			return fmt.Errorf("failed to write credential file: %w", err)
		}

		fmt.Printf("WARNING: Credential metadata saved to: %s (full credential requires encryption)\n", output)
	}

	fmt.Printf("   User ID: %s\n", *userID)
	fmt.Printf("   Credential ID: %x\n", cred.CredentialID)
	fmt.Printf("   Attributes: %s\n", *attributes)

	return nil
}

func blindSignIssuanceRequest() error {
	if *issuanceRequestFile == "" {
		return fmt.Errorf("issuance request file is required (use -issuance-request)")
	}
	out := *issuanceSignatureOut
	if out == "" {
		out = "issuance_signature.json"
	}

	kp2, err := loadIssuerKeyPair2(*keyFile)
	if err != nil {
		return fmt.Errorf("failed to load Path-B issuer key pair: %w", err)
	}

	raw, err := os.ReadFile(*issuanceRequestFile)
	if err != nil {
		return fmt.Errorf("read issuance request: %w", err)
	}
	var wire issuanceRequestWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return fmt.Errorf("parse issuance request: %w", err)
	}

	kb, err := base64.StdEncoding.DecodeString(wire.KeyCommitment)
	if err != nil {
		return fmt.Errorf("decode key_commitment: %w", err)
	}
	K, err := classical.G1FromBytes(kb)
	if err != nil {
		return fmt.Errorf("deserialize key_commitment: %w", err)
	}
	rb, err := base64.StdEncoding.DecodeString(wire.ProofCommitment)
	if err != nil {
		return fmt.Errorf("decode proof_commitment: %w", err)
	}
	R, err := classical.G1FromBytes(rb)
	if err != nil {
		return fmt.Errorf("deserialize proof_commitment: %w", err)
	}
	sb, err := base64.StdEncoding.DecodeString(wire.ProofResponse)
	if err != nil {
		return fmt.Errorf("decode proof_response: %w", err)
	}
	s, err := classical.ScalarFromBytes(sb)
	if err != nil {
		return fmt.Errorf("deserialize proof_response: %w", err)
	}
	attrs, err := base64.StdEncoding.DecodeString(wire.Attributes)
	if err != nil {
		return fmt.Errorf("decode attributes: %w", err)
	}
	var gid [32]byte
	if wire.SigningGroupID != "" {
		gidRaw, err := hex.DecodeString(wire.SigningGroupID)
		if err != nil {
			return fmt.Errorf("decode signing_group_id: %w", err)
		}
		if len(gidRaw) != 32 {
			return fmt.Errorf("signing_group_id must be 32 bytes")
		}
		copy(gid[:], gidRaw)
	}

	req := &credential.IssuanceRequest{
		KeyCommitment: K,
		Proof: credential.IssuanceProof{
			Commitment: R,
			Response:   s,
		},
		Attributes:     attrs,
		ExpiryTime:     wire.ExpiryTime,
		KeyShareIndex:  wire.KeyShareIndex,
		SigningGroupID: gid,
	}

	sig, err := credential.IssueCredentialSign(kp2, req)
	if err != nil {
		return fmt.Errorf("IssueCredentialSign failed: %w", err)
	}
	s1, err := classical.G1ToBytes(sig.Sigma1)
	if err != nil {
		return err
	}
	s2, err := classical.G1ToBytes(sig.Sigma2)
	if err != nil {
		return err
	}
	outWire := issuanceSignatureWire{
		Sigma1: base64.StdEncoding.EncodeToString(s1),
		Sigma2: base64.StdEncoding.EncodeToString(s2),
	}
	blob, err := json.MarshalIndent(outWire, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, blob, 0600); err != nil {
		return err
	}
	fmt.Printf("Blind signature saved to: %s\n", out)
	return nil
}

// generateKeys generates a new issuer key pair
func generateKeys() error {
	keyPair2, err := classical.GeneratePSKeyPair2()
	if err != nil {
		return fmt.Errorf("failed to generate key pair: %w", err)
	}

	publicXBytes, err := classical.G2ToBytes(keyPair2.PublicX)
	if err != nil {
		return fmt.Errorf("failed to serialize public key X: %w", err)
	}
	publicY1Bytes, err := classical.G2ToBytes(keyPair2.PublicY1)
	if err != nil {
		return fmt.Errorf("failed to serialize public key Y1: %w", err)
	}
	publicY2Bytes, err := classical.G2ToBytes(keyPair2.PublicY2)
	if err != nil {
		return fmt.Errorf("failed to serialize public key Y2: %w", err)
	}

	privateXBytes, err := classical.ScalarToBytes(keyPair2.PrivateX)
	if err != nil {
		return fmt.Errorf("failed to serialize private X: %w", err)
	}
	privateY1Bytes, err := classical.ScalarToBytes(keyPair2.PrivateY1)
	if err != nil {
		return fmt.Errorf("failed to serialize private Y1: %w", err)
	}
	privateY2Bytes, err := classical.ScalarToBytes(keyPair2.PrivateY2)
	if err != nil {
		return fmt.Errorf("failed to serialize private Y2: %w", err)
	}

	keyData := map[string]interface{}{
		"version":   "1.0",
		"algorithm": "PS2-BLS12-381",
		"public_x":  base64.StdEncoding.EncodeToString(publicXBytes),
		"public_y1":  base64.StdEncoding.EncodeToString(publicY1Bytes),
		"public_y2":  base64.StdEncoding.EncodeToString(publicY2Bytes),
		"private_x": base64.StdEncoding.EncodeToString(privateXBytes[:]),
		"private_y1": base64.StdEncoding.EncodeToString(privateY1Bytes[:]),
		"private_y2": base64.StdEncoding.EncodeToString(privateY2Bytes[:]),
		"created_at": time.Now().Unix(),
	}

	data, err := json.MarshalIndent(keyData, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize key pair: %w", err)
	}

	if err := os.WriteFile(*keyFile, data, 0600); err != nil {
		return fmt.Errorf("failed to write key file: %w", err)
	}

	fmt.Printf("Issuer key pair generated and saved\n")
	fmt.Printf("   Key file: %s\n", *keyFile)
	fmt.Printf("   Public key X size: %d bytes\n", len(publicXBytes))
	fmt.Printf("   Public key Y1 size: %d bytes\n", len(publicY1Bytes))
	fmt.Printf("   Public key Y2 size: %d bytes\n", len(publicY2Bytes))
	fmt.Printf("   Private key X size: %d bytes\n", len(privateXBytes))
	fmt.Printf("   Private key Y1 size: %d bytes\n", len(privateY1Bytes))
	fmt.Printf("   Private key Y2 size: %d bytes\n", len(privateY2Bytes))

	return nil
}

func loadIssuerKeyPair2(filename string) (*classical.PSKeyPair2, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file: %w", err)
	}
	var keyData map[string]interface{}
	if err := json.Unmarshal(data, &keyData); err != nil {
		return nil, fmt.Errorf("failed to parse key file: %w", err)
	}
	read := func(name string) ([]byte, error) {
		v, ok := keyData[name].(string)
		if !ok {
			return nil, fmt.Errorf("missing %s", name)
		}
		return base64.StdEncoding.DecodeString(v)
	}
	publicXBytes, err := read("public_x")
	if err != nil {
		return nil, err
	}
	publicY1Bytes, err := read("public_y1")
	if err != nil {
		return nil, err
	}
	publicY2Bytes, err := read("public_y2")
	if err != nil {
		return nil, err
	}
	privateXBytes, err := read("private_x")
	if err != nil {
		return nil, err
	}
	privateY1Bytes, err := read("private_y1")
	if err != nil {
		return nil, err
	}
	privateY2Bytes, err := read("private_y2")
	if err != nil {
		return nil, err
	}
	pubX, err := classical.G2FromBytes(publicXBytes)
	if err != nil {
		return nil, err
	}
	pubY1, err := classical.G2FromBytes(publicY1Bytes)
	if err != nil {
		return nil, err
	}
	pubY2, err := classical.G2FromBytes(publicY2Bytes)
	if err != nil {
		return nil, err
	}
	privX, err := classical.ScalarFromBytes(privateXBytes)
	if err != nil {
		return nil, err
	}
	privY1, err := classical.ScalarFromBytes(privateY1Bytes)
	if err != nil {
		return nil, err
	}
	privY2, err := classical.ScalarFromBytes(privateY2Bytes)
	if err != nil {
		return nil, err
	}
	return &classical.PSKeyPair2{
		PrivateX: privX, PrivateY1: privY1, PrivateY2: privY2,
		PublicX: pubX, PublicY1: pubY1, PublicY2: pubY2,
		PublicY1G1: classical.ScalarMult(privY1, classical.G1Generator()),
	}, nil
}

// revokeCredential revokes a credential by adding it to revocation list
func revokeCredential() error {
	tagHex := *revocationTag
	if tagHex == "" {
		tagHex = *credentialID
	}
	if tagHex == "" {
		return fmt.Errorf("revocation tag is required (use -revocation-tag flag)")
	}

	// Load issuer key pair (required for signing snapshots)
	keyPair, err := loadIssuerKeyPair(*keyFile)
	if err != nil {
		return fmt.Errorf("failed to load issuer key pair: %w", err)
	}

	// Load revocation list
	rl, err := loadRevocationList(*revocationFile)
	if err != nil {
		return fmt.Errorf("failed to load revocation list: %w", err)
	}

	// Parse revocation tag (hex)
	var credID [32]byte
	rawTag, err := hex.DecodeString(tagHex)
	if err != nil {
		return fmt.Errorf("invalid revocation tag format (expected hex): %w", err)
	}
	if len(rawTag) != 32 {
		return fmt.Errorf("invalid revocation tag length: got %d bytes, expected 32", len(rawTag))
	}
	copy(credID[:], rawTag)

	// Add to revocation list
	rl.Add(credID)

	// Save signed revocation snapshot
	snapshot, err := credential.CreateSignedRevocationSnapshot(rl, keyPair)
	if err != nil {
		return fmt.Errorf("failed to sign revocation snapshot: %w", err)
	}
	if err := credential.WriteRevocationSnapshot(*revocationFile, snapshot); err != nil {
		return fmt.Errorf("failed to write revocation snapshot: %w", err)
	}

	fmt.Printf("Credential revoked\n")
	fmt.Printf("   Revocation tag: %s\n", tagHex)
	fmt.Printf("   Revocation snapshot: %s\n", *revocationFile)

	return nil
}

// loadIssuerKeyPair loads issuer key pair from file
func loadIssuerKeyPair(filename string) (*classical.PSKeyPair, error) {
	// Check if file exists
	if _, err := os.Stat(filename); os.IsNotExist(err) {
		// Generate new key pair if file doesn't exist
		keyPair, err := classical.GeneratePSKeyPair()
		if err != nil {
			return nil, fmt.Errorf("failed to generate key pair: %w", err)
		}

		// Save the newly generated key pair
		if err := saveKeyPair(filename, keyPair); err != nil {
			return nil, fmt.Errorf("failed to save generated key pair: %w", err)
		}

		fmt.Printf("WARNING: Key file not found - generated and saved new key pair\n")
		return keyPair, nil
	}

	// Read key pair from file
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file: %w", err)
	}

	// Parse JSON
	var keyData map[string]interface{}
	if err := json.Unmarshal(data, &keyData); err != nil {
		return nil, fmt.Errorf("failed to parse key file: %w", err)
	}

	// Extract public keys
	publicXB64, ok := keyData["public_x"].(string)
	if !ok {
		return nil, fmt.Errorf("invalid key file format: public_x not found or not a string")
	}
	publicYB64, ok := keyData["public_y"].(string)
	if !ok {
		// Path B key files store public_y1/public_y2; use y1 for legacy consumers.
		publicYB64, ok = keyData["public_y1"].(string)
		if !ok {
			return nil, fmt.Errorf("invalid key file format: public_y/public_y1 not found or not a string")
		}
	}

	publicXBytes, err := base64.StdEncoding.DecodeString(publicXB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public_x: %w", err)
	}
	publicYBytes, err := base64.StdEncoding.DecodeString(publicYB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public_y: %w", err)
	}

	publicX, err := classical.G2FromBytes(publicXBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize public_x: %w", err)
	}
	publicY, err := classical.G2FromBytes(publicYBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize public_y: %w", err)
	}

	// Extract private keys
	privateXB64, ok := keyData["private_x"].(string)
	if !ok {
		return nil, fmt.Errorf("invalid key file format: private_x not found or not a string")
	}
	privateYB64, ok := keyData["private_y"].(string)
	if !ok {
		// Path B key files store private_y1/private_y2; use y1 for legacy consumers.
		privateYB64, ok = keyData["private_y1"].(string)
		if !ok {
			return nil, fmt.Errorf("invalid key file format: private_y/private_y1 not found or not a string")
		}
	}

	privateXBytes, err := base64.StdEncoding.DecodeString(privateXB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private_x: %w", err)
	}
	privateYBytes, err := base64.StdEncoding.DecodeString(privateYB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private_y: %w", err)
	}

	if len(privateXBytes) != 32 {
		return nil, fmt.Errorf("invalid private_x size: expected 32 bytes, got %d", len(privateXBytes))
	}
	if len(privateYBytes) != 32 {
		return nil, fmt.Errorf("invalid private_y size: expected 32 bytes, got %d", len(privateYBytes))
	}

	privateX, err := classical.ScalarFromBytes(privateXBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize private_x: %w", err)
	}
	privateY, err := classical.ScalarFromBytes(privateYBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize private_y: %w", err)
	}

	return &classical.PSKeyPair{
		PrivateX: privateX,
		PrivateY: privateY,
		PublicX:  publicX,
		PublicY:  publicY,
	}, nil
}

// saveKeyPair saves a key pair to file (helper function)
func saveKeyPair(filename string, keyPair *classical.PSKeyPair) error {
	publicXBytes, err := classical.G2ToBytes(keyPair.PublicX)
	if err != nil {
		return fmt.Errorf("failed to serialize public key X: %w", err)
	}
	publicYBytes, err := classical.G2ToBytes(keyPair.PublicY)
	if err != nil {
		return fmt.Errorf("failed to serialize public key Y: %w", err)
	}

	privateXBytes, err := classical.ScalarToBytes(keyPair.PrivateX)
	if err != nil {
		return fmt.Errorf("failed to serialize private X: %w", err)
	}
	privateYBytes, err := classical.ScalarToBytes(keyPair.PrivateY)
	if err != nil {
		return fmt.Errorf("failed to serialize private Y: %w", err)
	}

	keyData := map[string]interface{}{
		"version":    "1.0",
		"algorithm":  "PS-BLS12-381",
		"public_x":  base64.StdEncoding.EncodeToString(publicXBytes),
		"public_y":  base64.StdEncoding.EncodeToString(publicYBytes),
		"private_x": base64.StdEncoding.EncodeToString(privateXBytes[:]),
		"private_y": base64.StdEncoding.EncodeToString(privateYBytes[:]),
		"created_at": time.Now().Unix(),
	}

	data, err := json.MarshalIndent(keyData, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize key pair: %w", err)
	}

	return os.WriteFile(filename, data, 0600)
}

// savePublicKeyOnly saves only the public keys to a file (for sharing with coordinator)
func savePublicKeyOnly(filename string, keyPair *classical.PSKeyPair) error {
	publicXBytes, err := classical.G2ToBytes(keyPair.PublicX)
	if err != nil {
		return fmt.Errorf("failed to serialize public key X: %w", err)
	}
	publicYBytes, err := classical.G2ToBytes(keyPair.PublicY)
	if err != nil {
		return fmt.Errorf("failed to serialize public key Y: %w", err)
	}

	keyData := map[string]interface{}{
		"version":                "1.0",
		"algorithm":              "PS-BLS12-381",
		"public_x_standalone": base64.StdEncoding.EncodeToString(publicXBytes),
		"public_y_standalone": base64.StdEncoding.EncodeToString(publicYBytes),
		"created_at":             time.Now().Unix(),
	}

	data, err := json.MarshalIndent(keyData, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize public key: %w", err)
	}

	return os.WriteFile(filename, data, 0644)
}

// loadRevocationList loads revocation list from file
func loadRevocationList(filename string) (*credential.RevocationList, error) {
	rl := credential.NewRevocationList()

	// Check if file exists
	if _, err := os.Stat(filename); os.IsNotExist(err) {
		return rl, nil // Return empty revocation list
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read revocation list: %w", err)
	}

	var snapshot credential.RevocationSnapshot
	if err := json.Unmarshal(data, &snapshot); err == nil {
		tags := snapshot.RevocationTags
		if len(tags) == 0 {
			tags = snapshot.CredentialIDs
		}
		if len(tags) > 0 {
			parsed, err := credential.ParseRevocationTagsHex(tags)
			if err == nil {
				rl.ReplaceAll(parsed)
				return rl, nil
			}
		}
	}

	// Parse legacy revocation list (simplified format)
	var rlData struct {
		CredentialIDs  []string `json:"credential_ids"`
		RevocationTags []string `json:"revocation_tags"`
	}

	if err := json.Unmarshal(data, &rlData); err != nil {
		// If parsing fails, return empty list
		return rl, nil
	}

	tags := rlData.RevocationTags
	if len(tags) == 0 {
		tags = rlData.CredentialIDs
	}
	parsed, err := credential.ParseRevocationTagsHex(tags)
	if err != nil {
		return rl, nil
	}
	rl.ReplaceAll(parsed)

	return rl, nil
}
