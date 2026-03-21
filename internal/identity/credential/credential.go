// Package credential provides credential issuance, storage, and verification
// using Pointcheval-Sanders (PS) signatures on BLS12-381.
package credential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/core/crypto/common"
)

// ============================================================================
// CONSTANTS
// ============================================================================

const (
	// PBKDF2Iterations is the number of iterations for key derivation
	PBKDF2Iterations = 100000
	// AESNonceSize is the size of AES-GCM nonce (12 bytes)
	AESNonceSize = 12
)

// ============================================================================
// CREDENTIAL ISSUANCE
// ============================================================================

// IssueCredential issues an anonymous credential to a user.
// Input: issuer key pair, optional user identity (unused), attributes, expiry.
// Output: credential cred_i = (k_i, attr_i, sigma_i, pp)
func IssueCredential(
	issuerKeyPair *classical.PSKeyPair,
	_ []byte,
	attributes []byte,
	expiryTime int64,
) (*Credential, error) {
	if issuerKeyPair == nil {
		return nil, errors.New("issuer key pair cannot be nil")
	}

	// Step 1: Generate secret key k_i (256-bit random scalar)
	secretKey, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	secretKeyBytesArray := classical.ScalarToBytes(secretKey)
	var secretKeyBytes [32]byte
	copy(secretKeyBytes[:], secretKeyBytesArray[:])

	// Step 2: Compute key commitment K = k_i · G1
	g1Gen := classical.G1Generator()
	keyCommitment := classical.ScalarMult(secretKey, g1Gen)
	keyCommitmentBytes, err := classical.G1ToBytes(keyCommitment)
	if err != nil {
		return nil, err
	}
	if len(keyCommitmentBytes) < 48 {
		return nil, errors.New("key commitment serialization failed")
	}

	// Step 3: Compute message m_i = HashToScalar(K || expiry || attrs, DST_UMPC_CRED)
	messageInput, err := BuildCredentialMessageInput(keyCommitmentBytes[:48], attributes, expiryTime)
	if err != nil {
		return nil, err
	}
	message, err := classical.HashToScalar(messageInput, []byte(common.DST_UMPC_CRED))
	if err != nil {
		return nil, err
	}

	// Step 4: Sign message using PS signature
	psSig, err := classical.PSSign(issuerKeyPair, message)
	if err != nil {
		return nil, err
	}

	// Step 5: Compute credential ID for revocation
	credID, err := ComputeRevocationIDFromKeyCommitment(keyCommitment)
	if err != nil {
		return nil, err
	}

	// Step 6: Compute issuer ID = SHA-256(X || Y) for both public key components
	issuerID, err := computeIssuerID(issuerKeyPair)
	if err != nil {
		return nil, err
	}

	// Step 7: Create public parameters
	publicParams := PublicParams{
		IssuerPublicX: issuerKeyPair.PublicX,
		IssuerPublicY: issuerKeyPair.PublicY,
	}

	// Step 8: Create credential
	messageBytes := classical.ScalarToBytes(message)
	cred := &Credential{
		SecretKey:     secretKeyBytes,
		KeyCommitment: keyCommitment,
		Attributes:    attributes,
		MessageHash:   messageBytes,
		Signature:     PSSignature{Sigma1: psSig.Sigma1, Sigma2: psSig.Sigma2},
		PublicParams:  publicParams,
		IssuerID:      issuerID,
		ExpiryTime:    expiryTime,
		CredentialID:  credID,
	}

	return cred, nil
}

// VerifyCredential verifies that a credential is valid.
func VerifyCredential(cred *Credential, _ []byte) (bool, error) {
	if cred == nil {
		return false, errors.New("credential cannot be nil")
	}

	if cred.ExpiryTime > 0 && time.Now().Unix() > cred.ExpiryTime {
		return false, errors.New("credential has expired")
	}

	// Always derive K = k·G from SecretKey so JSON/file load cannot leave a stale curve point.
	secretScalar, err := classical.ScalarFromBytes(cred.SecretKey[:])
	if err != nil {
		return false, errors.New("credential missing valid secret key")
	}
	cred.KeyCommitment = classical.ScalarMult(secretScalar, classical.G1Generator())
	keyCommitmentBytes, err := classical.G1ToBytes(cred.KeyCommitment)
	if err != nil {
		return false, err
	}
	if len(keyCommitmentBytes) < 48 {
		return false, errors.New("key commitment serialization failed")
	}
	messageInput, err := BuildCredentialMessageInput(keyCommitmentBytes[:48], cred.Attributes, cred.ExpiryTime)
	if err != nil {
		return false, err
	}
	message, err := classical.HashToScalar(messageInput, []byte(common.DST_UMPC_CRED))
	if err != nil {
		return false, err
	}

	messageBytes := classical.ScalarToBytes(message)
	if cred.MessageHash != [32]byte{} {
		if cred.MessageHash != messageBytes {
			return false, errors.New("credential message hash mismatch (attributes/expiry differ from issuance)")
		}
	} else {
		cred.MessageHash = messageBytes
	}

	psSig := &classical.PSSignature{
		Sigma1: cred.Signature.Sigma1,
		Sigma2: cred.Signature.Sigma2,
	}
	kp := &classical.PSKeyPair{
		PublicX: cred.PublicParams.IssuerPublicX,
		PublicY: cred.PublicParams.IssuerPublicY,
	}
	isValid := classical.PSVerify(psSig, kp, message)

	return isValid, nil
}

// computeIssuerID computes SHA-256(X_bytes || Y_bytes) for the PS public key.
func computeIssuerID(kp *classical.PSKeyPair) ([32]byte, error) {
	var id [32]byte
	xBytes, err := classical.G2ToBytes(kp.PublicX)
	if err != nil {
		return id, fmt.Errorf("failed to serialize issuer public key X: %w", err)
	}
	yBytes, err := classical.G2ToBytes(kp.PublicY)
	if err != nil {
		return id, fmt.Errorf("failed to serialize issuer public key Y: %w", err)
	}
	h := sha256.New()
	h.Write(xBytes)
	h.Write(yBytes)
	copy(id[:], h.Sum(nil))
	return id, nil
}


// ============================================================================
// CREDENTIAL STORAGE (ENCRYPTION/DECRYPTION)
// ============================================================================

// EncryptCredential encrypts a credential using AES-256-GCM (classical)
// The master password is derived using PBKDF2-SHA256
func EncryptCredential(cred *Credential, masterPassword []byte) (*EncryptedCredential, error) {
	if cred == nil {
		return nil, errors.New("credential cannot be nil")
	}

	// Derive encryption key from master password using PBKDF2-SHA256
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	key := pbkdf2.Key(masterPassword, salt, PBKDF2Iterations, 32, sha256.New)

	// Create AES cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// Create GCM mode
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Generate nonce
	nonce := make([]byte, AESNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// Encrypt secret key
	encryptedSecretKey := aesGCM.Seal(nil, nonce, cred.SecretKey[:], nil)

	// Create encrypted credential
	encCred := &EncryptedCredential{
		EncryptedSecretKey: encryptedSecretKey,
		Nonce:              nonce,
		Salt:               salt,
		KeyCommitment:      cred.KeyCommitment,
		Attributes:         cred.Attributes, // Can be encrypted too if needed
		MessageHash:        cred.MessageHash,
		Signature:          cred.Signature,
		PublicParams:       cred.PublicParams,
		IssuerID:           cred.IssuerID,
		ExpiryTime:         cred.ExpiryTime,
		CredentialID:       cred.CredentialID,
	}

	return encCred, nil
}

// DecryptCredential decrypts an encrypted credential (classical)
func DecryptCredential(encCred *EncryptedCredential, masterPassword []byte) (*Credential, error) {
	if encCred == nil {
		return nil, errors.New("encrypted credential cannot be nil")
	}

	if len(encCred.Salt) == 0 {
		return nil, errors.New("salt is missing from encrypted credential")
	}

	// Derive encryption key from master password using PBKDF2-SHA256
	key := pbkdf2.Key(masterPassword, encCred.Salt, PBKDF2Iterations, 32, sha256.New)

	// Create AES cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// Create GCM mode
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Decrypt secret key
	secretKeyBytes, err := aesGCM.Open(nil, encCred.Nonce, encCred.EncryptedSecretKey, nil)
	if err != nil {
		return nil, errors.New("decryption failed: invalid password or corrupted data")
	}

	if len(secretKeyBytes) != 32 {
		return nil, errors.New("decrypted secret key has wrong length")
	}

	var secretKey [32]byte
	copy(secretKey[:], secretKeyBytes)

	// Reconstruct credential
	cred := &Credential{
		SecretKey:     secretKey,
		KeyCommitment: encCred.KeyCommitment,
		Attributes:    encCred.Attributes,
		MessageHash:   encCred.MessageHash,
		Signature:     encCred.Signature,
		PublicParams:  encCred.PublicParams,
		IssuerID:      encCred.IssuerID,
		ExpiryTime:    encCred.ExpiryTime,
		CredentialID:  encCred.CredentialID,
	}

	return cred, nil
}

// ============================================================================
// REVOCATION LIST
// ============================================================================

// ComputeRevocationIDFromKeyCommitment computes a revocation ID from a classical key commitment.
// Uses SHA-256 for circuit-friendly accumulator proofs: rev_tag = SHA256(K_i || salt || DST_REVOKE).
func ComputeRevocationIDFromKeyCommitment(keyCommitment *classical.G1) ([32]byte, error) {
	var revocationID [32]byte
	if keyCommitment == nil {
		return revocationID, errors.New("key commitment is nil")
	}

	keyCommitmentBytes, err := classical.G1ToBytes(keyCommitment)
	if err != nil {
		return revocationID, err
	}
	if len(keyCommitmentBytes) < 48 {
		return revocationID, errors.New("key commitment serialization failed")
	}
	return computeRevocationTagSHA256(keyCommitmentBytes[:48], [32]byte{}), nil
}

// ComputeRevocationIDFromKeyCommitmentWithSalt computes a revocation ID with an epoch salt.
func ComputeRevocationIDFromKeyCommitmentWithSalt(keyCommitment *classical.G1, salt [32]byte) ([32]byte, error) {
	var revocationID [32]byte
	if keyCommitment == nil {
		return revocationID, errors.New("key commitment is nil")
	}

	keyCommitmentBytes, err := classical.G1ToBytes(keyCommitment)
	if err != nil {
		return revocationID, err
	}
	if len(keyCommitmentBytes) < 48 {
		return revocationID, errors.New("key commitment serialization failed")
	}
	return computeRevocationTagSHA256(keyCommitmentBytes[:48], salt), nil
}

func computeRevocationTagSHA256(keyCommitment []byte, salt [32]byte) [32]byte {
	h := sha256.New()
	h.Write(keyCommitment)
	h.Write(salt[:])
	h.Write([]byte(common.DST_UMPC_REVOKE))
	sum := h.Sum(nil)
	var out [32]byte
	copy(out[:], sum[:32])
	return out
}

// RevocationList represents a list of revoked credential IDs
type RevocationList struct {
	mu        sync.RWMutex
	creds     map[[32]byte]bool // Map of credential IDs to revoked status
	epochSalt [32]byte
}

// NewRevocationList creates a new empty revocation list
func NewRevocationList() *RevocationList {
	return &RevocationList{
		creds: make(map[[32]byte]bool),
	}
}

// SetEpochSalt sets the epoch salt used to derive revocation tags.
func (rl *RevocationList) SetEpochSalt(salt [32]byte) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.epochSalt = salt
}

// EpochSalt returns the epoch salt used for revocation tags.
func (rl *RevocationList) EpochSalt() [32]byte {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	return rl.epochSalt
}

// HasEpochSalt reports whether a non-zero epoch salt is configured.
func (rl *RevocationList) HasEpochSalt() bool {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	return rl.epochSalt != [32]byte{}
}

// Add adds a credential ID to the revocation list
func (rl *RevocationList) Add(credID [32]byte) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.creds[credID] = true
}

// Remove removes a credential ID from the revocation list (unrevoke)
func (rl *RevocationList) Remove(credID [32]byte) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.creds, credID)
}

// ReplaceAll replaces the revocation list contents with provided tags.
func (rl *RevocationList) ReplaceAll(tags [][32]byte) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.creds = make(map[[32]byte]bool, len(tags))
	for _, tag := range tags {
		rl.creds[tag] = true
	}
}

// Contains checks if a credential ID is in the revocation list
func (rl *RevocationList) Contains(credID [32]byte) bool {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	return rl.creds[credID]
}

// Size returns the number of revoked credentials
func (rl *RevocationList) Size() int {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	return len(rl.creds)
}

// GetAll returns all revoked credential IDs
func (rl *RevocationList) GetAll() [][32]byte {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	result := make([][32]byte, 0, len(rl.creds))
	for credID := range rl.creds {
		result = append(result, credID)
	}
	return result
}
