// Package credential provides credential issuance, storage, and verification
// using Pointcheval-Sanders (PS) signatures on BLS12-381.
package credential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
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

// IssueCredentialRequest creates a Path B blind-issuance request from signer to issuer.
//
// The signer proves knowledge of k in K = k*G1 via Schnorr PoK under DST_ISSUANCE_POK.
func IssueCredentialRequest(
	secretKey [32]byte,
	attributes []byte,
	expiryTime int64,
	keyShareIndex uint32,
	signingGroupID [32]byte,
) (*IssuanceRequest, error) {
	k, err := classical.ScalarFromBytes(secretKey[:])
	if err != nil {
		return nil, fmt.Errorf("invalid secret key: %w", err)
	}

	K := classical.ScalarMult(k, classical.G1Generator())
	encodedAttrs := EncodePolicyAttrs(keyShareIndex, signingGroupID, attributes)

	r, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	R := classical.ScalarMult(r, classical.G1Generator())
	c, err := issuancePoKChallenge(K, R, encodedAttrs, expiryTime)
	if err != nil {
		return nil, err
	}
	ck := &classical.Scalar{}
	ck.Mul(c, k)
	s := &classical.Scalar{}
	s.Add(r, ck)

	return &IssuanceRequest{
		KeyCommitment:  K,
		Proof:          IssuanceProof{Commitment: R, Response: s},
		Attributes:     encodedAttrs,
		ExpiryTime:     expiryTime,
		KeyShareIndex:  keyShareIndex,
		SigningGroupID: signingGroupID,
	}, nil
}

// IssueCredentialSign is the issuer-side blind signing step for Path B.
func IssueCredentialSign(kp *classical.PSKeyPair2, req *IssuanceRequest) (*classical.PSSignature, error) {
	if kp == nil || req == nil {
		return nil, errors.New("key pair and request cannot be nil")
	}
	if req.KeyCommitment == nil || req.Proof.Commitment == nil || req.Proof.Response == nil {
		return nil, errors.New("issuance request is missing required proof fields")
	}

	ok, err := verifyIssuancePoK(req)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("issuance proof verification failed")
	}

	m2Input, err := BuildAttributeMessageInput(req.ExpiryTime, req.Attributes)
	if err != nil {
		return nil, err
	}
	m2, err := classical.HashToScalar(m2Input, []byte(common.DST_TSIG_ATTR))
	if err != nil {
		return nil, err
	}
	return classical.PSBlindSign2(kp, req.KeyCommitment, m2)
}

// IssueCredentialFinalize is the signer-side finalization step for Path B.
func IssueCredentialFinalize(
	secretKey [32]byte,
	sig *classical.PSSignature,
	kp2pub *classical.PSKeyPair2Public,
	attributes []byte,
	expiryTime int64,
) (*Credential, error) {
	if sig == nil || kp2pub == nil {
		return nil, errors.New("signature and public key cannot be nil")
	}
	if kp2pub.PublicX == nil || kp2pub.PublicY1 == nil || kp2pub.PublicY2 == nil {
		return nil, errors.New("incomplete issuer public key")
	}

	k, err := classical.ScalarFromBytes(secretKey[:])
	if err != nil {
		return nil, fmt.Errorf("invalid secret key: %w", err)
	}

	m2Input, err := BuildAttributeMessageInput(expiryTime, attributes)
	if err != nil {
		return nil, err
	}
	m2, err := classical.HashToScalar(m2Input, []byte(common.DST_TSIG_ATTR))
	if err != nil {
		return nil, err
	}

	kp2 := &classical.PSKeyPair2{
		PublicX:  kp2pub.PublicX,
		PublicY1: kp2pub.PublicY1,
		PublicY2: kp2pub.PublicY2,
	}
	if !classical.PSVerifyBlind2(sig, kp2, k, m2) {
		return nil, errors.New("blind signature verification failed")
	}

	issuerID, err := computeIssuerID2(kp2)
	if err != nil {
		return nil, err
	}
	m2Bytes, err := classical.ScalarToBytes(m2)
	if err != nil {
		return nil, fmt.Errorf("m2 scalar serialization: %w", err)
	}
	credID, err := ComputeRevocationIDFromSecret(secretKey)
	if err != nil {
		return nil, err
	}

	var shareIdx uint32
	var groupID [32]byte
	if idx, gid, _, ok := DecodePolicyAttrs(attributes); ok {
		shareIdx = idx
		groupID = gid
	}

	return &Credential{
		SecretKey:      secretKey,
		Attributes:     attributes,
		KeyShareIndex:  shareIdx,
		SigningGroupID: groupID,
		MessageHash:    m2Bytes,
		Signature:      PSSignature{Sigma1: sig.Sigma1, Sigma2: sig.Sigma2},
		PublicParams: PublicParams{
			IssuerPublicX:  kp2pub.PublicX,
			IssuerPublicY1: kp2pub.PublicY1,
			IssuerPublicY2: kp2pub.PublicY2,
		},
		IssuerID:     issuerID,
		ExpiryTime:   expiryTime,
		CredentialID: credID,
	}, nil
}

// IssueCredential issues an anonymous credential to a user.
// Input: issuer key pair, userID (see note), attributes, expiry,
// and policy fields (keyShareIndex, signingGroupID) that bind the holder to a
// specific FROST signing group and share index.
//
// userID is intentionally NOT bound into the issued credential. Binding a
// real-world identity into the PS signature would undermine unlinkability: any
// verifier who knows the user's identity could trivially link all sessions.
// The issuer is responsible for out-of-band identity verification before
// calling this function; the credential itself is anonymous by design.
//
// Policy fields are encoded as a 36-byte prefix in the stored Attributes blob
// (see EncodePolicyAttrs) and are included in the PS-signed message m so that
// the issuer's signature commits to group membership.
//
// Pass keyShareIndex=0 and signingGroupID=[32]byte{} for credentials that do
// not carry explicit policy binding (e.g. tests and dev tooling).
func IssueCredential(
	issuerKeyPair *classical.PSKeyPair,
	_ []byte, // userID: verified out-of-band by the issuer; not bound into the credential (see above)
	attributes []byte,
	expiryTime int64,
	keyShareIndex uint32,
	signingGroupID [32]byte,
) (*Credential, error) {
	return IssueCredentialLegacy(issuerKeyPair, nil, attributes, expiryTime, keyShareIndex, signingGroupID)
}

// IssueCredentialLegacy is the pre-Path-B issuance flow retained for compatibility.
func IssueCredentialLegacy(
	issuerKeyPair *classical.PSKeyPair,
	_ []byte,
	attributes []byte,
	expiryTime int64,
	keyShareIndex uint32,
	signingGroupID [32]byte,
) (*Credential, error) {
	if issuerKeyPair == nil {
		return nil, errors.New("issuer key pair cannot be nil")
	}

	// Step 1: Generate secret key k_i (256-bit random scalar)
	secretKey, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	secretKeyBytesArray, err := classical.ScalarToBytes(secretKey)
	if err != nil {
		return nil, fmt.Errorf("secret key scalar serialization: %w", err)
	}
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

	// Step 3: Encode policy fields into the attrs blob and compute
	// m_i = HashToScalar(K || expiry || encodedAttrs, DST_TSIG_CRED).
	// The 36-byte policy prefix (KeyShareIndex || SigningGroupID) is prepended to
	// application attributes so the issuer's signature binds group membership.
	encodedAttrs := EncodePolicyAttrs(keyShareIndex, signingGroupID, attributes)
	messageInput, err := BuildCredentialMessageInput(keyCommitmentBytes[:48], encodedAttrs, expiryTime)
	if err != nil {
		return nil, err
	}
	message, err := classical.HashToScalar(messageInput, []byte(common.DST_TSIG_CRED))
	if err != nil {
		return nil, err
	}

	// Step 4: Sign message using PS signature
	psSig, err := classical.PSSign(issuerKeyPair, message)
	if err != nil {
		return nil, err
	}

	// Step 5: Compute credential ID for revocation
	credID, err := ComputeRevocationIDFromSecret(secretKeyBytes)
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
	messageBytes, err := classical.ScalarToBytes(message)
	if err != nil {
		return nil, fmt.Errorf("message scalar serialization: %w", err)
	}
	cred := &Credential{
		SecretKey:      secretKeyBytes,
		Attributes:     encodedAttrs,
		KeyShareIndex:  keyShareIndex,
		SigningGroupID: signingGroupID,
		MessageHash:    messageBytes,
		Signature:      PSSignature{Sigma1: psSig.Sigma1, Sigma2: psSig.Sigma2},
		PublicParams:   publicParams,
		IssuerID:       issuerID,
		ExpiryTime:     expiryTime,
		CredentialID:   credID,
	}

	return cred, nil
}

// VerifyCredential verifies that a credential is valid.
// The second parameter (userID) is intentionally ignored for the same anonymity
// reason as in IssueCredential: the credential does not bind a real-world identity.
func VerifyCredential(cred *Credential, _ []byte /* userID: not bound in credential */) (bool, error) {
	if cred == nil {
		return false, errors.New("credential cannot be nil")
	}

	if cred.ExpiryTime > 0 && time.Now().Unix() > cred.ExpiryTime {
		return false, errors.New("credential has expired")
	}

	// Derive K = k·G locally — do NOT write back to cred so that VerifyCredential
	// has no observable side effects on the caller's struct.
	// Credential no longer stores KeyCommitment; we always recompute from SecretKey.
	secretScalar, err := classical.ScalarFromBytes(cred.SecretKey[:])
	if err != nil {
		return false, errors.New("credential missing valid secret key")
	}
	keyCommitment := classical.ScalarMult(secretScalar, classical.G1Generator())
	keyCommitmentBytes, err := classical.G1ToBytes(keyCommitment)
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
	message, err := classical.HashToScalar(messageInput, []byte(common.DST_TSIG_CRED))
	if err != nil {
		return false, err
	}

	messageBytes, err := classical.ScalarToBytes(message)
	if err != nil {
		return false, fmt.Errorf("message scalar serialization: %w", err)
	}
	if cred.MessageHash != [32]byte{} {
		if cred.MessageHash != messageBytes {
			return false, errors.New("credential message hash mismatch (attributes/expiry differ from issuance)")
		}
	}

	// Verify that the struct's policy fields are consistent with the encoded attrs blob.
	if idx, gid, _, ok := DecodePolicyAttrs(cred.Attributes); ok {
		if idx != cred.KeyShareIndex {
			return false, errors.New("credential KeyShareIndex inconsistent with encoded attributes")
		}
		if gid != cred.SigningGroupID {
			return false, errors.New("credential SigningGroupID inconsistent with encoded attributes")
		}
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

// DeriveKeyCommitmentFromSecret derives K = k*G1 from a credential secret key.
func DeriveKeyCommitmentFromSecret(secretKey [32]byte) (*classical.G1, error) {
	secretScalar, err := classical.ScalarFromBytes(secretKey[:])
	if err != nil {
		return nil, fmt.Errorf("invalid credential secret key: %w", err)
	}
	return classical.ScalarMult(secretScalar, classical.G1Generator()), nil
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

func computeIssuerID2(kp *classical.PSKeyPair2) ([32]byte, error) {
	var id [32]byte
	xBytes, err := classical.G2ToBytes(kp.PublicX)
	if err != nil {
		return id, fmt.Errorf("failed to serialize issuer public key X: %w", err)
	}
	y1Bytes, err := classical.G2ToBytes(kp.PublicY1)
	if err != nil {
		return id, fmt.Errorf("failed to serialize issuer public key Y1: %w", err)
	}
	y2Bytes, err := classical.G2ToBytes(kp.PublicY2)
	if err != nil {
		return id, fmt.Errorf("failed to serialize issuer public key Y2: %w", err)
	}
	h := sha256.New()
	h.Write(xBytes)
	h.Write(y1Bytes)
	h.Write(y2Bytes)
	copy(id[:], h.Sum(nil))
	return id, nil
}

func issuancePoKChallenge(K, R *classical.G1, attrs []byte, expiryTime int64) (*classical.Scalar, error) {
	if K == nil || R == nil {
		return nil, errors.New("K and R cannot be nil")
	}
	kBytes, err := classical.G1ToBytes(K)
	if err != nil {
		return nil, err
	}
	rBytes, err := classical.G1ToBytes(R)
	if err != nil {
		return nil, err
	}
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], uint64(expiryTime))
	var attrLen [4]byte
	binary.BigEndian.PutUint32(attrLen[:], uint32(len(attrs)))
	input := make([]byte, 0, len(kBytes)+len(rBytes)+8+4+len(attrs))
	input = append(input, kBytes...)
	input = append(input, rBytes...)
	input = append(input, exp[:]...)
	input = append(input, attrLen[:]...)
	input = append(input, attrs...)
	return classical.HashToScalar(input, []byte(common.DST_ISSUANCE_POK))
}

func verifyIssuancePoK(req *IssuanceRequest) (bool, error) {
	c, err := issuancePoKChallenge(req.KeyCommitment, req.Proof.Commitment, req.Attributes, req.ExpiryTime)
	if err != nil {
		return false, err
	}
	lhs := classical.ScalarMult(req.Proof.Response, classical.G1Generator())
	cK := classical.ScalarMult(c, req.KeyCommitment)
	rhs := classical.G1Add(req.Proof.Commitment, cK)
	lhsBytes, err := classical.G1ToBytes(lhs)
	if err != nil {
		return false, err
	}
	rhsBytes, err := classical.G1ToBytes(rhs)
	if err != nil {
		return false, err
	}
	return len(lhsBytes) == len(rhsBytes) && subtle.ConstantTimeCompare(lhsBytes, rhsBytes) == 1, nil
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

	// Create encrypted credential.
	//
	// DESIGN NOTE: Only the secret key (k_i) is encrypted with AES-256-GCM.
	// Attributes, the PS signature, and the issuer public key are stored in
	// plaintext because:
	//   - They must be presented to the verifier anyway (they appear in the
	//     Fiat–Shamir challenge bound to the credential).
	//   - Encrypting them would require the holder to decrypt before every proof,
	//     adding latency without a meaningful privacy gain.
	//
	// If attributes contain sensitive PII and the storage medium is untrusted,
	// callers should encrypt the EncryptedCredential struct as a whole (e.g.
	// with envelope encryption) before persisting it.
	encCred := &EncryptedCredential{
		EncryptedSecretKey: encryptedSecretKey,
		Nonce:              nonce,
		Salt:               salt,
		Attributes:         cred.Attributes,
		KeyShareIndex:      cred.KeyShareIndex,
		SigningGroupID:     cred.SigningGroupID,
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
		SecretKey:      secretKey,
		Attributes:     encCred.Attributes,
		KeyShareIndex:  encCred.KeyShareIndex,
		SigningGroupID: encCred.SigningGroupID,
		MessageHash:    encCred.MessageHash,
		Signature:      encCred.Signature,
		PublicParams:   encCred.PublicParams,
		IssuerID:       encCred.IssuerID,
		ExpiryTime:     encCred.ExpiryTime,
		CredentialID:   encCred.CredentialID,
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

// ComputeRevocationIDFromSecret computes rev_tag = SHA256(k || salt || DST_REVOKE),
// where k is the 32-byte credential secret key encoding.
func ComputeRevocationIDFromSecret(secretKey [32]byte) ([32]byte, error) {
	return computeRevocationTagSHA256(secretKey[:], [32]byte{}), nil
}

// ComputeRevocationIDFromSecretWithSalt computes rev_tag = SHA256(k || salt || DST_REVOKE)
// for an epoch-salted revocation list.
func ComputeRevocationIDFromSecretWithSalt(secretKey [32]byte, salt [32]byte) ([32]byte, error) {
	return computeRevocationTagSHA256(secretKey[:], salt), nil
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
	h.Write([]byte(common.DST_TSIG_REVOKE))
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
