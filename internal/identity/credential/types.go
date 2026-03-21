package credential

import (
	"github.com/cloudflare/circl/ecc/bls12381"
)

// Credential represents an anonymous credential issued to a user.
// Structure: cred_i = (k_i, attr_i, sigma_i, pp)
type Credential struct {
	// SecretKey is the 256-bit secret scalar k_i (stored encrypted)
	SecretKey [32]byte
	// KeyCommitment is a public commitment to the secret key: K = k_i * G1
	KeyCommitment *bls12381.G1

	// Attributes are optional byte array encoding authorization level, expiration, etc.
	Attributes []byte

	// MessageHash is the 32-byte hash that was signed: HashToScalar(K||expiry||attrs, DST_UMPC_CRED)
	MessageHash [32]byte

	// Signature is the PS signature (two G1 points)
	Signature PSSignature

	// PublicParams contains issuer public key for verification
	PublicParams PublicParams

	// IssuerID is SHA-256 hash of issuer public key bytes
	IssuerID [32]byte

	// ExpiryTime is Unix timestamp (0 if no expiry)
	ExpiryTime int64

	// CredentialID is SHA256(K_i || salt || DST_REVOKE) for revocation
	CredentialID [32]byte
}

// PSSignature represents a Pointcheval-Sanders signature.
// Two G1 points: sigma1 = h, sigma2 = (x + y*m)*h
type PSSignature struct {
	Sigma1 *bls12381.G1
	Sigma2 *bls12381.G1
}

// PublicParams contains the issuer's PS public key for credential verification.
// PS public key: (X, Y) = (x*G2, y*G2)
type PublicParams struct {
	IssuerPublicX *bls12381.G2
	IssuerPublicY *bls12381.G2
}

// EncryptedCredential represents a credential stored in encrypted form
type EncryptedCredential struct {
	EncryptedSecretKey []byte
	KeyCommitment      *bls12381.G1
	Nonce              []byte
	Salt               []byte
	Attributes         []byte
	MessageHash        [32]byte
	Signature          PSSignature
	PublicParams       PublicParams
	IssuerID           [32]byte
	ExpiryTime         int64
	CredentialID       [32]byte
}
