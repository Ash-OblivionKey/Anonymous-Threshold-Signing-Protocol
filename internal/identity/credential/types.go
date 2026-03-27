// Package credential — core data types for TSIG anonymous credentials.
//
// # Credential structure
//
// A credential cred_i = (k_i, attr_i, sigma_i, pp) consists of:
//
//   SecretKey (k_i)  — a 256-bit random scalar known only to the holder.
//   KeyCommitment (K) — k_i·G1 (public, committed in the PS message m).
//   Attributes       — application-defined byte string (e.g. role, access level).
//   MessageHash (m)  — HashToScalar(K ‖ expiry ‖ attrs, DST_TSIG_CRED).
//   Signature (σ)    — PS16 signature (sigma1, sigma2) by the issuer's (X, Y).
//   PublicParams     — issuer's BLS12-381 G2 public key components X and Y.
//   CredentialID     — SHA-256(K ‖ salt ‖ DST_REVOKE), used as the SMT leaf key.
//   IssuerID         — SHA-256(X_bytes ‖ Y_bytes), for multi-issuer disambiguation.
//
// # Storage
//
// Credentials are stored encrypted: AES-256-GCM with a PBKDF2-SHA256 key.
// Only SecretKey is encrypted; attributes and signature are stored plaintext
// (see credential.go EncryptCredential design note).
//
// # Revocation
//
// Each credential has a CredentialID that is inserted into the SMT revocation
// list when the credential is revoked.  The holder proves non-revocation by
// providing an SMT non-membership proof (see revocation_smt.go).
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

	// Attributes holds the encoded credential attributes blob.
	// Layout: KeyShareIndex (4 B, big-endian) | SigningGroupID (32 B) | appAttrs (variable).
	// Use EncodePolicyAttrs / DecodePolicyAttrs to read and write the policy prefix.
	Attributes []byte

	// KeyShareIndex is the holder's index in the t-of-n FROST signing group.
	// Mirrored from the first 4 bytes of Attributes for direct access.
	KeyShareIndex uint32

	// SigningGroupID identifies the FROST threshold group this credential
	// authorises the holder to participate in.
	// Mirrored from bytes 4–35 of Attributes for direct access.
	SigningGroupID [32]byte

	// MessageHash is the 32-byte hash that was signed: HashToScalar(K||expiry||attrs, DST_TSIG_CRED)
	// attrs here is the full encoded Attributes blob (policy prefix + appAttrs).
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
	KeyShareIndex      uint32
	SigningGroupID     [32]byte
	MessageHash        [32]byte
	Signature          PSSignature
	PublicParams       PublicParams
	IssuerID           [32]byte
	ExpiryTime         int64
	CredentialID       [32]byte
}
