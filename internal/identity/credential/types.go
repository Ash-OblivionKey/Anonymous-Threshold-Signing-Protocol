// Package credential — core data types for TSIG anonymous credentials.
//
// # Credential structure
//
// A credential cred_i = (k_i, attr_i, sigma_i, pp) consists of:
//
//   SecretKey (k_i)  — a 256-bit random scalar known only to the holder.
//   KeyCommitment (K) — derived on demand as k_i·G1 (not persisted).
//   Attributes       — application-defined byte string (e.g. role, access level).
//   MessageHash (m)  — credential message scalar (legacy m or Path-B m2).
//   Signature (σ)    — PS16 signature (sigma1, sigma2) by the issuer's (X, Y).
//   PublicParams     — issuer's BLS12-381 G2 public key components X and Y.
//   CredentialID     — SHA-256(k ‖ salt ‖ DST_REVOKE), used as the SMT leaf key.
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

	// CredentialID is SHA256(k_i || salt || DST_REVOKE) for revocation
	CredentialID [32]byte
}

// PSSignature represents a Pointcheval-Sanders signature.
// Two G1 points: sigma1 = h, sigma2 = (x + y*m)*h
type PSSignature struct {
	Sigma1 *bls12381.G1
	Sigma2 *bls12381.G1
}

// PublicParams contains issuer public key material for credential verification.
//
// Legacy single-attribute path:
//   (X, Y) = (x*G2, y*G2)
//
// Path B 2-attribute path:
//   (X, Y1, Y2) = (x*G2, y1*G2, y2*G2)
type PublicParams struct {
	IssuerPublicX *bls12381.G2
	// IssuerPublicY is the legacy single-attribute key component.
	// It is retained for backward compatibility while Path B migrates.
	IssuerPublicY *bls12381.G2
	// IssuerPublicY1 and IssuerPublicY2 are used by the Path B 2-attribute PS flow.
	IssuerPublicY1 *bls12381.G2
	IssuerPublicY2 *bls12381.G2
}

// EncryptedCredential represents a credential whose secret key is encrypted
// at rest using AES-256-GCM with a PBKDF2-SHA256-derived key.
//
// # What is and is not encrypted
//
// Only EncryptedSecretKey carries ciphertext (the 32-byte scalar k, encrypted
// under the user's master password).  All other fields —
// Attributes, Signature, PublicParams, etc. — are stored in plaintext.
//
// This is intentional: the public fields appear verbatim in ZK proofs and
// admission messages anyway, so encrypting them would provide no additional
// confidentiality.  The secret key k is the only field whose exposure would
// break anonymity (k uniquely identifies the holder across sessions via K=k·G1).
type EncryptedCredential struct {
	EncryptedSecretKey []byte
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

// IssuanceProof is a Schnorr proof of knowledge of k for K = k*G1.
type IssuanceProof struct {
	Commitment *bls12381.G1
	Response   *bls12381.Scalar
}

// IssuanceRequest is the signer-to-issuer request in Path B blind issuance.
type IssuanceRequest struct {
	KeyCommitment  *bls12381.G1
	Proof          IssuanceProof
	Attributes     []byte
	ExpiryTime     int64
	KeyShareIndex  uint32
	SigningGroupID [32]byte
}
