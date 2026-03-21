package zkproof

import (
	"github.com/cloudflare/circl/ecc/bls12381"
)

// Proof represents a Sigma protocol proof with Fiat-Shamir transformation.
//
// Used by pi_cred (credential possession), pi_deriv (derivation), pi_unique (uniqueness).
// Not all fields are populated in every proof -- which fields are used depends on the proof type.
type Proof struct {
	// Commitment1 is a G1 commitment: u*H_sid for pi_deriv/pi_unique
	Commitment1 *bls12381.G1

	// CommitmentKey is u*G1 for pi_deriv/pi_unique (proves same k in K and pid)
	CommitmentKey *bls12381.G1

	// KeyCommitment is K = k*G1 (all proofs)
	KeyCommitment *bls12381.G1

	// CommitmentGT is a GT commitment A = e(sigma1', u*Y) for pi_cred
	CommitmentGT *bls12381.Gt

	// Response1 is the primary scalar response (all proofs)
	Response1 *bls12381.Scalar

	// MessageHash encodes m = HashToScalar(K || expiry || attrs); verifier recomputes and checks before PSVerify + Schnorr (pi_cred).
	MessageHash [32]byte

	// CredentialExpiry and CredentialAttributes are the issuance-time expiry and attributes (pi_cred only).
	// They must match the verifier-supplied values and are included in the Fiat–Shamir challenge input.
	CredentialExpiry     int64
	CredentialAttributes []byte

	// RandomizedSig is the randomized PS signature (pi_cred only)
	RandomizedSig *PSSignatureProof
}

// PSSignatureProof represents a randomized PS signature used in proofs.
type PSSignatureProof struct {
	Sigma1 *bls12381.G1
	Sigma2 *bls12381.G1
}

// NonRevProof represents a non-revocation proof.
// EpochSalt must match RevocationList.EpochSalt (coordinator-published epoch for tag derivation).
type NonRevProof struct {
	EpochSalt  [32]byte
	MerkleRoot [32]byte
	ZKProof    []byte
}

// ZKProof represents the complete ZK proof bundle.
// Contains: pi_cred (credential), pi_deriv (derivation), pi_unique (uniqueness).
type ZKProof struct {
	CredProof   Proof
	DerivProof  Proof
	UniqueProof Proof
	NonRevProof *NonRevProof
}

// PublicInputs contains public information needed for proof verification.
type PublicInputs struct {
	Pseudonym     *bls12381.G1
	SessionID     []byte
	IssuerPublicX *bls12381.G2
	IssuerPublicY *bls12381.G2
	PublicParams  interface{}
}
