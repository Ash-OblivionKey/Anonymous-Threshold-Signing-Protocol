// Package zkproof implements the three Sigma-protocol ZK proofs that underpin
// TSIG participant authentication:
//
//   pi_cred  — Proof of credential possession (credential.go)
//              Shows: holder knows k s.t. K = k·G1 and sigma is a valid PS
//              signature on m = HashToScalar(K‖expiry‖attrs).
//
//   pi_deriv — Proof of pseudonym derivation (derivation.go)
//              Shows: same k used in K = k·G1 and pid = k·H_sid.
//
//   pi_unique — Proof of pseudonym uniqueness (uniqueness.go)
//               Proves the SAME DLog-equality statement as π_deriv
//               (pid = k·H_sid ∧ K = k·G1) with a distinct Fiat–Shamir DST.
//               A different DST does not produce a stronger proof: it does NOT
//               add soundness beyond π_deriv.  Sybil resistance within a session
//               is enforced by the coordinator's duplicate-pseudonym check, not
//               by a cryptographically stronger statement here.
//
// All three proofs use the Fiat-Shamir transform (sigma.go) with
// HashToScalar (BLS12-381 scalar field, RFC 9380, 48-byte expand_message_xmd)
// for the challenge, giving 128-bit soundness under the discrete-log assumption.
//
// Non-revocation proofs (nonrevocation.go / nonrevocation_zk.go) are compiled
// separately as a Groth16 SNARK over the Sparse Merkle Tree (revocation_smt.go).
package zkproof

import (
	"crypto/subtle"
	"errors"

	"github.com/cloudflare/circl/ecc/bls12381"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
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

// VerifyZKProof verifies the complete ZK proof bundle for a TSIG participant.
//
// It performs the following checks in order:
//
//  1. VerifyCredProof  — PS proof of knowledge: prover knows m s.t. sigma' is
//     a valid PS sig on m = Hash(K ‖ expiry ‖ attrs).
//  2. VerifyDerivProof — DLog equality: same k used in K = k·G1 and pid = k·H_sid.
//  3. VerifyUniqueProof — same statement with independent Fiat–Shamir DST.
//  4. Key binding: the KeyCommitment (K) embedded in all three proofs must be
//     identical.  Without this check an adversary could present CredProof for K₁
//     with DerivProof for K₂, and each proof would pass in isolation.
//  5. VerifyNonRevProof — Groth16 SMT non-membership proof when the session
//     revocation list is non-empty; the proof is required in that case.
func VerifyZKProof(
	bundle *ZKProof,
	pid *classical.G1,
	issuerKP *classical.PSKeyPair,
	revocationList *credential.RevocationList,
	sessionID []byte,
	attributes []byte,
	expiryTime int64,
) (bool, error) {
	if bundle == nil {
		return false, errors.New("VerifyZKProof: bundle is nil")
	}

	// ── Step 1: credential possession ────────────────────────────────────────
	credOK, err := VerifyCredProof(&bundle.CredProof, pid, issuerKP, sessionID, attributes, expiryTime)
	if err != nil {
		return false, err
	}
	if !credOK {
		return false, errors.New("VerifyZKProof: credential proof failed")
	}

	// ── Step 2: pseudonym derivation ──────────────────────────────────────────
	derivOK, err := VerifyDerivProof(&bundle.DerivProof, pid, sessionID)
	if err != nil {
		return false, err
	}
	if !derivOK {
		return false, errors.New("VerifyZKProof: derivation proof failed")
	}

	// ── Step 3: pseudonym uniqueness ──────────────────────────────────────────
	uniqueOK, err := VerifyUniqueProof(&bundle.UniqueProof, pid, sessionID)
	if err != nil {
		return false, err
	}
	if !uniqueOK {
		return false, errors.New("VerifyZKProof: uniqueness proof failed")
	}

	// ── Step 4: cross-proof key binding ───────────────────────────────────────
	// All three proofs must embed the same K = k·G1.  Without this check an
	// attacker can mix proofs from different keys.
	if bundle.CredProof.KeyCommitment == nil ||
		bundle.DerivProof.KeyCommitment == nil ||
		bundle.UniqueProof.KeyCommitment == nil {
		return false, errors.New("VerifyZKProof: one or more proofs missing KeyCommitment")
	}
	credKBytes, err := classical.G1ToBytes(bundle.CredProof.KeyCommitment)
	if err != nil {
		return false, errors.New("VerifyZKProof: failed to serialize CredProof.KeyCommitment")
	}
	derivKBytes, err := classical.G1ToBytes(bundle.DerivProof.KeyCommitment)
	if err != nil {
		return false, errors.New("VerifyZKProof: failed to serialize DerivProof.KeyCommitment")
	}
	uniqueKBytes, err := classical.G1ToBytes(bundle.UniqueProof.KeyCommitment)
	if err != nil {
		return false, errors.New("VerifyZKProof: failed to serialize UniqueProof.KeyCommitment")
	}
	if subtle.ConstantTimeCompare(credKBytes, derivKBytes) != 1 {
		return false, errors.New("VerifyZKProof: KeyCommitment mismatch between CredProof and DerivProof")
	}
	if subtle.ConstantTimeCompare(credKBytes, uniqueKBytes) != 1 {
		return false, errors.New("VerifyZKProof: KeyCommitment mismatch between CredProof and UniqueProof")
	}

	// ── Step 5: non-revocation ───────────────────────────────────────────────
	if revocationList != nil && revocationList.Size() > 0 {
		if bundle.NonRevProof == nil {
			return false, errors.New("VerifyZKProof: non-revocation proof required when revocation list is non-empty")
		}
		nrOK, err := VerifyNonRevProof(bundle.NonRevProof, bundle.CredProof.KeyCommitment, revocationList)
		if err != nil {
			return false, err
		}
		if !nrOK {
			return false, errors.New("VerifyZKProof: non-revocation proof failed")
		}
	}

	return true, nil
}
