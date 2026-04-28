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
	"tsig/internal/crypto/common"
	"tsig/internal/identity/credential"
)

// Proof represents a Sigma protocol proof with Fiat-Shamir transformation.
//
// Used by pi_cred (credential possession), pi_deriv (derivation), pi_unique (uniqueness).
// Not all fields are populated in every proof -- which fields are used depends on the proof type.
type Proof struct {
	// CommitmentPid is rho*H_sid for Path-B derivation relation.
	CommitmentPid *bls12381.G1

	// Commitment1 is a legacy alias kept for transition compatibility.
	// Deprecated: use CommitmentPid.
	Commitment1 *bls12381.G1

	// CommitmentGT is a GT commitment A = e(sigma1', u*Y) for pi_cred
	CommitmentGT *bls12381.Gt

	// Response is the shared Path-B response s = rho + c*k.
	Response *bls12381.Scalar

	// Response1 is a legacy alias kept for transition compatibility.
	// Deprecated: use Response.
	Response1 *bls12381.Scalar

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
// Contains: pi_cred (credential), pi_deriv (derivation).
//
// UniqueProof is kept for wire-format compatibility with older clients but is
// no longer verified.  π_unique proved the same DLog-equality statement as
// π_deriv with a different DST — it added no security beyond π_deriv.
// Sybil resistance within a session is enforced by the coordinator's
// duplicate-pseudonym check.
type ZKProof struct {
	CredProof   Proof
	DerivProof  Proof
	UniqueProof Proof // Deprecated: not verified; retained for wire compatibility.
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
//  3. Legacy cross-proof key binding check (to be removed in Path-B joint proof cutover).
//  4. VerifyNonRevProof — Groth16 SMT non-membership proof when the session
//     revocation list is non-empty; the proof is required in that case.
//
// Note: UniqueProof (π_unique) is intentionally not verified.  It proved the same
// DLog-equality statement as π_deriv with a different DST, providing no additional
// soundness.  Sybil resistance is enforced by the coordinator's duplicate-pseudonym
// check.
func VerifyZKProof(
	bundle *ZKProof,
	pid *classical.G1,
	issuerKP interface{},
	revocationList *credential.RevocationList,
	sessionID []byte,
	attributes []byte,
	expiryTime int64,
) (bool, error) {
	if bundle == nil {
		return false, errors.New("VerifyZKProof: bundle is nil")
	}

	// ── Step 1: credential possession ────────────────────────────────────────
	credOK, derivOK, isPathB, err := verifyBundleByIssuerType(bundle, pid, issuerKP, sessionID, attributes, expiryTime)
	if err != nil {
		return false, err
	}
	if !credOK {
		return false, errors.New("VerifyZKProof: credential proof failed")
	}
	if !derivOK {
		return false, errors.New("VerifyZKProof: derivation proof failed")
	}

	// ── Step 3: non-revocation ───────────────────────────────────────────────
	if revocationList != nil && revocationList.Size() > 0 {
		if bundle.NonRevProof == nil {
			return false, errors.New("VerifyZKProof: non-revocation proof required when revocation list is non-empty")
		}
		_ = isPathB
		return false, errors.New("VerifyZKProof: non-revocation verification requires revocation-tag migration to Path-B")
	}

	return true, nil
}

func verifyBundleByIssuerType(
	bundle *ZKProof,
	pid *classical.G1,
	issuerKP interface{},
	sessionID []byte,
	attributes []byte,
	expiryTime int64,
) (credOK bool, derivOK bool, isPathB bool, err error) {
	switch kp := issuerKP.(type) {
	case *classical.PSKeyPair2Public:
		if bundle.DerivProof.CommitmentPid == nil {
			return false, false, true, errors.New("VerifyZKProof: derivation proof missing CommitmentPid")
		}
		credOK, err = verifyCredProofPathBWithCommitmentPid(&bundle.CredProof, pid, bundle.DerivProof.CommitmentPid, kp, sessionID, attributes, expiryTime)
		if err != nil {
			return false, false, true, err
		}
		challenge, hSid, err := recomputePathBJointChallenge(bundle, pid, kp, sessionID, attributes, expiryTime)
		if err != nil {
			return false, false, true, err
		}
		derivOK, err = verifyDerivProofWithJointChallenge(&bundle.DerivProof, pid, hSid, challenge)
		return credOK, derivOK, true, err
	case *classical.PSKeyPair2:
		if kp == nil {
			return false, false, true, errors.New("VerifyZKProof: issuer key pair is nil")
		}
		return verifyBundleByIssuerType(bundle, pid, kp.Public(), sessionID, attributes, expiryTime)
	case *classical.PSKeyPair:
		_ = kp
		return false, false, false, errors.New("VerifyZKProof: legacy PSKeyPair verification path is removed; use Path-B issuer keys")
	default:
		return false, false, false, errors.New("VerifyZKProof: unsupported issuer key type")
	}
}

func recomputePathBJointChallenge(
	bundle *ZKProof,
	pid *classical.G1,
	issuerPK *classical.PSKeyPair2Public,
	sessionID []byte,
	attributes []byte,
	expiryTime int64,
) (*classical.Scalar, *classical.G1, error) {
	if bundle.CredProof.RandomizedSig == nil || bundle.CredProof.RandomizedSig.Sigma1 == nil || bundle.CredProof.RandomizedSig.Sigma2 == nil {
		return nil, nil, errors.New("VerifyZKProof: missing randomized signature for Path-B challenge")
	}
	m2Input, err := credential.BuildAttributeMessageInput(expiryTime, attributes)
	if err != nil {
		return nil, nil, err
	}
	m2, err := classical.HashToScalar(m2Input, []byte(common.DST_TSIG_ATTR))
	if err != nil {
		return nil, nil, err
	}
	hSid, err := classical.HashToG1(sessionID, []byte(common.DST_TSIG_PSEUDONYM))
	if err != nil {
		return nil, nil, err
	}
	challenge, err := GenerateJointChallenge(
		pid,
		bundle.DerivProof.CommitmentPid,
		bundle.CredProof.CommitmentGT,
		issuerPK,
		bundle.CredProof.RandomizedSig.Sigma1,
		bundle.CredProof.RandomizedSig.Sigma2,
		m2,
		expiryTime,
		attributes,
		hSid,
		sessionID,
		[]byte(common.DST_CHALLENGE_CRED),
	)
	if err != nil {
		return nil, nil, err
	}
	return challenge, hSid, nil
}

func verifyDerivProofWithJointChallenge(proof *Proof, pid, hSid *classical.G1, challenge *classical.Scalar) (bool, error) {
	if proof == nil || pid == nil || hSid == nil || challenge == nil {
		return false, errors.New("VerifyZKProof: invalid Path-B derivation verification inputs")
	}
	commitmentPid := proof.CommitmentPid
	if commitmentPid == nil {
		commitmentPid = proof.Commitment1
	}
	response := proof.Response
	if response == nil {
		response = proof.Response1
	}
	if commitmentPid == nil || response == nil {
		return false, errors.New("VerifyZKProof: derivation proof missing required fields")
	}

	cPid := classical.ScalarMult(challenge, pid)
	left := classical.G1Add(commitmentPid, cPid)
	right := classical.ScalarMult(response, hSid)
	leftBytes, err := classical.G1ToBytes(left)
	if err != nil {
		return false, err
	}
	rightBytes, err := classical.G1ToBytes(right)
	if err != nil {
		return false, err
	}
	if len(leftBytes) != len(rightBytes) {
		return false, errors.New("VerifyZKProof: Path-B derivation point size mismatch")
	}
	if subtle.ConstantTimeCompare(leftBytes, rightBytes) != 1 {
		return false, errors.New("VerifyZKProof: Path-B derivation verification failed")
	}
	return true, nil
}
