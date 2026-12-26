// Package zkproof provides zero-knowledge proof generation and verification
// for credential possession, pseudonym derivation, and uniqueness properties
// using BLS12-381 pairings and Pointcheval-Sanders signatures.
package zkproof

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
	"tsig/internal/identity/credential"
)

// ============================================================================
// CREDENTIAL PROOF (pi_cred) -- PS Proof of Knowledge
// ============================================================================
//
// Proves knowledge of message m such that (sigma1', sigma2') is a valid
// randomized PS signature on m under issuer public key (X, Y), without
// revealing m, the original signature, or the randomization factor.
//
// Protocol (Schnorr-style in GT), after binding m to K (see VerifyCredProof):
//   0. Verifier rejects sigma1' = identity (otherwise Schnorr in GT is trivial)
//   1. Prover randomizes sig: sigma' = (t*sigma1, t*sigma2)
//   2. Verifier MUST check PS verification on sigma' for the bound message m:
//        e(sigma1', X + m*Y) == e(sigma2', G2)
//      (Implemented as PSVerify; soundness of the Schnorr step assumes this holds.)
//   3. Computes V = e(sigma2', G2) / e(sigma1', X)  [= e(sigma1', Y)^m]
//   4. Picks random u, A = e(sigma1', u*Y)
//   5. c = Hash(..., K, expiry, attrs, messageHash, sid)  — expiry/attrs bound in Fiat–Shamir
//   6. s = u + c*m
//   7. Verifier checks: e(sigma1', s*Y) == A * V^c

// GenerateCredProof generates pi_cred: proof of credential possession.
func GenerateCredProof(cred *credential.Credential, pid *classical.G1, sessionID []byte) (*Proof, error) {
	// Path-B branch: 2-attribute PS public key present.
	if cred != nil &&
		cred.PublicParams.IssuerPublicX != nil &&
		cred.PublicParams.IssuerPublicY1 != nil &&
		cred.PublicParams.IssuerPublicY2 != nil {
		return generateCredProofPathB(cred, pid, sessionID)
	}

	// Legacy branch.
	return generateCredProofLegacy(cred, pid, sessionID)
}

func generateCredProofLegacy(cred *credential.Credential, pid *classical.G1, sessionID []byte) (*Proof, error) {
	if cred == nil || pid == nil {
		return nil, errors.New("credential and pseudonym cannot be nil")
	}
	if len(sessionID) == 0 {
		return nil, errors.New("session ID cannot be empty")
	}
	if cred.Signature.Sigma1 == nil || cred.Signature.Sigma2 == nil {
		return nil, errors.New("credential signature is invalid")
	}
	if cred.PublicParams.IssuerPublicX == nil || cred.PublicParams.IssuerPublicY == nil {
		return nil, errors.New("issuer public key is missing")
	}

	// Derive K = k·G from SecretKey locally — do NOT write back to cred so that
	// GenerateCredProof has no side effects on the caller's credential struct.
	// JSON/file-loaded credentials may have a stale or nil KeyCommitment; we
	// recompute it here without touching the original.
	secretScalar, err := classical.ScalarFromBytes(cred.SecretKey[:])
	if err != nil {
		return nil, fmt.Errorf("invalid credential secret key: %w", err)
	}
	keyCommitment := classical.ScalarMult(secretScalar, classical.G1Generator())

	// Recompute and validate message hash into a local variable.
	keyCommitmentBytes, err := classical.G1ToBytes(keyCommitment)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize key commitment: %w", err)
	}
	if len(keyCommitmentBytes) < 48 {
		return nil, errors.New("key commitment serialization failed")
	}
	messageInput, err := credential.BuildCredentialMessageInput(keyCommitmentBytes[:48], cred.Attributes, cred.ExpiryTime)
	if err != nil {
		return nil, fmt.Errorf("failed to build credential message input: %w", err)
	}
	expectedMessage, err := classical.HashToScalar(messageInput, []byte(common.DST_TSIG_CRED))
	if err != nil {
		return nil, fmt.Errorf("failed to compute credential message: %w", err)
	}
	expectedMessageBytes, err := classical.ScalarToBytes(expectedMessage)
	if err != nil {
		return nil, fmt.Errorf("credential message scalar serialization: %w", err)
	}
	if cred.MessageHash != [32]byte{} {
		if cred.MessageHash != expectedMessageBytes {
			return nil, errors.New("credential message hash mismatch")
		}
	}
	messageHash := expectedMessageBytes

	messageScalar, err := classical.ScalarFromBytes(messageHash[:])
	if err != nil {
		return nil, fmt.Errorf("invalid credential message hash: %w", err)
	}

	// Step 1: Randomize PS signature -- t is never revealed
	randomizedSig, err := classical.RandomizePSSignature(&classical.PSSignature{
		Sigma1: cred.Signature.Sigma1,
		Sigma2: cred.Signature.Sigma2,
	})
	if err != nil {
		return nil, err
	}

	// Step 2: Commitment -- pick random u, compute A = e(sigma1', u*Y)
	u, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	uY := classical.G2ScalarMult(u, cred.PublicParams.IssuerPublicY)
	commitmentGT := classical.Pairing(randomizedSig.Sigma1, uY) // A = e(sigma1', u*Y)

	// Step 3: Challenge — issuer public key bound so the proof is tied to this issuer.
	challenge, err := generateCredChallenge(
		pid, randomizedSig, commitmentGT,
		keyCommitment, messageHash, sessionID,
		cred.ExpiryTime, cred.Attributes,
		cred.PublicParams.IssuerPublicX, cred.PublicParams.IssuerPublicY,
	)
	if err != nil {
		return nil, err
	}

	// Step 4: Response s = u + c*m
	cm := &classical.Scalar{}
	cm.Mul(challenge, messageScalar)
	s := &classical.Scalar{}
	s.Add(u, cm)

	return &Proof{
		CommitmentGT:         commitmentGT,
		Response:             s,
		Response1:            s,
		CredentialExpiry:     cred.ExpiryTime,
		CredentialAttributes: cred.Attributes,
		RandomizedSig: &PSSignatureProof{
			Sigma1: randomizedSig.Sigma1,
			Sigma2: randomizedSig.Sigma2,
		},
	}, nil
}

func generateCredProofPathB(cred *credential.Credential, pid *classical.G1, sessionID []byte) (*Proof, error) {
	if cred == nil || pid == nil {
		return nil, errors.New("credential and pseudonym cannot be nil")
	}
	if len(sessionID) == 0 {
		return nil, errors.New("session ID cannot be empty")
	}
	if cred.Signature.Sigma1 == nil || cred.Signature.Sigma2 == nil {
		return nil, errors.New("credential signature is invalid")
	}

	k, err := classical.ScalarFromBytes(cred.SecretKey[:])
	if err != nil {
		return nil, fmt.Errorf("invalid credential secret key: %w", err)
	}
	m2Input, err := credential.BuildAttributeMessageInput(cred.ExpiryTime, cred.Attributes)
	if err != nil {
		return nil, err
	}
	m2, err := classical.HashToScalar(m2Input, []byte(common.DST_TSIG_ATTR))
	if err != nil {
		return nil, err
	}

	// Randomize issuer signature.
	randomizedSig, err := classical.RandomizePSSignature(&classical.PSSignature{
		Sigma1: cred.Signature.Sigma1,
		Sigma2: cred.Signature.Sigma2,
	})
	if err != nil {
		return nil, err
	}

	// A_gt = e(sigma1', rho*Y1)
	rho, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	rhoY1 := classical.G2ScalarMult(rho, cred.PublicParams.IssuerPublicY1)
	commitmentGT := classical.Pairing(randomizedSig.Sigma1, rhoY1)

	// Transitional challenge binding: uses joint-challenge function with
	// commitmentPid=pid until GenerateAdmissionBundle couples A_pid and A_gt.
	hSid, err := classical.HashToG1(sessionID, []byte(common.DST_TSIG_PSEUDONYM))
	if err != nil {
		return nil, err
	}
	issuerPK := &classical.PSKeyPair2Public{
		PublicX:  cred.PublicParams.IssuerPublicX,
		PublicY1: cred.PublicParams.IssuerPublicY1,
		PublicY2: cred.PublicParams.IssuerPublicY2,
	}
	challenge, err := GenerateJointChallenge(
		pid, pid, commitmentGT, issuerPK,
		randomizedSig.Sigma1, randomizedSig.Sigma2,
		m2, cred.ExpiryTime, cred.Attributes, hSid, sessionID, []byte(common.DST_CHALLENGE_CRED),
	)
	if err != nil {
		return nil, err
	}

	// s = rho + c*k
	ck := &classical.Scalar{}
	ck.Mul(challenge, k)
	s := &classical.Scalar{}
	s.Add(rho, ck)

	return &Proof{
		Challenge:            challenge,
		CommitmentGT:         commitmentGT,
		Response:             s,
		Response1:            s,
		CredentialExpiry:     cred.ExpiryTime,
		CredentialAttributes: cred.Attributes,
		RandomizedSig: &PSSignatureProof{
			Sigma1: randomizedSig.Sigma1,
			Sigma2: randomizedSig.Sigma2,
		},
	}, nil
}

// VerifyCredProof verifies pi_cred: proof of credential possession.
//
// Checks (in order):
//  0) sigma1' is not the identity point (Schnorr-in-GT soundness)
//  1) Embedded credential context matches verifier-supplied expiry and attributes
//  2) messageHash == HashToScalar(K || expiry || attrs)
//  3) PSVerify((sigma1', sigma2'), issuerPK, m)
//  4) e(sigma1', s*Y) == A * V^c where V = e(sigma2', G2) / e(sigma1', X)
func VerifyCredProof(proof *Proof, pid *classical.G1, issuerKP *classical.PSKeyPair, sessionID []byte, attributes []byte, expiryTime int64) (bool, error) {
	if proof == nil {
		return false, errors.New("proof cannot be nil")
	}
	if pid == nil {
		return false, errors.New("pseudonym cannot be nil")
	}
	if issuerKP == nil || issuerKP.PublicX == nil || issuerKP.PublicY == nil {
		return false, errors.New("issuer key pair cannot be nil")
	}
	if len(sessionID) == 0 {
		return false, errors.New("session ID cannot be empty")
	}
	if proof.CommitmentGT == nil {
		return false, errors.New("proof missing GT commitment")
	}
	if proof.Response == nil && proof.Response1 == nil {
		return false, errors.New("proof missing response")
	}
	if proof.RandomizedSig == nil || proof.RandomizedSig.Sigma1 == nil || proof.RandomizedSig.Sigma2 == nil {
		return false, errors.New("proof missing randomized signature")
	}
	// Legacy verifier is retained for API compatibility during migration, but
	// strict Path-B cleanup removed proof-embedded key commitment/message hash.
	return false, errors.New("legacy VerifyCredProof is deprecated after Path-B proof-struct cleanup; use Path-B verifier flow")
}

// VerifyCredProofPathB verifies a Path-B credential proof using 2-attribute issuer keys.
func VerifyCredProofPathB(proof *Proof, pid *classical.G1, issuerPK *classical.PSKeyPair2Public, sessionID []byte, attributes []byte, expiryTime int64) (bool, error) {
	return verifyCredProofPathBWithCommitmentPid(proof, pid, pid, issuerPK, sessionID, attributes, expiryTime)
}

func verifyCredProofPathBWithCommitmentPid(proof *Proof, pid *classical.G1, commitmentPid *classical.G1, issuerPK *classical.PSKeyPair2Public, sessionID []byte, attributes []byte, expiryTime int64) (bool, error) {
	if proof == nil || pid == nil || issuerPK == nil {
		return false, errors.New("proof, pseudonym, and issuer public key cannot be nil")
	}
	if commitmentPid == nil {
		return false, errors.New("commitmentPid cannot be nil")
	}
	if issuerPK.PublicX == nil || issuerPK.PublicY1 == nil || issuerPK.PublicY2 == nil {
		return false, errors.New("incomplete issuer public key")
	}
	if len(sessionID) == 0 {
		return false, errors.New("session ID cannot be empty")
	}
	if proof.CommitmentGT == nil {
		return false, errors.New("proof missing GT commitment")
	}
	if proof.Response == nil && proof.Response1 == nil {
		return false, errors.New("proof missing response")
	}
	if proof.RandomizedSig == nil || proof.RandomizedSig.Sigma1 == nil || proof.RandomizedSig.Sigma2 == nil {
		return false, errors.New("proof missing randomized signature")
	}
	if proof.CredentialExpiry != expiryTime || !bytes.Equal(proof.CredentialAttributes, attributes) {
		return false, errors.New("credential message context mismatch between proof and verifier inputs")
	}

	response := proof.Response
	if response == nil {
		response = proof.Response1
	}

	m2Input, err := credential.BuildAttributeMessageInput(expiryTime, attributes)
	if err != nil {
		return false, err
	}
	m2, err := classical.HashToScalar(m2Input, []byte(common.DST_TSIG_ATTR))
	if err != nil {
		return false, err
	}
	if classical.G1IsIdentity(proof.RandomizedSig.Sigma1) {
		return false, errors.New("sigma1' must not be the identity point")
	}

	// V = e(sigma2', G2) / e(sigma1', X + m2*Y2)
	g2Gen := classical.G2Generator()
	m2Y2 := classical.G2ScalarMult(m2, issuerPK.PublicY2)
	xPlusM2Y2 := classical.G2Add(issuerPK.PublicX, m2Y2)
	eSig2G2 := classical.Pairing(proof.RandomizedSig.Sigma2, g2Gen)
	eSig1Den := classical.Pairing(proof.RandomizedSig.Sigma1, xPlusM2Y2)
	eSig1DenInv := &classical.GT{}
	eSig1DenInv.Inv(eSig1Den)
	V := classical.GTMul(eSig2G2, eSig1DenInv)

	hSid, err := classical.HashToG1(sessionID, []byte(common.DST_TSIG_PSEUDONYM))
	if err != nil {
		return false, err
	}
	challenge, err := GenerateJointChallenge(
		pid, commitmentPid, proof.CommitmentGT, issuerPK,
		proof.RandomizedSig.Sigma1, proof.RandomizedSig.Sigma2,
		m2, expiryTime, attributes, hSid, sessionID, []byte(common.DST_CHALLENGE_CRED),
	)
	if err != nil {
		return false, fmt.Errorf("failed to regenerate challenge: %w", err)
	}

	// e(sigma1', s*Y1) == A_gt * V^c
	sY1 := classical.G2ScalarMult(response, issuerPK.PublicY1)
	lhs := classical.Pairing(proof.RandomizedSig.Sigma1, sY1)
	Vc := classical.GTExp(V, challenge)
	rhs := classical.GTMul(proof.CommitmentGT, Vc)

	lhsBytes, err1 := lhs.MarshalBinary()
	rhsBytes, err2 := rhs.MarshalBinary()
	if err1 != nil || err2 != nil || len(lhsBytes) != len(rhsBytes) {
		return false, errors.New("GT element serialization failed")
	}
	if subtle.ConstantTimeCompare(lhsBytes, rhsBytes) != 1 {
		return false, errors.New("Path-B credential proof verification failed")
	}
	return true, nil
}

// generateCredChallenge computes the Fiat-Shamir challenge for pi_cred.
//
// Encoding (all fields in order):
//
//	X (96 B) || Y (96 B)                    ← issuer public key (bound here)
//	|| pid (48 B) || sigma1' (48 B) || sigma2' (48 B) || A (GT, 576 B)
//	|| K (48 B) || expiry (8 B) || len(attrs) (4 B) || attrs
//	|| messageHash (32 B) || len(sessionID) (4 B) || sessionID
//
// The issuer public key (X, Y) is the first element so that the challenge is
// bound to the specific issuer.  Without this binding a transcript produced
// under one issuer's key could, in principle, be submitted to a verifier using
// a different key.
//
// The session ID is encoded with a 4-byte big-endian length prefix via
// appendSessionIDCanonical, matching Path-B challenge encoding and preventing
// length-extension ambiguity.
func generateCredChallenge(
	pid *classical.G1,
	sig *classical.PSSignature,
	commitmentGT *classical.GT,
	keyCommitment *classical.G1,
	messageHash [32]byte,
	sessionID []byte,
	expiryTime int64,
	attributes []byte,
	issuerPublicX *classical.G2,
	issuerPublicY *classical.G2,
) (*classical.Scalar, error) {
	// Bind issuer public key so the challenge is specific to this issuer.
	xBytes, err := classical.G2ToBytes(issuerPublicX)
	if err != nil {
		return nil, errors.New("failed to serialize issuer public key X")
	}
	yBytes, err := classical.G2ToBytes(issuerPublicY)
	if err != nil {
		return nil, errors.New("failed to serialize issuer public key Y")
	}
	pidBytes, err := classical.G1ToBytes(pid)
	if err != nil {
		return nil, errors.New("failed to serialize pseudonym")
	}
	sig1Bytes, err := classical.G1ToBytes(sig.Sigma1)
	if err != nil {
		return nil, errors.New("failed to serialize sigma1'")
	}
	sig2Bytes, err := classical.G1ToBytes(sig.Sigma2)
	if err != nil {
		return nil, errors.New("failed to serialize sigma2'")
	}
	gtBytes, err := commitmentGT.MarshalBinary()
	if err != nil {
		return nil, errors.New("failed to serialize GT commitment")
	}
	kcBytes, err := classical.G1ToBytes(keyCommitment)
	if err != nil {
		return nil, errors.New("failed to serialize key commitment")
	}

	input := make([]byte, 0,
		len(xBytes)+len(yBytes)+
			len(pidBytes)+len(sig1Bytes)+len(sig2Bytes)+len(gtBytes)+len(kcBytes)+
			8+4+len(attributes)+32+4+len(sessionID))
	input = append(input, xBytes...)
	input = append(input, yBytes...)
	input = append(input, pidBytes...)
	input = append(input, sig1Bytes...)
	input = append(input, sig2Bytes...)
	input = append(input, gtBytes...)
	input = append(input, kcBytes...)
	input = appendCredChallengeCredentialBinding(input, expiryTime, attributes)
	input = append(input, messageHash[:]...)
	// Use the canonical length-prefixed encoding for sessionID, consistent with
	// Path-B challenge hashing.
	var err2 error
	input, err2 = appendSessionIDCanonical(input, sessionID)
	if err2 != nil {
		return nil, fmt.Errorf("failed to encode session ID: %w", err2)
	}

	return classical.HashToScalar(input, []byte(common.DST_CHALLENGE_CRED))
}

// appendCredChallengeCredentialBinding appends expiry (big-endian uint64) and
// attributes length + bytes, matching credential.BuildCredentialMessageInput layout
// for the non-K suffix.
func appendCredChallengeCredentialBinding(input []byte, expiryTime int64, attributes []byte) []byte {
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], uint64(expiryTime))
	input = append(input, exp[:]...)
	var alen [4]byte
	binary.BigEndian.PutUint32(alen[:], uint32(len(attributes)))
	input = append(input, alen[:]...)
	input = append(input, attributes...)
	return input
}
