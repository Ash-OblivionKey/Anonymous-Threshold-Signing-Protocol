package zkproof

import (
	"fmt"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
)

// GenerateAdmissionBundle builds the admission proof bundle and pseudonym in one call.
// This is the preferred signer-side entry point during Path-B migration.
func GenerateAdmissionBundle(cred *credential.Credential, sessionID []byte) (*ZKProof, *classical.G1, error) {
	if cred == nil {
		return nil, nil, fmt.Errorf("credential cannot be nil")
	}
	if len(sessionID) == 0 {
		return nil, nil, fmt.Errorf("session ID cannot be empty")
	}
	// Path-B bundle: build joint transcript end-to-end.
	if cred.PublicParams.IssuerPublicX != nil &&
		cred.PublicParams.IssuerPublicY1 != nil &&
		cred.PublicParams.IssuerPublicY2 != nil {
		return generateAdmissionBundlePathB(cred, sessionID)
	}

	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		return nil, nil, fmt.Errorf("derive pseudonym: %w", err)
	}

	credProof, err := GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		return nil, nil, fmt.Errorf("generate credential proof: %w", err)
	}
	derivProof, err := GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		return nil, nil, fmt.Errorf("generate derivation proof: %w", err)
	}

	return &ZKProof{
		CredProof:  *credProof,
		DerivProof: *derivProof,
	}, derivData.Pseudonym, nil
}

func generateAdmissionBundlePathB(cred *credential.Credential, sessionID []byte) (*ZKProof, *classical.G1, error) {
	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		return nil, nil, fmt.Errorf("derive pseudonym: %w", err)
	}
	pid := derivData.Pseudonym
	k := derivData.KDerived
	hSid := derivData.HSid

	m2Input, err := credential.BuildAttributeMessageInput(cred.ExpiryTime, cred.Attributes)
	if err != nil {
		return nil, nil, err
	}
	m2, err := classical.HashToScalar(m2Input, []byte(common.DST_TSIG_ATTR))
	if err != nil {
		return nil, nil, err
	}

	randomizedSig, err := classical.RandomizePSSignature(&classical.PSSignature{
		Sigma1: cred.Signature.Sigma1,
		Sigma2: cred.Signature.Sigma2,
	})
	if err != nil {
		return nil, nil, err
	}

	rho, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, nil, err
	}
	commitmentPid := classical.ScalarMult(rho, hSid)
	rhoY1 := classical.G2ScalarMult(rho, cred.PublicParams.IssuerPublicY1)
	commitmentGT := classical.Pairing(randomizedSig.Sigma1, rhoY1)

	issuerPK := &classical.PSKeyPair2Public{
		PublicX:  cred.PublicParams.IssuerPublicX,
		PublicY1: cred.PublicParams.IssuerPublicY1,
		PublicY2: cred.PublicParams.IssuerPublicY2,
	}
	challenge, err := GenerateJointChallenge(
		pid, commitmentPid, commitmentGT, issuerPK,
		randomizedSig.Sigma1, randomizedSig.Sigma2,
		m2, cred.ExpiryTime, cred.Attributes, hSid, sessionID, []byte(common.DST_CHALLENGE_CRED),
	)
	if err != nil {
		return nil, nil, err
	}

	ck := &classical.Scalar{}
	ck.Mul(challenge, k)
	s := &classical.Scalar{}
	s.Add(rho, ck)

	credProof := Proof{
		Challenge:            challenge,
		CommitmentGT:         commitmentGT,
		CommitmentPid:        commitmentPid,
		Response:             s,
		Response1:            s,
		CredentialExpiry:     cred.ExpiryTime,
		CredentialAttributes: cred.Attributes,
		RandomizedSig: &PSSignatureProof{
			Sigma1: randomizedSig.Sigma1,
			Sigma2: randomizedSig.Sigma2,
		},
	}
	derivProof := Proof{
		Challenge:     challenge,
		CommitmentPid: commitmentPid,
		Commitment1:   commitmentPid,
		Response:      s,
		Response1:     s,
	}
	return &ZKProof{
		CredProof:  credProof,
		DerivProof: derivProof,
	}, pid, nil
}

// reconstructJointCommitments recovers A_pid and A_gt from the compact
// encoding (c,s) via the verification equations:
//
//	A_pid = s H_sid - c pid
//	A_gt  = e(sigma1', s Y1) * V^{-c}
func reconstructJointCommitments(
	proof *Proof,
	pid *classical.G1,
	issuerPK *classical.PSKeyPair2Public,
	sessionID []byte,
	attributes []byte,
	expiryTime int64,
) (aPid *classical.G1, aGT *classical.GT, hSid *classical.G1, m2 *classical.Scalar, err error) {
	if proof == nil || proof.Challenge == nil {
		return nil, nil, nil, nil, fmt.Errorf("reconstructJointCommitments: missing challenge")
	}
	s := proof.Response
	if s == nil {
		s = proof.Response1
	}
	if s == nil || proof.RandomizedSig == nil || proof.RandomizedSig.Sigma1 == nil || proof.RandomizedSig.Sigma2 == nil {
		return nil, nil, nil, nil, fmt.Errorf("reconstructJointCommitments: missing response or signature")
	}
	if classical.G1IsIdentity(proof.RandomizedSig.Sigma1) {
		return nil, nil, nil, nil, fmt.Errorf("sigma1' must not be the identity point")
	}
	m2Input, err := credential.BuildAttributeMessageInput(expiryTime, attributes)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	m2, err = classical.HashToScalar(m2Input, []byte(common.DST_TSIG_ATTR))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	hSid, err = classical.HashToG1(sessionID, []byte(common.DST_TSIG_PSEUDONYM))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cPid := classical.ScalarMult(proof.Challenge, pid)
	sH := classical.ScalarMult(s, hSid)
	aPid = classical.G1Sub(sH, cPid)

	g2Gen := classical.G2Generator()
	m2Y2 := classical.G2ScalarMult(m2, issuerPK.PublicY2)
	xPlusM2Y2 := classical.G2Add(issuerPK.PublicX, m2Y2)
	eSig2G2 := classical.Pairing(proof.RandomizedSig.Sigma2, g2Gen)
	eSig1Den := classical.Pairing(proof.RandomizedSig.Sigma1, xPlusM2Y2)
	eSig1DenInv := &classical.GT{}
	eSig1DenInv.Inv(eSig1Den)
	V := classical.GTMul(eSig2G2, eSig1DenInv)

	sY1 := classical.G2ScalarMult(s, issuerPK.PublicY1)
	lhs := classical.Pairing(proof.RandomizedSig.Sigma1, sY1)
	negC := classical.ScalarNeg(proof.Challenge)
	aGT = classical.GTMul(lhs, classical.GTExp(V, negC))
	return aPid, aGT, hSid, m2, nil
}

