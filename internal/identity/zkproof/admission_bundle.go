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
		CommitmentGT:         commitmentGT,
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

