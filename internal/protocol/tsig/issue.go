package tsig

import (
	"fmt"

	"tsig/internal/crypto/classical"
)

// Setup chooses one (attr, epoch) pair and generates the issuer key.
func Setup(attr []byte, epoch string) (PublicParams, *classical.PSKeyPair2, error) {
	if epoch == "" {
		return PublicParams{}, nil, fmt.Errorf("epoch is empty")
	}
	kp, err := classical.GeneratePSKeyPair2()
	if err != nil {
		return PublicParams{}, nil, err
	}
	return PublicParams{Attr: append([]byte(nil), attr...), Epoch: epoch}, kp, nil
}

// Issue runs hidden-scalar issuance for one signer.
func Issue(pp PublicParams, issuer *classical.PSKeyPair2) (*Credential, IssuanceView, error) {
	if issuer == nil {
		return nil, IssuanceView{}, fmt.Errorf("issuer key is nil")
	}
	k, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, IssuanceView{}, err
	}
	K := classical.ScalarMult(k, classical.G1Generator())
	if classical.G1IsIdentity(K) {
		return nil, IssuanceView{}, fmt.Errorf("K is identity")
	}
	alpha, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, IssuanceView{}, err
	}
	Ak := classical.ScalarMult(alpha, classical.G1Generator())
	ck, err := hashIssue(pp, issuer.Public(), K, Ak)
	if err != nil {
		return nil, IssuanceView{}, err
	}
	ckk := &classical.Scalar{}
	ckk.Mul(ck, k)
	sk := &classical.Scalar{}
	sk.Add(alpha, ckk)

	if err := verifyIssueProof(pp, issuer.Public(), K, ck, sk); err != nil {
		return nil, IssuanceView{}, err
	}

	m2, err := hashToS(pp.Epoch, pp.Attr)
	if err != nil {
		return nil, IssuanceView{}, err
	}
	sigma, err := blindSign2(issuer, K, m2)
	if err != nil {
		return nil, IssuanceView{}, err
	}
	if !classical.PSVerify2(sigma, issuer, k, m2) {
		return nil, IssuanceView{}, fmt.Errorf("issued signature failed verification")
	}
	cred := &Credential{
		K: k, M2: m2, Attr: append([]byte(nil), pp.Attr...),
		Epoch: pp.Epoch, Sigma: sigma, PP: pp,
	}
	return cred, IssuanceView{K: K, CK: ck, SK: sk}, nil
}

func verifyIssueProof(pp PublicParams, pk *classical.PSKeyPair2Public, K *classical.G1, ck, sk *classical.Scalar) error {
	if classical.G1IsIdentity(K) {
		return fmt.Errorf("K is identity")
	}
	sG := classical.ScalarMult(sk, classical.G1Generator())
	cK := classical.ScalarMult(ck, K)
	Ak := classical.G1Sub(sG, cK)
	got, err := hashIssue(pp, pk, K, Ak)
	if err != nil {
		return err
	}
	gb, err := classical.ScalarToBytes(got)
	if err != nil {
		return err
	}
	cb, err := classical.ScalarToBytes(ck)
	if err != nil {
		return err
	}
	if gb != cb {
		return fmt.Errorf("issuance proof rejected")
	}
	return nil
}

func blindSign2(issuer *classical.PSKeyPair2, K *classical.G1, m2 *classical.Scalar) (*classical.PSSignature, error) {
	u, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	sigma1 := classical.ScalarMult(u, classical.G1Generator())
	if classical.G1IsIdentity(sigma1) {
		return nil, fmt.Errorf("sigma1 is identity")
	}
	xG := classical.ScalarMult(issuer.PrivateX, classical.G1Generator())
	y1K := classical.ScalarMult(issuer.PrivateY1, K)
	y2m2 := &classical.Scalar{}
	y2m2.Mul(issuer.PrivateY2, m2)
	y2m2G := classical.ScalarMult(y2m2, classical.G1Generator())
	inner := classical.G1Add(classical.G1Add(xG, y1K), y2m2G)
	sigma2 := classical.ScalarMult(u, inner)
	return &classical.PSSignature{Sigma1: sigma1, Sigma2: sigma2}, nil
}
