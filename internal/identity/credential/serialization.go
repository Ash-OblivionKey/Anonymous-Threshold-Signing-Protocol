package credential

import (
	"encoding/base64"
	"encoding/json"
	"errors"

	"tsig/internal/crypto/classical"
)

// SerializeCredentialForSize serializes a classical credential with canonical base64 encoding.
// This is intended for size measurements and avoids dropping curve points during JSON marshaling.
//
// Migration note (Path B):
//   - Credential no longer persists KeyCommitment.
//   - For backward-compatible size fixtures, this serializer still emits
//     `key_commitment`, derived on the fly from SecretKey.
func SerializeCredentialForSize(cred *Credential) ([]byte, error) {
	if cred == nil {
		return nil, errors.New("credential cannot be nil")
	}
	if cred.Signature.Sigma1 == nil || cred.Signature.Sigma2 == nil {
		return nil, errors.New("credential signature is incomplete")
	}
	if cred.PublicParams.IssuerPublicX == nil {
		return nil, errors.New("credential issuer public key is nil")
	}

	keyCommitment, err := DeriveKeyCommitmentFromSecret(cred.SecretKey)
	if err != nil {
		return nil, err
	}
	keyCommitmentBytes, err := classical.G1ToBytes(keyCommitment)
	if err != nil {
		return nil, err
	}
	sigma1Bytes, err := classical.G1ToBytes(cred.Signature.Sigma1)
	if err != nil {
		return nil, err
	}
	sigma2Bytes, err := classical.G1ToBytes(cred.Signature.Sigma2)
	if err != nil {
		return nil, err
	}
	issuerPKXBytes, err := classical.G2ToBytes(cred.PublicParams.IssuerPublicX)
	if err != nil {
		return nil, err
	}
	var issuerPKYBytes []byte
	switch {
	case cred.PublicParams.IssuerPublicY2 != nil:
		issuerPKYBytes, err = classical.G2ToBytes(cred.PublicParams.IssuerPublicY2)
	case cred.PublicParams.IssuerPublicY1 != nil:
		issuerPKYBytes, err = classical.G2ToBytes(cred.PublicParams.IssuerPublicY1)
	case cred.PublicParams.IssuerPublicY != nil:
		issuerPKYBytes, err = classical.G2ToBytes(cred.PublicParams.IssuerPublicY)
	default:
		err = errors.New("credential issuer public Y/Y1/Y2 is nil")
	}
	if err != nil {
		return nil, err
	}

	type signatureView struct {
		Sigma1 string `json:"sigma1"`
		Sigma2 string `json:"sigma2"`
	}
	type publicParamsView struct {
		IssuerPublicX string `json:"issuer_public_x"`
		IssuerPublicY string `json:"issuer_public_y"`
	}
	type credentialView struct {
		SecretKey      string           `json:"secret_key"`
		KeyCommitment  string           `json:"key_commitment"`
		Attributes     string           `json:"attributes,omitempty"`
		KeyShareIndex  uint32           `json:"key_share_index"`
		SigningGroupID string           `json:"signing_group_id"`
		MessageHash    string           `json:"message_hash"`
		Signature      signatureView    `json:"signature"`
		PublicParams   publicParamsView `json:"public_params"`
		IssuerID       string           `json:"issuer_id"`
		ExpiryTime     int64            `json:"expiry_time"`
		CredentialID   string           `json:"credential_id"`
	}

	view := credentialView{
		SecretKey:      base64.StdEncoding.EncodeToString(cred.SecretKey[:]),
		KeyCommitment:  base64.StdEncoding.EncodeToString(keyCommitmentBytes),
		KeyShareIndex:  cred.KeyShareIndex,
		SigningGroupID: base64.StdEncoding.EncodeToString(cred.SigningGroupID[:]),
		MessageHash:    base64.StdEncoding.EncodeToString(cred.MessageHash[:]),
		Signature: signatureView{
			Sigma1: base64.StdEncoding.EncodeToString(sigma1Bytes),
			Sigma2: base64.StdEncoding.EncodeToString(sigma2Bytes),
		},
		PublicParams: publicParamsView{
			IssuerPublicX: base64.StdEncoding.EncodeToString(issuerPKXBytes),
			IssuerPublicY: base64.StdEncoding.EncodeToString(issuerPKYBytes),
		},
		IssuerID:     base64.StdEncoding.EncodeToString(cred.IssuerID[:]),
		ExpiryTime:   cred.ExpiryTime,
		CredentialID: base64.StdEncoding.EncodeToString(cred.CredentialID[:]),
	}
	if len(cred.Attributes) > 0 {
		view.Attributes = base64.StdEncoding.EncodeToString(cred.Attributes)
	}

	return json.Marshal(&view)
}
