package frost

import (
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/group"
)

// MarshalKeyShareWire encodes a key share for storage or transport (JSON).
func MarshalKeyShareWire(ks *KeyShare) ([]byte, error) {
	if ks == nil {
		return nil, fmt.Errorf("frost: nil key share")
	}
	sec, err := ks.Secret.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("frost: marshal secret: %w", err)
	}
	pub, err := ks.PublicKey.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("frost: marshal public key share: %w", err)
	}
	w := struct {
		Index     uint16 `json:"index"`
		Secret    []byte `json:"secret"`
		PublicKey []byte `json:"public_key"`
	}{
		Index:     ks.Index,
		Secret:    sec,
		PublicKey: pub,
	}
	return json.Marshal(w)
}

// UnmarshalKeyShareWire decodes [MarshalKeyShareWire] output.
func UnmarshalKeyShareWire(b []byte) (*KeyShare, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("frost: empty key share wire")
	}
	var w struct {
		Index     uint16 `json:"index"`
		Secret    []byte `json:"secret"`
		PublicKey []byte `json:"public_key"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("frost: unmarshal key share: %w", err)
	}
	ks := &KeyShare{Index: w.Index}
	ks.Secret = g.NewScalar()
	if err := ks.Secret.UnmarshalBinary(w.Secret); err != nil {
		return nil, fmt.Errorf("frost: unmarshal secret: %w", err)
	}
	ks.PublicKey = g.NewElement()
	if err := ks.PublicKey.UnmarshalBinary(w.PublicKey); err != nil {
		return nil, fmt.Errorf("frost: unmarshal public key share: %w", err)
	}
	return ks, nil
}

// MarshalGroupPublicKeyWire encodes the group public key and VSS commitments.
func MarshalGroupPublicKeyWire(gpk *GroupPublicKey) ([]byte, error) {
	if gpk == nil {
		return nil, fmt.Errorf("frost: nil group public key")
	}
	pk, err := gpk.PublicKey.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("frost: marshal group PK: %w", err)
	}
	vss := make([][]byte, len(gpk.VSSCommitments))
	for i, c := range gpk.VSSCommitments {
		vss[i], err = c.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("frost: marshal VSS commitment %d: %w", i, err)
		}
	}
	return json.Marshal(struct {
		PK  []byte   `json:"pk"`
		VSS [][]byte `json:"vss"`
	}{PK: pk, VSS: vss})
}

// UnmarshalGroupPublicKeyWire decodes [MarshalGroupPublicKeyWire] output.
func UnmarshalGroupPublicKeyWire(b []byte) (*GroupPublicKey, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("frost: empty group public key wire")
	}
	var w struct {
		PK  []byte   `json:"pk"`
		VSS [][]byte `json:"vss"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("frost: unmarshal group PK: %w", err)
	}
	gpk := &GroupPublicKey{}
	gpk.PublicKey = g.NewElement()
	if err := gpk.PublicKey.UnmarshalBinary(w.PK); err != nil {
		return nil, fmt.Errorf("frost: unmarshal group PK: %w", err)
	}
	gpk.VSSCommitments = make([]group.Element, len(w.VSS))
	for i, vb := range w.VSS {
		el := g.NewElement()
		if err := el.UnmarshalBinary(vb); err != nil {
			return nil, fmt.Errorf("frost: unmarshal VSS %d: %w", i, err)
		}
		gpk.VSSCommitments[i] = el
	}
	return gpk, nil
}

// GroupPublicKeyFromParts decodes the serialized group public key element and VSS
// commitment bytes (as sent in KeyShareResponse) into a GroupPublicKey.
func GroupPublicKeyFromParts(pkBytes []byte, vssBytes [][]byte) (*GroupPublicKey, error) {
	if len(pkBytes) == 0 {
		return nil, fmt.Errorf("frost: empty group PK bytes")
	}
	gpk := &GroupPublicKey{}
	gpk.PublicKey = g.NewElement()
	if err := gpk.PublicKey.UnmarshalBinary(pkBytes); err != nil {
		return nil, fmt.Errorf("frost: group PK: %w", err)
	}
	gpk.VSSCommitments = make([]group.Element, len(vssBytes))
	for i, vb := range vssBytes {
		el := g.NewElement()
		if err := el.UnmarshalBinary(vb); err != nil {
			return nil, fmt.Errorf("frost: VSS %d: %w", i, err)
		}
		gpk.VSSCommitments[i] = el
	}
	return gpk, nil
}

// KeyShareFromDealerResponse builds a KeyShare from coordinator KeyShareResponse fields
// and verifies it against the group public key.
func KeyShareFromDealerResponse(index uint16, secretShare []byte, gpk *GroupPublicKey) (*KeyShare, error) {
	if gpk == nil {
		return nil, fmt.Errorf("frost: nil group public key")
	}
	ks := &KeyShare{Index: index}
	ks.Secret = g.NewScalar()
	if err := ks.Secret.UnmarshalBinary(secretShare); err != nil {
		return nil, fmt.Errorf("frost: secret share: %w", err)
	}
	spk, err := SignerPublicKeyForIndex(gpk, index)
	if err != nil {
		return nil, err
	}
	ks.PublicKey = spk.PublicKey
	if !VerifyKeyShare(ks, gpk) {
		return nil, fmt.Errorf("frost: key share does not match VSS commitments")
	}
	return ks, nil
}

// NonceCommitmentFromBytes deserializes hiding/binding element encodings into a NonceCommitment.
func NonceCommitmentFromBytes(index uint16, hiding, binding []byte) (NonceCommitment, error) {
	nc := NonceCommitment{Index: index}
	nc.Hiding = g.NewElement()
	if err := nc.Hiding.UnmarshalBinary(hiding); err != nil {
		return NonceCommitment{}, fmt.Errorf("frost: hiding: %w", err)
	}
	nc.Binding = g.NewElement()
	if err := nc.Binding.UnmarshalBinary(binding); err != nil {
		return NonceCommitment{}, fmt.Errorf("frost: binding: %w", err)
	}
	return nc, nil
}

// SignatureFromWire unmarshals R and z encodings into a threshold signature.
func SignatureFromWire(rBytes, zBytes []byte) (*Signature, error) {
	if len(rBytes) == 0 || len(zBytes) == 0 {
		return nil, fmt.Errorf("frost: empty signature component")
	}
	sig := &Signature{}
	sig.R = g.NewElement()
	if err := sig.R.UnmarshalBinary(rBytes); err != nil {
		return nil, fmt.Errorf("frost: R: %w", err)
	}
	sig.Z = g.NewScalar()
	if err := sig.Z.UnmarshalBinary(zBytes); err != nil {
		return nil, fmt.Errorf("frost: z: %w", err)
	}
	return sig, nil
}

// PartialSignatureFromBytes decodes z_i scalar bytes into a PartialSignature.
func PartialSignatureFromBytes(index uint16, zi []byte) (PartialSignature, error) {
	ps := PartialSignature{Index: index}
	ps.ZI = g.NewScalar()
	if err := ps.ZI.UnmarshalBinary(zi); err != nil {
		return PartialSignature{}, fmt.Errorf("frost: z_i: %w", err)
	}
	return ps, nil
}
