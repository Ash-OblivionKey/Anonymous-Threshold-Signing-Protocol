package tsig

import (
	"github.com/cloudflare/circl/group"

	"tsig/internal/crypto/classical"
)

var ristretto = group.Ristretto255

// PublicParams is the Setup pair (attr, epoch).
type PublicParams struct {
	Attr  []byte
	Epoch string
}

// Credential is the signer output of Issue.
type Credential struct {
	K     *classical.Scalar
	M2    *classical.Scalar
	Attr  []byte
	Epoch string
	Sigma *classical.PSSignature
	PP    PublicParams
}

// IssuanceView is the coordinator-visible issuance transcript (K_i, pi_k).
type IssuanceView struct {
	K  *classical.G1
	CK *classical.Scalar
	SK *classical.Scalar
}

// Share is one FROST share after dealer KeyDistribute.
type Share struct {
	Index  uint32
	Secret group.Scalar
	Public group.Element
}

// GroupKey is the public dealer output of KeyDistribute.
type GroupKey struct {
	PublicKey group.Element
	VSS       []group.Element
	N         int
	T         int
}

// Move1 is one admission message M_{1,i}.
type Move1 struct {
	Pid    *classical.G1
	Sigma1 *classical.G1
	Sigma2 *classical.G1
	C      *classical.Scalar
	S      *classical.Scalar
	EPK    group.Element
	D      group.Element
	E      group.Element
	Cmt    []byte
}

// Signature is the RFC 9591 Schnorr output (R, z).
type Signature struct {
	R group.Element
	Z group.Scalar
}

// Signer holds long-lived credential and share state.
type Signer struct {
	Cred    *Credential
	Share   Share
	groupPK group.Element
	replay  map[string]struct{}
}

type roundState struct {
	roundID []byte
	msg     []byte
	esk     group.Scalar
	d       group.Scalar
	e       group.Scalar
	r       []byte
	j       uint32
	pid     *classical.G1
	hRound  *classical.G1
	move1   Move1
	move2   bool
}
