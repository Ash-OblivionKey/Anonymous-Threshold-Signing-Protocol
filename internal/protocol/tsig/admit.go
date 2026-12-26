package tsig

import (
	"fmt"

	"github.com/cloudflare/circl/group"

	"tsig/internal/crypto/classical"
)

func ristrettoIdentity(e group.Element) bool {
	return e == nil || e.IsIdentity()
}

// AdmVerify checks one Move 1 message.
func AdmVerify(pp PublicParams, pk *classical.PSKeyPair2Public, roundID []byte, m Move1) bool {
	if pk == nil || m.Pid == nil || m.Sigma1 == nil || m.Sigma2 == nil || m.C == nil || m.S == nil {
		return false
	}
	m2, err := hashToS(pp.Epoch, pp.Attr)
	if err != nil {
		return false
	}
	hRound, err := hashToG(roundID)
	if err != nil || classical.G1IsIdentity(hRound) {
		return false
	}
	if classical.G1IsIdentity(m.Pid) || classical.G1IsIdentity(m.Sigma1) ||
		classical.G1IsIdentity(m.Sigma2) {
		return false
	}
	if ristrettoIdentity(m.EPK) || ristrettoIdentity(m.D) || ristrettoIdentity(m.E) {
		return false
	}
	if len(m.Cmt) != commitLen {
		return false
	}

	g2 := classical.G2Generator()
	m2Y2 := classical.G2ScalarMult(m2, pk.PublicY2)
	xPlus := classical.G2Add(pk.PublicX, m2Y2)
	eSig2 := classical.Pairing(m.Sigma2, g2)
	eSig1 := classical.Pairing(m.Sigma1, xPlus)
	eSig1Inv := &classical.GT{}
	eSig1Inv.Inv(eSig1)
	V := classical.GTMul(eSig2, eSig1Inv)

	cPid := classical.ScalarMult(m.C, m.Pid)
	sH := classical.ScalarMult(m.S, hRound)
	aPid := classical.G1Sub(sH, cPid)

	sY1 := classical.G2ScalarMult(m.S, pk.PublicY1)
	lhs := classical.Pairing(m.Sigma1, sY1)
	negC := classical.ScalarNeg(m.C)
	aGT := classical.GTMul(lhs, classical.GTExp(V, negC))

	got, err := hashAdmit(pk, m.Pid, m.Sigma1, m.Sigma2, aGT, aPid, m2, pp, hRound, roundID, m.EPK, m.D, m.E, m.Cmt)
	if err != nil {
		return false
	}
	gb, err1 := classical.ScalarToBytes(got)
	cb, err2 := classical.ScalarToBytes(m.C)
	return err1 == nil && err2 == nil && gb == cb
}

func generateMove1(s *Signer, pk *classical.PSKeyPair2Public, roundID, msg []byte) (*roundState, error) {
	key := string(roundID)
	if _, seen := s.replay[key]; seen {
		return nil, fmt.Errorf("round identifier reused")
	}
	s.replay[key] = struct{}{}

	hRound, err := hashToG(roundID)
	if err != nil {
		return nil, err
	}
	if classical.G1IsIdentity(hRound) {
		return nil, fmt.Errorf("H_round is identity")
	}
	pid := classical.ScalarMult(s.Cred.K, hRound)

	esk, err := randomNonzeroR()
	if err != nil {
		return nil, err
	}
	d, err := randomNonzeroR()
	if err != nil {
		return nil, err
	}
	e, err := randomNonzeroR()
	if err != nil {
		return nil, err
	}
	epk := ristretto.NewElement().MulGen(esk)
	D := ristretto.NewElement().MulGen(d)
	E := ristretto.NewElement().MulGen(e)

	r := make([]byte, 32)
	if _, err := randRead(r); err != nil {
		return nil, err
	}
	cmt, err := hashCommit(roundID, pid, s.Share.Index, r)
	if err != nil {
		return nil, err
	}

	sig, err := classical.RandomizePSSignature(s.Cred.Sigma)
	if err != nil {
		return nil, err
	}
	alpha, err := classical.GenerateRandomScalar()
	if err != nil {
		return nil, err
	}
	agt := classical.Pairing(sig.Sigma1, classical.G2ScalarMult(alpha, pk.PublicY1))
	apid := classical.ScalarMult(alpha, hRound)
	c, err := hashAdmit(pk, pid, sig.Sigma1, sig.Sigma2, agt, apid, s.Cred.M2, s.Cred.PP, hRound, roundID, epk, D, E, cmt)
	if err != nil {
		return nil, err
	}
	ck := &classical.Scalar{}
	ck.Mul(c, s.Cred.K)
	resp := &classical.Scalar{}
	resp.Add(alpha, ck)

	m1 := Move1{
		Pid: pid, Sigma1: sig.Sigma1, Sigma2: sig.Sigma2, C: c, S: resp,
		EPK: epk, D: D, E: E, Cmt: cmt,
	}
	if !AdmVerify(s.Cred.PP, pk, roundID, m1) {
		return nil, fmt.Errorf("honest Move 1 failed AdmVerify")
	}
	return &roundState{
		roundID: append([]byte(nil), roundID...),
		msg:     append([]byte(nil), msg...),
		esk:     esk, d: d, e: e, r: r, j: s.Share.Index,
		pid: pid, hRound: hRound, move1: m1,
	}, nil
}
