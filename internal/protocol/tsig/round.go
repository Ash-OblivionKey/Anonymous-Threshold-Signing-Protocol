package tsig

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"sort"

	"github.com/cloudflare/circl/group"

	"tsig/internal/crypto/classical"
)

func aeadNonce(senderLess bool) []byte {
	n := make([]byte, 12)
	if senderLess {
		n[11] = 1
	}
	return n
}

func aeadSeal(key, nonce, pt, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, pt, ad), nil
}

func aeadOpen(key, nonce, ct, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, ad)
}

func associatedData(roundID, roster, msg []byte, from, to *classical.G1) ([]byte, error) {
	fb, err := encodeG1(from)
	if err != nil {
		return nil, err
	}
	tb, err := encodeG1(to)
	if err != nil {
		return nil, err
	}
	ad := appendLen(nil, roundID)
	ad = append(ad, roster...)
	ad = appendLen(ad, msg)
	ad = append(ad, fb...)
	return append(ad, tb...), nil
}

func sortRoster(msgs []Move1) ([]Move1, error) {
	out := append([]Move1(nil), msgs...)
	var err error
	sort.Slice(out, func(i, j int) bool {
		less, e := pidLess(out[i].Pid, out[j].Pid)
		if e != nil {
			err = e
		}
		return less
	})
	if err != nil {
		return nil, err
	}
	for i := 1; i < len(out); i++ {
		if pidEqual(out[i-1].Pid, out[i].Pid) {
			return nil, fmt.Errorf("duplicate pseudonym")
		}
		less, e := pidLess(out[i-1].Pid, out[i].Pid)
		if e != nil {
			return nil, e
		}
		if !less {
			return nil, fmt.Errorf("roster is not strictly sorted")
		}
	}
	return out, nil
}

func findSelf(roster []Move1, pid *classical.G1) (int, error) {
	for i, m := range roster {
		if pidEqual(m.Pid, pid) {
			return i, nil
		}
	}
	return -1, fmt.Errorf("own Move 1 missing from roster")
}

func pairwiseKeys(st *roundState, peer Move1, rosterEnc []byte) (aeadKey, maskKey []byte, err error) {
	dh := ristretto.NewElement().Mul(peer.EPK, st.esk)
	less, err := pidLess(st.pid, peer.Pid)
	if err != nil {
		return nil, nil, err
	}
	minP, maxP := st.pid, peer.Pid
	if !less {
		minP, maxP = peer.Pid, st.pid
	}
	return kdf(dh, st.roundID, rosterEnc, st.msg, minP, maxP)
}

func cloneRoundState(st *roundState) *roundState {
	if st == nil {
		return nil
	}
	cp := *st
	cp.roundID = append([]byte(nil), st.roundID...)
	cp.msg = append([]byte(nil), st.msg...)
	cp.r = append([]byte(nil), st.r...)
	return &cp
}

func eraseRoundState(st *roundState) {
	if st == nil {
		return
	}
	st.esk = nil
	st.d = nil
	st.e = nil
	for i := range st.r {
		st.r[i] = 0
	}
	st.r = nil
	st.move2 = true
}

func checkMove2Roster(pp PublicParams, pk *classical.PSKeyPair2Public, t int, roundID, msg []byte, st *roundState, roster []Move1) error {
	if st == nil {
		return fmt.Errorf("missing round state")
	}
	if st.move2 {
		return fmt.Errorf("Move 2 already consumed")
	}
	if t < 2 || len(roster) != t {
		return fmt.Errorf("roster length %d, want %d", len(roster), t)
	}
	if !bytes.Equal(st.roundID, roundID) || !bytes.Equal(st.msg, msg) {
		return fmt.Errorf("round identifier or message mismatch")
	}
	for i := 1; i < len(roster); i++ {
		less, err := pidLess(roster[i-1].Pid, roster[i].Pid)
		if err != nil {
			return err
		}
		if !less {
			return fmt.Errorf("roster is not strictly sorted")
		}
	}
	if _, err := findSelf(roster, st.pid); err != nil {
		return err
	}
	for _, m := range roster {
		if !AdmVerify(pp, pk, roundID, m) {
			return fmt.Errorf("roster admission check failed")
		}
	}
	return nil
}

func move2Encrypt(pp PublicParams, pk *classical.PSKeyPair2Public, t int, roundID, msg []byte, st *roundState, roster []Move1) (map[string][]byte, error) {
	if err := checkMove2Roster(pp, pk, t, roundID, msg, st, roster); err != nil {
		if st != nil && !st.move2 {
			eraseRoundState(st)
		}
		return nil, err
	}
	st.move2 = true
	rosterEnc, err := encodeRoster(roster)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte)
	pt := append(encodeIndex(st.j), st.r...)
	for _, peer := range roster {
		if pidEqual(peer.Pid, st.pid) {
			continue
		}
		aeadKey, _, err := pairwiseKeys(st, peer, rosterEnc)
		if err != nil {
			return nil, err
		}
		less, err := pidLess(st.pid, peer.Pid)
		if err != nil {
			return nil, err
		}
		ad, err := associatedData(st.roundID, rosterEnc, st.msg, st.pid, peer.Pid)
		if err != nil {
			return nil, err
		}
		ct, err := aeadSeal(aeadKey, aeadNonce(less), pt, ad)
		if err != nil {
			return nil, err
		}
		if len(ct) != ctLen {
			return nil, fmt.Errorf("ciphertext length %d, want %d", len(ct), ctLen)
		}
		kb, err := encodeG1(peer.Pid)
		if err != nil {
			return nil, err
		}
		out[string(kb)] = ct
	}
	return out, nil
}

func lagrange(j uint32, S []uint32) (group.Scalar, error) {
	xj := ristretto.NewScalar().SetUint64(uint64(j))
	num := ristretto.NewScalar().SetUint64(1)
	den := ristretto.NewScalar().SetUint64(1)
	for _, m := range S {
		if m == j {
			continue
		}
		xm := ristretto.NewScalar().SetUint64(uint64(m))
		num.Mul(num, xm)
		diff := ristretto.NewScalar().Sub(xm, xj)
		den.Mul(den, diff)
	}
	if den.IsZero() {
		return nil, fmt.Errorf("zero Lagrange denominator")
	}
	den.Inv(den)
	return ristretto.NewScalar().Mul(num, den), nil
}

func move3Partial(s *Signer, st *roundState, roster []Move1, incoming map[string][]byte, n int) (group.Scalar, error) {
	if !st.move2 {
		return nil, fmt.Errorf("Move 2 not consumed")
	}
	rosterEnc, err := encodeRoster(roster)
	if err != nil {
		return nil, err
	}
	openings := map[string]struct {
		j uint32
		r []byte
	}{}
	selfKey, err := encodeG1(st.pid)
	if err != nil {
		return nil, err
	}
	openings[string(selfKey)] = struct {
		j uint32
		r []byte
	}{st.j, st.r}

	for _, peer := range roster {
		if pidEqual(peer.Pid, st.pid) {
			continue
		}
		kb, err := encodeG1(peer.Pid)
		if err != nil {
			return nil, err
		}
		ct, ok := incoming[string(kb)]
		if !ok {
			return nil, fmt.Errorf("missing ciphertext from peer")
		}
		aeadKey, _, err := pairwiseKeys(st, peer, rosterEnc)
		if err != nil {
			return nil, err
		}
		less, err := pidLess(peer.Pid, st.pid)
		if err != nil {
			return nil, err
		}
		ad, err := associatedData(st.roundID, rosterEnc, st.msg, peer.Pid, st.pid)
		if err != nil {
			return nil, err
		}
		pt, err := aeadOpen(aeadKey, aeadNonce(less), ct, ad)
		if err != nil {
			return nil, err
		}
		if len(pt) != indexLen+scalarLen {
			return nil, fmt.Errorf("opening length %d", len(pt))
		}
		j := uint32(pt[0])<<24 | uint32(pt[1])<<16 | uint32(pt[2])<<8 | uint32(pt[3])
		openings[string(kb)] = struct {
			j uint32
			r []byte
		}{j, append([]byte(nil), pt[4:]...)}
	}

	indices := make([]uint32, 0, len(roster))
	seen := map[uint32]struct{}{}
	for _, m := range roster {
		kb, err := encodeG1(m.Pid)
		if err != nil {
			return nil, err
		}
		op, ok := openings[string(kb)]
		if !ok {
			return nil, fmt.Errorf("missing opening")
		}
		want, err := hashCommit(st.roundID, m.Pid, op.j, op.r)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(want, m.Cmt) {
			return nil, fmt.Errorf("commitment mismatch")
		}
		if op.j < 1 || int(op.j) > n {
			return nil, fmt.Errorf("index %d out of range", op.j)
		}
		if _, dup := seen[op.j]; dup {
			return nil, fmt.Errorf("duplicate index")
		}
		seen[op.j] = struct{}{}
		indices = append(indices, op.j)
	}
	if len(indices) != len(roster) {
		return nil, fmt.Errorf("index set size mismatch")
	}

	bpid, err := encodeBPid(roster)
	if err != nil {
		return nil, err
	}
	R := ristretto.Identity()
	rhos := make([]group.Scalar, len(roster))
	for i, m := range roster {
		rho, err := hashBind(m.Pid, st.msg, bpid)
		if err != nil {
			return nil, err
		}
		rhos[i] = rho
		term := ristretto.NewElement().Mul(m.E, rho)
		term.Add(m.D, term)
		R.Add(R, term)
	}
	if R.IsIdentity() {
		return nil, fmt.Errorf("R is identity")
	}
	csig, err := hashH2(R, sGroupPK(s), st.msg)
	if err != nil {
		return nil, err
	}
	self, err := findSelf(roster, st.pid)
	if err != nil {
		return nil, err
	}
	lam, err := lagrange(st.j, indices)
	if err != nil {
		return nil, err
	}
	zi := ristretto.NewScalar()
	tmp := ristretto.NewScalar()
	tmp.Mul(st.e, rhos[self])
	zi.Add(st.d, tmp)
	tmp.Mul(lam, s.Share.Secret)
	tmp.Mul(tmp, csig)
	zi.Add(zi, tmp)

	ser := serS(indices)
	delta := ristretto.NewScalar()
	for _, peer := range roster {
		if pidEqual(peer.Pid, st.pid) {
			continue
		}
		_, maskKey, err := pairwiseKeys(st, peer, rosterEnc)
		if err != nil {
			return nil, err
		}
		h, err := hashMask(maskKey, st.roundID, rosterEnc, ser, st.msg)
		if err != nil {
			return nil, err
		}
		less, err := pidLess(st.pid, peer.Pid)
		if err != nil {
			return nil, err
		}
		if less {
			delta.Add(delta, h)
		} else {
			delta.Sub(delta, h)
		}
	}
	zi.Add(zi, delta)
	return zi, nil
}

// groupPK is stored on the signer only for H2 during a round.
// SignRound sets it before Move 3.
func sGroupPK(s *Signer) group.Element {
	return s.groupPK
}

func aggregate(gk *GroupKey, roster []Move1, partials []group.Scalar, msg []byte) (*Signature, error) {
	if len(partials) != len(roster) {
		return nil, fmt.Errorf("partial count mismatch")
	}
	bpid, err := encodeBPid(roster)
	if err != nil {
		return nil, err
	}
	R := ristretto.Identity()
	for _, m := range roster {
		rho, err := hashBind(m.Pid, msg, bpid)
		if err != nil {
			return nil, err
		}
		term := ristretto.NewElement().Mul(m.E, rho)
		term.Add(m.D, term)
		R.Add(R, term)
	}
	if R.IsIdentity() {
		return nil, fmt.Errorf("R is identity")
	}
	csig, err := hashH2(R, gk.PublicKey, msg)
	if err != nil {
		return nil, err
	}
	z := ristretto.NewScalar()
	for _, zi := range partials {
		z.Add(z, zi)
	}
	lhs := ristretto.NewElement().MulGen(z)
	cPK := ristretto.NewElement().Mul(gk.PublicKey, csig)
	rhs := ristretto.NewElement().Add(R, cPK)
	if !lhs.IsEqual(rhs) {
		return nil, fmt.Errorf("aggregate Schnorr check failed")
	}
	return &Signature{R: R, Z: z}, nil
}

// Verify checks the RFC 9591 Schnorr equation.
func Verify(gk *GroupKey, msg []byte, sig *Signature) bool {
	if gk == nil || sig == nil || sig.R == nil || sig.Z == nil {
		return false
	}
	csig, err := hashH2(sig.R, gk.PublicKey, msg)
	if err != nil {
		return false
	}
	lhs := ristretto.NewElement().MulGen(sig.Z)
	cPK := ristretto.NewElement().Mul(gk.PublicKey, csig)
	rhs := ristretto.NewElement().Add(sig.R, cPK)
	return lhs.IsEqual(rhs)
}
