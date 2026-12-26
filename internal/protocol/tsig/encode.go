package tsig

import (
	"encoding/binary"
	"fmt"

	"github.com/cloudflare/circl/group"

	"tsig/internal/crypto/classical"
)

func appendLen(dst, b []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	dst = append(dst, n[:]...)
	return append(dst, b...)
}

func encodeG1(p *classical.G1) ([]byte, error) {
	return classical.G1ToBytes(p)
}

func encodeG2(p *classical.G2) ([]byte, error) {
	return classical.G2ToBytes(p)
}

func encodeScalar(s *classical.Scalar) ([]byte, error) {
	b, err := classical.ScalarToBytes(s)
	if err != nil {
		return nil, err
	}
	return b[:], nil
}

func encodeRistretto(e group.Element) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("nil ristretto element")
	}
	return e.MarshalBinary()
}

func encodeRScalar(s group.Scalar) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("nil ristretto scalar")
	}
	return s.MarshalBinary()
}

func encodeIndex(j uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], j)
	return b[:]
}

func encodePP(pp PublicParams) []byte {
	out := appendLen(nil, []byte(pp.Epoch))
	return appendLen(out, pp.Attr)
}

func encodeIssuerPK(pk *classical.PSKeyPair2Public) ([]byte, error) {
	x, err := encodeG2(pk.PublicX)
	if err != nil {
		return nil, err
	}
	y1, err := encodeG2(pk.PublicY1)
	if err != nil {
		return nil, err
	}
	y2, err := encodeG2(pk.PublicY2)
	if err != nil {
		return nil, err
	}
	out := append(x, y1...)
	return append(out, y2...), nil
}

func encodeMove1(m Move1) ([]byte, error) {
	pid, err := encodeG1(m.Pid)
	if err != nil {
		return nil, err
	}
	s1, err := encodeG1(m.Sigma1)
	if err != nil {
		return nil, err
	}
	s2, err := encodeG1(m.Sigma2)
	if err != nil {
		return nil, err
	}
	c, err := encodeScalar(m.C)
	if err != nil {
		return nil, err
	}
	s, err := encodeScalar(m.S)
	if err != nil {
		return nil, err
	}
	epk, err := encodeRistretto(m.EPK)
	if err != nil {
		return nil, err
	}
	d, err := encodeRistretto(m.D)
	if err != nil {
		return nil, err
	}
	e, err := encodeRistretto(m.E)
	if err != nil {
		return nil, err
	}
	if len(m.Cmt) != commitLen {
		return nil, fmt.Errorf("commitment length %d", len(m.Cmt))
	}
	out := make([]byte, 0, move1Len)
	out = append(out, pid...)
	out = append(out, s1...)
	out = append(out, s2...)
	out = append(out, c...)
	out = append(out, s...)
	out = append(out, epk...)
	out = append(out, d...)
	out = append(out, e...)
	out = append(out, m.Cmt...)
	if len(out) != move1Len {
		return nil, fmt.Errorf("Move 1 length %d, want %d", len(out), move1Len)
	}
	return out, nil
}

func decodeMove1(b []byte) (Move1, error) {
	if len(b) != move1Len {
		return Move1{}, fmt.Errorf("Move 1 length %d, want %d", len(b), move1Len)
	}
	off := 0
	take := func(n int) []byte {
		s := b[off : off+n]
		off += n
		return s
	}
	pid, err := classical.G1FromBytes(take(g1Len))
	if err != nil {
		return Move1{}, err
	}
	s1, err := classical.G1FromBytes(take(g1Len))
	if err != nil {
		return Move1{}, err
	}
	s2, err := classical.G1FromBytes(take(g1Len))
	if err != nil {
		return Move1{}, err
	}
	c, err := classical.ScalarFromBytesStrict(take(scalarLen))
	if err != nil {
		return Move1{}, err
	}
	s, err := classical.ScalarFromBytesStrict(take(scalarLen))
	if err != nil {
		return Move1{}, err
	}
	epk, err := decodeRistretto(take(ristrettoLen))
	if err != nil {
		return Move1{}, err
	}
	d, err := decodeRistretto(take(ristrettoLen))
	if err != nil {
		return Move1{}, err
	}
	e, err := decodeRistretto(take(ristrettoLen))
	if err != nil {
		return Move1{}, err
	}
	cmt := append([]byte(nil), take(commitLen)...)
	return Move1{
		Pid: pid, Sigma1: s1, Sigma2: s2, C: c, S: s,
		EPK: epk, D: d, E: e, Cmt: cmt,
	}, nil
}

func decodeRistretto(b []byte) (group.Element, error) {
	e := ristretto.NewElement()
	if err := e.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return e, nil
}

func encodeRoster(roster []Move1) ([]byte, error) {
	out := make([]byte, 0, len(roster)*move1Len)
	for _, m := range roster {
		enc, err := encodeMove1(m)
		if err != nil {
			return nil, err
		}
		out = append(out, enc...)
	}
	return out, nil
}

func encodeBPid(roster []Move1) ([]byte, error) {
	var out []byte
	for _, m := range roster {
		pid, err := encodeG1(m.Pid)
		if err != nil {
			return nil, err
		}
		d, err := encodeRistretto(m.D)
		if err != nil {
			return nil, err
		}
		e, err := encodeRistretto(m.E)
		if err != nil {
			return nil, err
		}
		out = append(out, pid...)
		out = append(out, d...)
		out = append(out, e...)
		out = append(out, m.Cmt...)
	}
	return out, nil
}

func serS(indices []uint32) []byte {
	sorted := append([]uint32(nil), indices...)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j] < sorted[i] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	out := make([]byte, 0, 4*len(sorted))
	for _, j := range sorted {
		out = append(out, encodeIndex(j)...)
	}
	return out
}

func pidLess(a, b *classical.G1) (bool, error) {
	ab, err := encodeG1(a)
	if err != nil {
		return false, err
	}
	bb, err := encodeG1(b)
	if err != nil {
		return false, err
	}
	for i := 0; i < g1Len; i++ {
		if ab[i] < bb[i] {
			return true, nil
		}
		if ab[i] > bb[i] {
			return false, nil
		}
	}
	return false, nil
}

func pidEqual(a, b *classical.G1) bool {
	ab, err1 := encodeG1(a)
	bb, err2 := encodeG1(b)
	if err1 != nil || err2 != nil {
		return false
	}
	if len(ab) != len(bb) {
		return false
	}
	for i := range ab {
		if ab[i] != bb[i] {
			return false
		}
	}
	return true
}
