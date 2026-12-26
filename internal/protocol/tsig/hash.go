package tsig

import (
	"crypto/sha256"
	"crypto/sha512"
	"fmt"

	"github.com/cloudflare/circl/group"

	"tsig/internal/crypto/classical"
)

func hashToG(roundID []byte) (*classical.G1, error) {
	return classical.HashToG1(roundID, []byte(DSTPid))
}

func hashToS(epoch string, attr []byte) (*classical.Scalar, error) {
	in := appendLen(nil, []byte(epoch))
	in = append(in, attr...)
	return classical.HashToScalar(in, []byte(DSTAttr))
}

func hashIssue(pp PublicParams, pk *classical.PSKeyPair2Public, K, Ak *classical.G1) (*classical.Scalar, error) {
	pkb, err := encodeIssuerPK(pk)
	if err != nil {
		return nil, err
	}
	kb, err := encodeG1(K)
	if err != nil {
		return nil, err
	}
	ab, err := encodeG1(Ak)
	if err != nil {
		return nil, err
	}
	in := encodePP(pp)
	in = append(in, pkb...)
	in = append(in, kb...)
	in = append(in, ab...)
	return classical.HashToScalar(in, []byte(DSTIssue))
}

func hashAdmit(
	pk *classical.PSKeyPair2Public,
	pid, sigma1, sigma2 *classical.G1,
	agt *classical.GT,
	apid *classical.G1,
	m2 *classical.Scalar,
	pp PublicParams,
	hRound *classical.G1,
	roundID []byte,
	epk, d, e group.Element,
	cmt []byte,
) (*classical.Scalar, error) {
	pkb, err := encodeIssuerPK(pk)
	if err != nil {
		return nil, err
	}
	pidb, err := encodeG1(pid)
	if err != nil {
		return nil, err
	}
	s1, err := encodeG1(sigma1)
	if err != nil {
		return nil, err
	}
	s2, err := encodeG1(sigma2)
	if err != nil {
		return nil, err
	}
	agtb, err := classical.GTToBytes(agt)
	if err != nil {
		return nil, err
	}
	apidb, err := encodeG1(apid)
	if err != nil {
		return nil, err
	}
	m2b, err := encodeScalar(m2)
	if err != nil {
		return nil, err
	}
	hb, err := encodeG1(hRound)
	if err != nil {
		return nil, err
	}
	epkb, err := encodeRistretto(epk)
	if err != nil {
		return nil, err
	}
	db, err := encodeRistretto(d)
	if err != nil {
		return nil, err
	}
	eb, err := encodeRistretto(e)
	if err != nil {
		return nil, err
	}
	in := append([]byte(nil), pkb...)
	in = append(in, pidb...)
	in = append(in, s1...)
	in = append(in, s2...)
	in = append(in, agtb...)
	in = append(in, apidb...)
	in = append(in, m2b...)
	in = appendLen(in, []byte(pp.Epoch))
	in = appendLen(in, pp.Attr)
	in = append(in, hb...)
	in = appendLen(in, roundID)
	in = append(in, epkb...)
	in = append(in, db...)
	in = append(in, eb...)
	in = append(in, cmt...)
	return classical.HashToScalar(in, []byte(DSTAdmit))
}

func hashCommit(roundID []byte, pid *classical.G1, j uint32, r []byte) ([]byte, error) {
	pidb, err := encodeG1(pid)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(DSTCommit))
	h.Write(appendLen(nil, roundID))
	h.Write(pidb)
	h.Write(encodeIndex(j))
	h.Write(r)
	return h.Sum(nil), nil
}

func hashBind(pid *classical.G1, msg, bpid []byte) (group.Scalar, error) {
	pidb, err := encodeG1(pid)
	if err != nil {
		return nil, err
	}
	in := append([]byte(nil), pidb...)
	in = appendLen(in, msg)
	in = append(in, bpid...)
	return ristretto.HashToScalar(in, []byte(DSTBind)), nil
}

func hashMask(maskKey, roundID, roster, ser, msg []byte) (group.Scalar, error) {
	if len(maskKey) != 32 {
		return nil, fmt.Errorf("mask key length %d", len(maskKey))
	}
	in := append([]byte(nil), maskKey...)
	in = appendLen(in, roundID)
	in = append(in, roster...)
	in = append(in, ser...)
	in = appendLen(in, msg)
	return ristretto.HashToScalar(in, []byte(DSTMask)), nil
}

func kdf(dh group.Element, roundID, roster, msg []byte, minPid, maxPid *classical.G1) (aeadKey, maskKey []byte, err error) {
	dhb, err := encodeRistretto(dh)
	if err != nil {
		return nil, nil, err
	}
	minb, err := encodeG1(minPid)
	if err != nil {
		return nil, nil, err
	}
	maxb, err := encodeG1(maxPid)
	if err != nil {
		return nil, nil, err
	}
	h := sha512.New()
	h.Write([]byte(DSTKDF))
	h.Write(dhb)
	h.Write(appendLen(nil, roundID))
	h.Write(roster)
	h.Write(appendLen(nil, msg))
	h.Write(minb)
	h.Write(maxb)
	sum := h.Sum(nil)
	return sum[:32], sum[32:], nil
}

func hashDKG(vec []group.Element) ([]byte, error) {
	in := []byte(DSTDkg)
	for _, e := range vec {
		b, err := encodeRistretto(e)
		if err != nil {
			return nil, err
		}
		if len(b) != ristrettoLen {
			return nil, fmt.Errorf("ristretto encoding length %d", len(b))
		}
		in = append(in, b...)
	}
	sum := sha256.Sum256(in)
	return sum[:], nil
}

func hashH2(R, pk group.Element, msg []byte) (group.Scalar, error) {
	rb, err := encodeRistretto(R)
	if err != nil {
		return nil, err
	}
	pkb, err := encodeRistretto(pk)
	if err != nil {
		return nil, err
	}
	in := append(rb, pkb...)
	in = append(in, msg...)
	return ristretto.HashToScalar(in, []byte(frostContext+"chal")), nil
}
