package tsig

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/group"
)

func randomNonzeroR() (group.Scalar, error) {
	for {
		s := ristretto.RandomScalar(rand.Reader)
		if !s.IsZero() {
			return s, nil
		}
	}
}

func randomR() group.Scalar {
	return ristretto.RandomScalar(rand.Reader)
}

// dealerFault replaces one delivered share so a test can force a failed check.
type dealerFault struct {
	device int
}

// KeyDistribute runs the one-time dealer setup of the construction.
// Indices are a random permutation of {1,...,n}. Each signer receives VSS
// and its own share, then checks that share against VSS.
func KeyDistribute(n, t int) (*GroupKey, []Share, error) {
	return dealerKeyDistribute(n, t, nil)
}

func dealerKeyDistribute(n, t int, fault *dealerFault) (*GroupKey, []Share, error) {
	if t < 2 || n < t {
		return nil, nil, fmt.Errorf("need 2 <= t <= n, got t=%d n=%d", t, n)
	}

	poly := make([]group.Scalar, t)
	a0, err := randomNonzeroR()
	if err != nil {
		return nil, nil, err
	}
	poly[0] = a0
	for k := 1; k < t; k++ {
		poly[k] = randomR()
	}
	vss := make([]group.Element, t)
	for k := 0; k < t; k++ {
		vss[k] = ristretto.NewElement().MulGen(poly[k])
	}
	if vss[0].IsIdentity() {
		return nil, nil, fmt.Errorf("dealer group key is the identity")
	}

	perm, err := randomPermutation(n)
	if err != nil {
		return nil, nil, err
	}

	out := make([]Share, n)
	for i := 0; i < n; i++ {
		index := uint32(perm[i])
		x := ristretto.NewScalar().SetUint64(uint64(index))
		secret := evalPoly(poly, x)
		if fault != nil && fault.device == i {
			secret = ristretto.NewScalar().Add(secret, ristretto.NewScalar().SetUint64(1))
		}
		if err := checkFeldmanShare(index, secret, vss); err != nil {
			return nil, nil, fmt.Errorf("signer %d rejected dealer share: %w", i+1, err)
		}
		out[i] = Share{
			Index:  index,
			Secret: secret,
			Public: ristretto.NewElement().MulGen(secret),
		}
	}

	for k := range poly {
		poly[k].SetUint64(0)
	}

	return &GroupKey{
		PublicKey: ristretto.NewElement().Set(vss[0]),
		VSS:       vss,
		N:         n,
		T:         t,
	}, out, nil
}

func randomPermutation(n int) ([]int, error) {
	perm := make([]int, n)
	for i := 0; i < n; i++ {
		perm[i] = i + 1
	}
	for i := n - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, err
		}
		j := int(jBig.Int64())
		perm[i], perm[j] = perm[j], perm[i]
	}
	return perm, nil
}

func evalPoly(coeffs []group.Scalar, x group.Scalar) group.Scalar {
	acc := ristretto.NewScalar().Set(coeffs[len(coeffs)-1])
	for i := len(coeffs) - 2; i >= 0; i-- {
		acc.Mul(acc, x)
		acc.Add(acc, coeffs[i])
	}
	return acc
}

func checkFeldmanShare(index uint32, secret group.Scalar, vss []group.Element) error {
	if secret == nil || len(vss) == 0 {
		return fmt.Errorf("missing share or vector")
	}
	acc := ristretto.NewElement().Set(vss[0])
	pow := ristretto.NewScalar().SetUint64(1)
	x := ristretto.NewScalar().SetUint64(uint64(index))
	for i := 1; i < len(vss); i++ {
		pow.Mul(pow, x)
		term := ristretto.NewElement().Mul(vss[i], pow)
		acc.Add(acc, term)
	}
	got := ristretto.NewElement().MulGen(secret)
	if !got.IsEqual(acc) {
		return fmt.Errorf("share %d failed VSS check", index)
	}
	return nil
}

func NewSigner(cred *Credential, share Share) *Signer {
	return &Signer{Cred: cred, Share: share, replay: make(map[string]struct{})}
}
