package frost

import (
	"crypto/sha512"
	"encoding/binary"
	"fmt"

	"github.com/cloudflare/circl/group"
)

// ---------------------------------------------------------------------------
// Hash functions — FROST(ristretto255, SHA-512) ciphersuite, RFC 9591 §6.3
// ---------------------------------------------------------------------------
//
// H1, H2, H3 produce scalars via hash-to-field (circl implements RFC 9380).
// H4, H5 produce byte strings used as sub-inputs to H1.

// h1 is the binding factor hash: H1(m) = HashToScalar(m, contextString||"rho")
func h1(data []byte) group.Scalar {
	return g.HashToScalar(data, []byte(contextString+"rho"))
}

// h2 is the challenge hash: H2(m) = HashToScalar(m, contextString||"chal")
func h2(data []byte) group.Scalar {
	return g.HashToScalar(data, []byte(contextString+"chal"))
}

// h3 is the nonce hash: H3(m) = HashToScalar(m, contextString||"nonce")
func h3(data []byte) group.Scalar {
	return g.HashToScalar(data, []byte(contextString+"nonce"))
}

// h4 is the message digest: H4(m) = SHA-512(contextString||"msg"||m)
func h4(msg []byte) []byte {
	h := sha512.New()
	h.Write([]byte(contextString + "msg"))
	h.Write(msg)
	return h.Sum(nil)
}

// h5 is the commitment list digest: H5(m) = SHA-512(contextString||"com"||m)
func h5(data []byte) []byte {
	h := sha512.New()
	h.Write([]byte(contextString + "com"))
	h.Write(data)
	return h.Sum(nil)
}

// ---------------------------------------------------------------------------
// Commitment list encoding (RFC 9591 §4.3)
// ---------------------------------------------------------------------------

// encodeCommitmentList serialises the sorted commitment list as:
// for each entry: I2OSP(i, 2) || SerializeElement(D_i) || SerializeElement(E_i)
// (RFC 9591 §4.3 — index is big-endian.)
// The list MUST already be sorted in ascending order by Index.
func encodeCommitmentList(sorted []NonceCommitment) ([]byte, error) {
	indexBuf := make([]byte, 2)
	var buf []byte
	for _, c := range sorted {
		binary.BigEndian.PutUint16(indexBuf, c.Index)

		hBytes, err := c.Hiding.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("frost: encode hiding commitment for %d: %w", c.Index, err)
		}
		bBytes, err := c.Binding.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("frost: encode binding commitment for %d: %w", c.Index, err)
		}

		buf = append(buf, indexBuf...)
		buf = append(buf, hBytes...)
		buf = append(buf, bBytes...)
	}
	return buf, nil
}

// ---------------------------------------------------------------------------
// Binding factors (RFC 9591 §4.4)
// ---------------------------------------------------------------------------

// bindingFactorEntry pairs a participant index with its binding factor ρ_i.
type bindingFactorEntry struct {
	index  uint16
	factor group.Scalar
}

// computeBindingFactors computes ρ_i for every participant in the sorted
// commitment list (RFC 9591 §4.4).
//
// rho_input_prefix = SerializeElement(PK) || H4(msg) || H5(encoded_comm_list)
// ρ_i = H1(rho_input_prefix || I2OSP(i, 2))  (RFC 9591 §4.4)
func computeBindingFactors(
	sorted []NonceCommitment,
	msg []byte,
	groupPK group.Element,
) ([]bindingFactorEntry, error) {
	pkBytes, err := groupPK.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("frost: serialize group public key: %w", err)
	}

	encoded, err := encodeCommitmentList(sorted)
	if err != nil {
		return nil, err
	}

	msgHash := h4(msg)
	commHash := h5(encoded)

	// Build the shared prefix once; append the per-participant index inside
	// the loop using a fresh slice to avoid aliasing the prefix backing array.
	prefix := make([]byte, 0, len(pkBytes)+len(msgHash)+len(commHash))
	prefix = append(prefix, pkBytes...)
	prefix = append(prefix, msgHash...)
	prefix = append(prefix, commHash...)

	factors := make([]bindingFactorEntry, len(sorted))
	idxBuf := make([]byte, 2)
	for i, c := range sorted {
		binary.BigEndian.PutUint16(idxBuf, c.Index)
		input := make([]byte, len(prefix)+2)
		copy(input, prefix)
		copy(input[len(prefix):], idxBuf)
		factors[i] = bindingFactorEntry{
			index:  c.Index,
			factor: h1(input),
		}
	}
	return factors, nil
}

// bindingFactorForParticipant returns ρ_i for the given participant index.
func bindingFactorForParticipant(factors []bindingFactorEntry, index uint16) (group.Scalar, error) {
	for _, f := range factors {
		if f.index == index {
			return f.factor, nil
		}
	}
	return nil, fmt.Errorf("frost: no binding factor for participant %d", index)
}

// ---------------------------------------------------------------------------
// Group commitment (RFC 9591 §4.5)
// ---------------------------------------------------------------------------

// computeGroupCommitment computes R = Σ_j (D_j + ρ_j·E_j).
// The commitment list MUST be sorted by index.
func computeGroupCommitment(
	sorted []NonceCommitment,
	factors []bindingFactorEntry,
) (group.Element, error) {
	R := g.Identity()
	for _, c := range sorted {
		rho, err := bindingFactorForParticipant(factors, c.Index)
		if err != nil {
			return nil, err
		}
		// ρ_j · E_j
		bindingContrib := g.NewElement().Mul(c.Binding, rho)
		// D_j + ρ_j·E_j
		term := g.NewElement().Add(c.Hiding, bindingContrib)
		// R += term
		R = g.NewElement().Add(R, term)
	}
	return R, nil
}

// ---------------------------------------------------------------------------
// Challenge (RFC 9591 §4.6)
// ---------------------------------------------------------------------------

// computeChallenge computes c = H2(R || PK || msg).
func computeChallenge(R, groupPK group.Element, msg []byte) (group.Scalar, error) {
	rBytes, err := R.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("frost: serialize R: %w", err)
	}
	pkBytes, err := groupPK.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("frost: serialize PK: %w", err)
	}

	input := make([]byte, 0, len(rBytes)+len(pkBytes)+len(msg))
	input = append(input, rBytes...)
	input = append(input, pkBytes...)
	input = append(input, msg...)
	return h2(input), nil
}

// ---------------------------------------------------------------------------
// Lagrange interpolation (RFC 9591 §4.2)
// ---------------------------------------------------------------------------

// lagrangeCoefficient computes the Lagrange coefficient for participant index
// within the signing set S = participants:
//
//	λ_i = Π_{j ∈ S, j≠i}  j · (j − i)^{−1}  (mod q)
func lagrangeCoefficient(index uint16, participants []uint16) (group.Scalar, error) {
	xi := g.NewScalar().SetUint64(uint64(index))
	num := g.NewScalar().SetUint64(1)
	den := g.NewScalar().SetUint64(1)
	tmp := g.NewScalar()
	numTmp := g.NewScalar()
	denTmp := g.NewScalar()

	for _, j := range participants {
		if j == index {
			continue
		}
		xj := g.NewScalar().SetUint64(uint64(j))

		numTmp.Mul(num, xj)     // num * j
		num.Set(numTmp)

		tmp.Sub(xj, xi)         // j − i
		denTmp.Mul(den, tmp)    // den * (j − i)
		den.Set(denTmp)
	}

	if den.IsZero() {
		return nil, fmt.Errorf("frost: zero denominator in Lagrange coefficient for participant %d (duplicate index?)", index)
	}

	den.Inv(den)
	result := g.NewScalar().Mul(num, den)
	return result, nil
}
