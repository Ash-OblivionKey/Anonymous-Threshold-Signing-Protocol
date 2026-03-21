package mpc

import (
	"errors"
	"fmt"
	"sort"
)

type BeaverTriple struct {
	AShares []SecretShare
	BShares []SecretShare
	CShares []SecretShare
}

func GenerateBeaverTriple(numShares int, elementCount int) (*BeaverTriple, error) {
	if numShares < MinParticipants {
		return nil, fmt.Errorf("number of shares must be at least %d, got %d", MinParticipants, numShares)
	}
	if elementCount < 1 {
		return nil, errors.New("element count must be at least 1")
	}

	aBytes := make([]byte, 0, elementCount*FieldElementSize)
	bBytes := make([]byte, 0, elementCount*FieldElementSize)
	cBytes := make([]byte, 0, elementCount*FieldElementSize)

	for i := 0; i < elementCount; i++ {
		aElem, err := randomFieldElement()
		if err != nil {
			return nil, err
		}
		bElem, err := randomFieldElement()
		if err != nil {
			return nil, err
		}
		cElem := fieldMul(aElem, bElem)

		aBytes = append(aBytes, fieldElementToBytes(aElem)...)
		bBytes = append(bBytes, fieldElementToBytes(bElem)...)
		cBytes = append(cBytes, fieldElementToBytes(cElem)...)
	}

	aShares, err := GenerateShamirShares(aBytes, numShares)
	if err != nil {
		return nil, err
	}
	bShares, err := GenerateShamirShares(bBytes, numShares)
	if err != nil {
		return nil, err
	}
	cShares, err := GenerateShamirShares(cBytes, numShares)
	if err != nil {
		return nil, err
	}

	return &BeaverTriple{
		AShares: aShares,
		BShares: bShares,
		CShares: cShares,
	}, nil
}

// ValidateBeaverTriple verifies that a Beaver triple is valid: c = a * b.
// This checks triple consistency for malicious-secure MPC.
func ValidateBeaverTriple(triple *BeaverTriple) error {
	if triple == nil {
		return errors.New("triple cannot be nil")
	}
	if len(triple.AShares) == 0 || len(triple.BShares) == 0 || len(triple.CShares) == 0 {
		return errors.New("triple shares cannot be empty")
	}
	if len(triple.AShares) != len(triple.BShares) || len(triple.AShares) != len(triple.CShares) {
		return errors.New("triple share count mismatch")
	}
	
	// Reconstruct a, b, and c from their shares
	aValue, err := ReconstructShamirSecret(triple.AShares)
	if err != nil {
		return fmt.Errorf("failed to reconstruct a: %w", err)
	}
	bValue, err := ReconstructShamirSecret(triple.BShares)
	if err != nil {
		return fmt.Errorf("failed to reconstruct b: %w", err)
	}
	cValue, err := ReconstructShamirSecret(triple.CShares)
	if err != nil {
		return fmt.Errorf("failed to reconstruct c: %w", err)
	}
	
	// Verify c = a * b (element-wise)
	if len(aValue) != len(bValue) || len(aValue) != len(cValue) {
		return errors.New("triple value length mismatch")
	}
	if len(aValue)%FieldElementSize != 0 {
		return errors.New("triple value length must be a multiple of field element size")
	}
	
	for offset := 0; offset < len(aValue); offset += FieldElementSize {
		aElem, err := fieldElementFromBytes(aValue[offset : offset+FieldElementSize])
		if err != nil {
			return fmt.Errorf("invalid a element at offset %d: %w", offset, err)
		}
		bElem, err := fieldElementFromBytes(bValue[offset : offset+FieldElementSize])
		if err != nil {
			return fmt.Errorf("invalid b element at offset %d: %w", offset, err)
		}
		cElem, err := fieldElementFromBytes(cValue[offset : offset+FieldElementSize])
		if err != nil {
			return fmt.Errorf("invalid c element at offset %d: %w", offset, err)
		}
		
		expectedC := fieldMul(aElem, bElem)
		if cElem.Cmp(expectedC) != 0 {
			return fmt.Errorf("triple consistency check failed at offset %d: c != a * b", offset)
		}
	}
	
	return nil
}

func orderSharesByIndex(shares []SecretShare, expected int) ([]SecretShare, error) {
	if len(shares) == 0 {
		return nil, errors.New("no shares provided")
	}
	if expected < MinParticipants {
		return nil, fmt.Errorf("expected participants must be at least %d, got %d", MinParticipants, expected)
	}

	// Fast path: check if shares are already sorted (common case from GenerateShamirShares)
	alreadySorted := true
	for i := 1; i < len(shares); i++ {
		if shares[i].Index <= shares[i-1].Index {
			alreadySorted = false
			break
		}
	}

	var ordered []SecretShare
	if alreadySorted {
		// Shares already sorted, just copy and validate
		ordered = make([]SecretShare, len(shares))
		copy(ordered, shares)
	} else {
		// Need to sort
		ordered = make([]SecretShare, len(shares))
		copy(ordered, shares)
		sort.Slice(ordered, func(i, j int) bool {
			return ordered[i].Index < ordered[j].Index
		})
	}

	seen := make(map[int]struct{}, len(ordered))
	for _, share := range ordered {
		if share.Index < 1 || share.Index > expected {
			return nil, fmt.Errorf("share index %d out of bounds (1..%d)", share.Index, expected)
		}
		if _, ok := seen[share.Index]; ok {
			return nil, fmt.Errorf("duplicate share index %d", share.Index)
		}
		seen[share.Index] = struct{}{}
	}

	if len(seen) < expected {
		return nil, fmt.Errorf("need %d shares, got %d", expected, len(seen))
	}

	return ordered, nil
}

func subtractShares(a []byte, b []byte) ([]byte, error) {
	if len(a) != len(b) {
		return nil, errors.New("share length mismatch")
	}
	if len(a)%FieldElementSize != 0 {
		return nil, errors.New("share length must be a multiple of field element size")
	}
	result := make([]byte, len(a))
	for offset := 0; offset < len(a); offset += FieldElementSize {
		aElem, err := fieldElementFromBytes(a[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		bElem, err := fieldElementFromBytes(b[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		diff := fieldSub(aElem, bElem)
		copy(result[offset:offset+FieldElementSize], fieldElementToBytes(diff))
	}
	return result, nil
}

// subtractShareMACs computes MAC(d) = MAC(x) - MAC(a) for malicious-secure MPC.
// This uses the linearity property: MAC(x - a) = MAC(x) - MAC(a).
func subtractShareMACs(macX []byte, macA []byte, macKey []byte) ([]byte, error) {
	if len(macX) != len(macA) {
		return nil, errors.New("MAC length mismatch")
	}
	if len(macX) == 0 {
		// If no MACs provided, return nil (not in malicious mode)
		return nil, nil
	}
	if len(macKey) == 0 {
		return nil, errors.New("MAC key required for MAC subtraction")
	}
	
	// MAC(x) - MAC(a) = (x * α) - (a * α) = (x - a) * α = MAC(x - a)
	// This works because MAC is linear: MAC(x + y) = MAC(x) + MAC(y)
	result := make([]byte, len(macX))
	for offset := 0; offset < len(macX); offset += FieldElementSize {
		macXElem, err := fieldElementFromBytes(macX[offset : offset+FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid MAC(x) element at offset %d: %w", offset, err)
		}
		macAElem, err := fieldElementFromBytes(macA[offset : offset+FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid MAC(a) element at offset %d: %w", offset, err)
		}
		diff := fieldSub(macXElem, macAElem)
		copy(result[offset:offset+FieldElementSize], fieldElementToBytes(diff))
	}
	return result, nil
}

// computeResultShareMAC computes MAC(z) = MAC(c) + d * MAC(b) + e * MAC(a) + d * e * α
// where z = x * y is computed via Beaver triples, d = x - a, e = y - b, and α is the MAC key.
// This formula ensures MAC(z) = z * α for malicious-secure MPC.
func computeResultShareMAC(macC []byte, macB []byte, macA []byte, d []byte, e []byte, macKey []byte) ([]byte, error) {
	if len(macC) != len(macB) || len(macC) != len(macA) {
		return nil, errors.New("MAC length mismatch")
	}
	if len(d) != len(e) || len(d) != len(macC) {
		return nil, errors.New("opening length mismatch with MAC length")
	}
	if len(macKey) != FieldElementSize {
		return nil, fmt.Errorf("MAC key must be %d bytes, got %d", FieldElementSize, len(macKey))
	}
	if len(macC)%FieldElementSize != 0 {
		return nil, errors.New("MAC length must be a multiple of field element size")
	}
	
	keyElem, err := fieldElementFromBytes(macKey)
	if err != nil {
		return nil, fmt.Errorf("invalid MAC key: %w", err)
	}
	
	result := make([]byte, len(macC))
	for offset := 0; offset < len(macC); offset += FieldElementSize {
		macCElem, err := fieldElementFromBytes(macC[offset : offset+FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid MAC(c) element at offset %d: %w", offset, err)
		}
		macBElem, err := fieldElementFromBytes(macB[offset : offset+FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid MAC(b) element at offset %d: %w", offset, err)
		}
		macAElem, err := fieldElementFromBytes(macA[offset : offset+FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid MAC(a) element at offset %d: %w", offset, err)
		}
		dElem, err := fieldElementFromBytes(d[offset : offset+FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid d element at offset %d: %w", offset, err)
		}
		eElem, err := fieldElementFromBytes(e[offset : offset+FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid e element at offset %d: %w", offset, err)
		}
		
		// MAC(z) = MAC(c) + d * MAC(b) + e * MAC(a) + d * e * α
		term1 := macCElem                                    // MAC(c)
		term2 := fieldMul(dElem, macBElem)                  // d * MAC(b)
		term3 := fieldMul(eElem, macAElem)                  // e * MAC(a)
		term4 := fieldMul(fieldMul(dElem, eElem), keyElem)  // d * e * α
		
		sum := fieldAdd(term1, term2)
		sum = fieldAdd(sum, term3)
		sum = fieldAdd(sum, term4)
		
		copy(result[offset:offset+FieldElementSize], fieldElementToBytes(sum))
	}
	
	return result, nil
}

func computeShareFromTriple(aShare []byte, bShare []byte, cShare []byte, d []byte, e []byte) ([]byte, error) {
	if len(aShare) != len(bShare) || len(aShare) != len(cShare) {
		return nil, errors.New("triple share length mismatch")
	}
	if len(d) != len(e) || len(d) != len(aShare) {
		return nil, errors.New("opening length mismatch")
	}
	if len(aShare)%FieldElementSize != 0 {
		return nil, errors.New("share length must be a multiple of field element size")
	}

	result := make([]byte, len(aShare))
	for offset := 0; offset < len(aShare); offset += FieldElementSize {
		aElem, err := fieldElementFromBytes(aShare[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		bElem, err := fieldElementFromBytes(bShare[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		cElem, err := fieldElementFromBytes(cShare[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		dElem, err := fieldElementFromBytes(d[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}
		eElem, err := fieldElementFromBytes(e[offset : offset+FieldElementSize])
		if err != nil {
			return nil, err
		}

		db := fieldMul(dElem, bElem)
		ea := fieldMul(eElem, aElem)
		de := fieldMul(dElem, eElem)

		sum := fieldAdd(cElem, db)
		sum = fieldAdd(sum, ea)
		sum = fieldAdd(sum, de)

		copy(result[offset:offset+FieldElementSize], fieldElementToBytes(sum))
	}

	return result, nil
}
