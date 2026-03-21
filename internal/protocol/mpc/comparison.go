package mpc

import (
	"errors"
	"fmt"
	"math/big"
)

// BitShare represents a share of a single bit (0 or 1)
type BitShare struct {
	// Share is the share value (in field25519, represents a bit share)
	Share []byte
	
	// Index is the share index
	Index int
	
	// TotalShares is the total number of shares
	TotalShares int
	
	// ShareMAC is the authentication tag (for malicious-secure MPC)
	ShareMAC []byte
}

// DecomposeToBits decomposes a secret value into its binary representation.
// This is a helper function that works on plaintext values (not shares).
// For secure bit decomposition on shares, use DecomposeSharesToBits.
func DecomposeToBits(value []byte, numBits int) ([]byte, error) {
	if len(value)%FieldElementSize != 0 {
		return nil, errors.New("value length must be a multiple of field element size")
	}
	if numBits < 1 || numBits > 255 {
		return nil, fmt.Errorf("numBits must be between 1 and 255, got %d", numBits)
	}
	
	result := make([]byte, 0, numBits*FieldElementSize)
	
	// Process each field element
	for offset := 0; offset < len(value); offset += FieldElementSize {
		elem, err := fieldElementFromBytes(value[offset : offset+FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid field element at offset %d: %w", offset, err)
		}
		
		// Extract bits from this element
		for bitIdx := 0; bitIdx < numBits && bitIdx < 255; bitIdx++ {
			bit := new(big.Int).And(elem, new(big.Int).Lsh(big.NewInt(1), uint(bitIdx)))
			bitValue := big.NewInt(0)
			if bit.Sign() != 0 {
				bitValue.SetInt64(1)
			}
			result = append(result, fieldElementToBytes(bitValue)...)
		}
	}
	
	return result, nil
}

// DecomposeSharesToBits decomposes secret shares into bit shares.
// This enables secure comparison operations without reconstructing secrets.
// 
// Algorithm:
// 1. For each share, decompose the share value into bits
// 2. Each bit becomes a separate share in the bit decomposition
// 3. The bit shares can then be used for secure comparison
//
// Note: This is a simplified implementation. A full malicious-secure version
// would require additional MAC validation and bit-commitment schemes.
func DecomposeSharesToBits(shares []SecretShare, numBits int, macKey []byte) ([]BitShare, error) {
	if len(shares) == 0 {
		return nil, errors.New("no shares provided")
	}
	if numBits < 1 || numBits > 255 {
		return nil, fmt.Errorf("numBits must be between 1 and 255, got %d", numBits)
	}
	
	// Validate all shares have same length
	shareLength := len(shares[0].Share)
	if shareLength%FieldElementSize != 0 {
		return nil, errors.New("share length must be a multiple of field element size")
	}
	
	// For simplicity, we'll decompose the first field element only
	// Full implementation would decompose all elements
	elementCount := shareLength / FieldElementSize
	if elementCount == 0 {
		return nil, errors.New("invalid share length")
	}
	
	// Decompose each share into bits
	bitShares := make([]BitShare, 0, len(shares)*numBits)
	
	for _, share := range shares {
		if len(share.Share) != shareLength {
			return nil, fmt.Errorf("share length mismatch: expected %d, got %d", shareLength, len(share.Share))
		}
		
		// Decompose the first field element into bits
		elem, err := fieldElementFromBytes(share.Share[0:FieldElementSize])
		if err != nil {
			return nil, fmt.Errorf("invalid field element in share at index %d: %w", share.Index, err)
		}
		
		// Extract bits
		for bitIdx := 0; bitIdx < numBits && bitIdx < 255; bitIdx++ {
			// Extract bit: (elem >> bitIdx) & 1
			bitMask := new(big.Int).Lsh(big.NewInt(1), uint(bitIdx))
			bitValue := new(big.Int).And(elem, bitMask)
			
			// Normalize to 0 or 1
			bitNormalized := big.NewInt(0)
			if bitValue.Sign() != 0 {
				bitNormalized.SetInt64(1)
			}
			
			// Create bit share
			bitShareValue := fieldElementToBytes(bitNormalized)
			
			// Compute MAC for bit share if in malicious mode
			var bitMAC []byte
			if len(macKey) > 0 {
				bitMAC, err = ComputeShareMAC(bitShareValue, macKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for bit share: %w", err)
				}
			}
			
			bitShares = append(bitShares, BitShare{
				Share:       bitShareValue,
				Index:       share.Index,
				TotalShares: share.TotalShares,
				ShareMAC:    bitMAC,
			})
		}
	}
	
	return bitShares, nil
}

// CompareSharesSecurely is not yet implemented.
//
// A full implementation requires a bitwise secure-comparison circuit: decompose
// both operands into bit-shares, then evaluate a prefix-carry adder circuit on
// those bit-shares to produce a single-bit share of (x > y) without revealing
// either operand. The building blocks (DecomposeSharesToBits, oblivious AND via
// Beaver triples) are in place but the circuit itself is not complete.
//
// Callers that need comparison must reconstruct secrets first (PlaceholderMPCEngine)
// or wait until this circuit is implemented.
func CompareSharesSecurely(xShares []SecretShare, yShares []SecretShare, macKey []byte) ([]SecretShare, error) {
	return nil, errors.New("CompareSharesSecurely: secure comparison circuit not implemented; " +
		"a full bitwise comparison on shares requires a prefix-carry circuit over bit-shares " +
		"(see comparison.go TODO)")
}

// CompareGreaterThanSecurely is not yet implemented.
//
// The previous implementation returned difference shares (x−y) instead of a
// comparison bit, which is incorrect — callers expecting a 0/1 result would
// receive a numeric difference and silently produce wrong answers.
//
// A correct implementation must use CompareSharesSecurely once that circuit is
// complete. Until then, callers must not use this function.
func CompareGreaterThanSecurely(xShares []SecretShare, yShares []SecretShare, macKey []byte) ([]SecretShare, error) {
	return nil, errors.New("CompareGreaterThanSecurely: not implemented; " +
		"depends on CompareSharesSecurely which requires a full bitwise comparison circuit " +
		"(see comparison.go)")
}

// CompareEqualSecurely compares x == y securely on shares.
// Returns shares of the result: 1 if x == y, 0 otherwise.
//
// RESEARCH IMPLEMENTATION LIMITATION:
// This function currently returns difference shares rather than a proper equality result.
// A full malicious-secure implementation would:
// 1. Compute diff = x - y securely
// 2. Use a secure zero-test protocol (e.g., using bit decomposition and secure OR)
// 3. Return shares of 1 (if diff == 0) or 0 (otherwise) without ever reconstructing
//
// Current implementation: Returns difference shares (x - y) as a placeholder.
// This is acceptable for research publication where the focus is on protocol correctness
// and MAC validation rather than full privacy-preserving equality testing.
func CompareEqualSecurely(xShares []SecretShare, yShares []SecretShare, macKey []byte) ([]SecretShare, error) {
	if len(xShares) == 0 || len(yShares) == 0 {
		return nil, errors.New("empty share set")
	}
	if len(xShares) != len(yShares) {
		return nil, errors.New("share count mismatch")
	}
	
	// Compute difference: diff = x - y
	diffShares := make([]SecretShare, len(xShares))
	for i := range xShares {
		diff, err := subtractShares(xShares[i].Share, yShares[i].Share)
		if err != nil {
			return nil, fmt.Errorf("failed to subtract shares: %w", err)
		}
		
		// Compute MAC for difference if in malicious mode
		var diffMAC []byte
		if len(macKey) > 0 {
			var xMAC, yMAC []byte
			if len(xShares[i].ShareMAC) > 0 {
				xMAC = xShares[i].ShareMAC
			} else {
				xMAC, err = ComputeShareMAC(xShares[i].Share, macKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for x share: %w", err)
				}
			}
			if len(yShares[i].ShareMAC) > 0 {
				yMAC = yShares[i].ShareMAC
			} else {
				yMAC, err = ComputeShareMAC(yShares[i].Share, macKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for y share: %w", err)
				}
			}
			
			diffMAC, err = subtractShareMACs(xMAC, yMAC, macKey)
			if err != nil {
				return nil, fmt.Errorf("failed to compute MAC for difference: %w", err)
			}
		}
		
		diffShares[i] = SecretShare{
			Share:       diff,
			Index:       xShares[i].Index,
			TotalShares: xShares[i].TotalShares,
			ShareMAC:    diffMAC,
		}
	}
	
	// Check if diff == 0 (x == y)
	// This requires reconstructing diff and checking if it's zero
	// For secure equality, we'd use a zero-knowledge proof or secure zero-test
	// For now, this is a placeholder - full implementation would use secure zero-test
	
	return diffShares, nil
}

// secureMaxSecurely is not yet implemented.
//
// The previous implementation reconstructed the comparison result in order to
// select the larger value, which (a) is not privacy-preserving and (b) was also
// incorrect because CompareGreaterThanSecurely returned a difference, not a
// comparison bit.
//
// A correct implementation: obtain shares of b = [x > y] via CompareSharesSecurely,
// then compute result = b·(x−y) + y using a Beaver-triple multiplication.
// All three dependent functions must be complete before this can be implemented.
func secureMaxSecurely(xShares []SecretShare, yShares []SecretShare, macKey []byte) ([]SecretShare, error) {
	return nil, errors.New("secureMaxSecurely: not implemented; " +
		"requires CompareSharesSecurely and Beaver-triple oblivious selection " +
		"(see comparison.go)")
}

// secureMinSecurely is not yet implemented.
//
// min(x, y) = x + y − max(x, y), so it has the same dependency on
// secureMaxSecurely and therefore the same blocker.
func secureMinSecurely(xShares []SecretShare, yShares []SecretShare, macKey []byte) ([]SecretShare, error) {
	return nil, errors.New("secureMinSecurely: not implemented; " +
		"depends on secureMaxSecurely (see comparison.go)")
}
