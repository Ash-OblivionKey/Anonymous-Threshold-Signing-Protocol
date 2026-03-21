package mpc

import (
	"errors"
	"fmt"
	"math/big"
)

// MinParticipantsForSharing is the minimum number of shares required for Shamir secret sharing
// This is the same as MinParticipants but used in the context of secret sharing
const MinParticipantsForSharing = MinParticipants

func evaluatePolynomial(coefficients []*big.Int, x *big.Int) *big.Int {
	result := big.NewInt(0)
	xPower := big.NewInt(1)

	for _, coeff := range coefficients {
		term := fieldMul(coeff, xPower)
		result = fieldAdd(result, term)
		xPower = fieldMul(xPower, x)
	}

	return result
}

func lagrangeInterpolation(shares []struct {
	x *big.Int
	y *big.Int
}) (*big.Int, error) {
	if len(shares) == 0 {
		return nil, errors.New("no shares provided")
	}

	result := big.NewInt(0)
	zero := big.NewInt(0)

	for i := 0; i < len(shares); i++ {
		xi := shares[i].x
		yi := shares[i].y

		numerator := big.NewInt(1)
		denominator := big.NewInt(1)

		for j := 0; j < len(shares); j++ {
			if i == j {
				continue
			}
			xj := shares[j].x
			numerator = fieldMul(numerator, fieldSub(zero, xj))
			denominator = fieldMul(denominator, fieldSub(xi, xj))
		}

		denInv, err := fieldInv(denominator)
		if err != nil {
			return nil, fmt.Errorf("lagrange interpolation failed: %w", err)
		}

		li0 := fieldMul(numerator, denInv)
		result = fieldAdd(result, fieldMul(yi, li0))
	}

	return result, nil
}

// GenerateShamirShares generates secret shares using Shamir's secret sharing scheme.
// Each field element is encoded as 32 bytes (big-endian, canonical).
func GenerateShamirShares(secret []byte, numShares int) ([]SecretShare, error) {
	if numShares < MinParticipantsForSharing {
		return nil, fmt.Errorf("number of shares must be at least %d, got %d", MinParticipantsForSharing, numShares)
	}
	if len(secret) == 0 {
		return nil, errors.New("secret cannot be empty")
	}
	if err := validateFieldElements(secret); err != nil {
		return nil, err
	}

	shares := make([]SecretShare, numShares)
	secretLength := len(secret)

	for i := 0; i < numShares; i++ {
		shares[i] = SecretShare{
			Share:       make([]byte, secretLength),
			Index:       i + 1,
			TotalShares: numShares,
		}
	}

	numElements := secretLength / FieldElementSize
	for elementIdx := 0; elementIdx < numElements; elementIdx++ {
		start := elementIdx * FieldElementSize
		end := start + FieldElementSize
		secretElem, err := fieldElementFromBytes(secret[start:end])
		if err != nil {
			return nil, fmt.Errorf("invalid field element at index %d: %w", elementIdx, err)
		}

		coefficients := make([]*big.Int, numShares)
		coefficients[0] = secretElem
		for i := 1; i < numShares; i++ {
			coeff, err := randomFieldElement()
			if err != nil {
				return nil, err
			}
			coefficients[i] = coeff
		}

		for shareIdx := 0; shareIdx < numShares; shareIdx++ {
			x := big.NewInt(int64(shareIdx + 1))
			value := evaluatePolynomial(coefficients, x)
			copy(shares[shareIdx].Share[start:end], fieldElementToBytes(value))
		}
	}

	return shares, nil
}

// ReconstructShamirSecret reconstructs the secret from shares using Lagrange interpolation.
func ReconstructShamirSecret(shares []SecretShare) ([]byte, error) {
	if len(shares) == 0 {
		return nil, errors.New("no shares provided")
	}
	if len(shares[0].Share) == 0 {
		return nil, errors.New("first share has zero length")
	}

	secretLength := len(shares[0].Share)
	if secretLength%FieldElementSize != 0 {
		return nil, errors.New("share length must be a multiple of field element size")
	}

	totalShares := shares[0].TotalShares
	if totalShares < MinParticipantsForSharing {
		return nil, fmt.Errorf("invalid total shares: %d (must be at least %d)", totalShares, MinParticipantsForSharing)
	}
	if len(shares) < totalShares {
		return nil, fmt.Errorf("need %d shares, got %d", totalShares, len(shares))
	}

	for i, share := range shares {
		if len(share.Share) != secretLength {
			return nil, fmt.Errorf("share %d has length %d, expected %d", i, len(share.Share), secretLength)
		}
		if share.TotalShares != totalShares {
			return nil, fmt.Errorf("share %d has total shares %d, expected %d", i, share.TotalShares, totalShares)
		}
		if share.Index < 1 || share.Index > totalShares {
			return nil, fmt.Errorf("share %d has invalid index %d", i, share.Index)
		}
	}

	secret := make([]byte, secretLength)
	numElements := secretLength / FieldElementSize

	for elementIdx := 0; elementIdx < numElements; elementIdx++ {
		start := elementIdx * FieldElementSize
		end := start + FieldElementSize

		elementShares := make([]struct {
			x *big.Int
			y *big.Int
		}, len(shares))

		for i, share := range shares {
			y, err := fieldElementFromBytes(share.Share[start:end])
			if err != nil {
				return nil, fmt.Errorf("invalid share element at index %d: %w", elementIdx, err)
			}
			elementShares[i] = struct {
				x *big.Int
				y *big.Int
			}{
				x: big.NewInt(int64(share.Index)),
				y: y,
			}
		}

		value, err := lagrangeInterpolation(elementShares)
		if err != nil {
			return nil, fmt.Errorf("failed to reconstruct element %d: %w", elementIdx, err)
		}
		copy(secret[start:end], fieldElementToBytes(value))
	}

	return secret, nil
}
