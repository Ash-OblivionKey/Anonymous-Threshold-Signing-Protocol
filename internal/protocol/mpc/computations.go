// Package mpc provides the multi-party computation engine implementation.
package mpc

import (
	"errors"
	"fmt"
	"math/big"
)

// ============================================================================
// COMPUTATION FUNCTIONS
// ============================================================================

// computeSum computes the sum of all participant secrets.
//
// WARNING: Reconstructs all secrets before computing (not secure MPC).
// Uses Shamir secret sharing reconstruction: first reconstructs each participant's secret,
// then computes the sum of all reconstructed secrets in field25519.
func (e *PlaceholderMPCEngine) computeSum() ([]byte, error) {
	if len(e.InputShares) == 0 {
		return nil, errors.New("no shares to compute")
	}

	// Reconstruct secrets from shares using Shamir reconstruction
	secrets, err := e.reconstructSecretsFromShares()
	if err != nil {
		return nil, fmt.Errorf("failed to reconstruct secrets: %w", err)
	}

	// Get result length from first secret
	var resultLength int
	for _, secret := range secrets {
		resultLength = len(secret)
		break
	}

	if resultLength == 0 {
		return nil, errors.New("reconstructed secrets have zero length")
	}

	// Compute sum of all secrets (in field25519 for each element)
	result := make([]byte, resultLength)

	for _, secret := range secrets {
		if len(secret) != resultLength {
			return nil, fmt.Errorf("secret length mismatch: expected %d, got %d", resultLength, len(secret))
		}

		if err := addFieldElementsInPlace(result, secret); err != nil {
			return nil, err
		}
	}

	return result, nil
}

// computeAverage computes the average of all participant secrets
// Uses proper Shamir reconstruction, then computes average in field25519
func (e *PlaceholderMPCEngine) computeAverage() ([]byte, error) {
	sum, err := e.computeSum()
	if err != nil {
		return nil, err
	}

	// Divide by number of participants in field25519
	numParticipants := e.ParticipantCount
	if numParticipants == 0 {
		// Fallback to Participants length for backward compatibility
		numParticipants = len(e.Participants)
	}
	if numParticipants == 0 {
		return nil, errors.New("no participants")
	}

	inv, err := fieldInv(big.NewInt(int64(numParticipants)))
	if err != nil {
		return nil, fmt.Errorf("failed to compute modular inverse of %d: %w", numParticipants, err)
	}
	return scaleFieldElements(sum, inv)
}

// computeMax computes the maximum value across all participant secrets.
//
// WARNING: Reconstructs all secrets before computing (not secure MPC).
// Uses Shamir reconstruction, then finds maximum.
// Note: This is simplified - proper MPC max requires comparison protocol on shares.
func (e *PlaceholderMPCEngine) computeMax() ([]byte, error) {
	// Reconstruct secrets from shares using Shamir reconstruction
	secrets, err := e.reconstructSecretsFromShares()
	if err != nil {
		return nil, fmt.Errorf("failed to reconstruct secrets: %w", err)
	}

	if len(secrets) == 0 {
		return nil, errors.New("no secrets to compute max")
	}

	// Get result length from first secret
	var resultLength int
	for _, secret := range secrets {
		resultLength = len(secret)
		break
	}

	// Initialize result with first secret
	var result []byte
	first := true
	for _, secret := range secrets {
		if len(secret) != resultLength {
			return nil, fmt.Errorf("secret length mismatch: expected %d, got %d", resultLength, len(secret))
		}

		if first {
			result = make([]byte, resultLength)
			copy(result, secret)
			first = false
		} else {
			// Compare byte-by-byte (big-endian) to find maximum
			for i := 0; i < resultLength; i++ {
				if secret[i] > result[i] {
					copy(result, secret)
					break
				} else if secret[i] < result[i] {
					break
				}
			}
		}
	}

	return result, nil
}

// computeMin computes the minimum value across all participant secrets.
//
// WARNING: Reconstructs all secrets before computing (not secure MPC).
// Uses Shamir reconstruction, then finds minimum.
// Note: This is simplified - proper MPC min requires comparison protocol on shares.
func (e *PlaceholderMPCEngine) computeMin() ([]byte, error) {
	// Reconstruct secrets from shares using Shamir reconstruction
	secrets, err := e.reconstructSecretsFromShares()
	if err != nil {
		return nil, fmt.Errorf("failed to reconstruct secrets: %w", err)
	}

	if len(secrets) == 0 {
		return nil, errors.New("no secrets to compute min")
	}

	// Get result length from first secret
	var resultLength int
	for _, secret := range secrets {
		resultLength = len(secret)
		break
	}

	// Initialize result with first secret
	var result []byte
	first := true
	for _, secret := range secrets {
		if len(secret) != resultLength {
			return nil, fmt.Errorf("secret length mismatch: expected %d, got %d", resultLength, len(secret))
		}

		if first {
			result = make([]byte, resultLength)
			copy(result, secret)
			first = false
		} else {
			// Compare byte-by-byte (big-endian) to find minimum
			for i := 0; i < resultLength; i++ {
				if secret[i] < result[i] {
					copy(result, secret)
					break
				} else if secret[i] > result[i] {
					break
				}
			}
		}
	}

	return result, nil
}

// computeProduct computes the product of all participant secrets.
//
// WARNING: Reconstructs all secrets before computing (not secure MPC).
// Uses Shamir reconstruction, then computes product in field25519.
// Note: This is simplified - proper MPC product requires multiplication protocol on shares.
func (e *PlaceholderMPCEngine) computeProduct() ([]byte, error) {
	// Reconstruct secrets from shares using Shamir reconstruction
	secrets, err := e.reconstructSecretsFromShares()
	if err != nil {
		return nil, fmt.Errorf("failed to reconstruct secrets: %w", err)
	}

	if len(secrets) == 0 {
		return nil, errors.New("no secrets to compute product")
	}

	// Get result length from first secret
	var resultLength int
	for _, secret := range secrets {
		resultLength = len(secret)
		break
	}

	// Initialize result to 1 (in field25519)
	result := make([]byte, resultLength)
	one, err := EncodeFieldElementInt64(1)
	if err != nil {
		return nil, fmt.Errorf("failed to encode field one: %w", err)
	}
	for offset := 0; offset < resultLength; offset += FieldElementSize {
		copy(result[offset:offset+FieldElementSize], one)
	}

	// Multiply all secrets in field25519
	for _, secret := range secrets {
		if len(secret) != resultLength {
			return nil, fmt.Errorf("secret length mismatch: expected %d, got %d", resultLength, len(secret))
		}

		if err := multiplyFieldElementsInPlace(result, secret); err != nil {
			return nil, err
		}
	}

	return result, nil
}
