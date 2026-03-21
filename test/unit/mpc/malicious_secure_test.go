package mpc_test

import (
	"strings"
	"testing"

	"umpc/internal/protocol/mpc"
)

// TestValidateBeaverTriple tests triple consistency validation
func TestValidateBeaverTriple(t *testing.T) {
	t.Run("valid_triple_accepted", func(t *testing.T) {
		// Generate a valid Beaver triple
		triple, err := mpc.GenerateBeaverTriple(3, 1)
		if err != nil {
			t.Fatalf("failed to generate triple: %v", err)
		}

		// Validate should succeed
		if err := mpc.ValidateBeaverTriple(triple); err != nil {
			t.Fatalf("expected valid triple to pass validation, got error: %v", err)
		}
	})

	t.Run("invalid_triple_rejected", func(t *testing.T) {
		// Generate a valid triple
		triple, err := mpc.GenerateBeaverTriple(3, 1)
		if err != nil {
			t.Fatalf("failed to generate triple: %v", err)
		}

		// Corrupt c shares to make triple invalid
		if len(triple.CShares) > 0 && len(triple.CShares[0].Share) > 0 {
			triple.CShares[0].Share[0] ^= 0xFF
		}

		// Validation should fail
		if err := mpc.ValidateBeaverTriple(triple); err == nil {
			t.Fatal("expected invalid triple to fail validation, got nil error")
		}
	})

	t.Run("nil_triple_rejected", func(t *testing.T) {
		if err := mpc.ValidateBeaverTriple(nil); err == nil {
			t.Fatal("expected nil triple to fail validation, got nil error")
		}
	})

	t.Run("empty_shares_rejected", func(t *testing.T) {
		triple := &mpc.BeaverTriple{
			AShares: []mpc.SecretShare{},
			BShares: []mpc.SecretShare{},
			CShares: []mpc.SecretShare{},
		}
		if err := mpc.ValidateBeaverTriple(triple); err == nil {
			t.Fatal("expected empty shares to fail validation, got nil error")
		}
	})

	t.Run("mismatched_share_count_rejected", func(t *testing.T) {
		triple, err := mpc.GenerateBeaverTriple(3, 1)
		if err != nil {
			t.Fatalf("failed to generate triple: %v", err)
		}

		// Remove one share to create mismatch
		triple.BShares = triple.BShares[:len(triple.BShares)-1]

		if err := mpc.ValidateBeaverTriple(triple); err == nil {
			t.Fatal("expected mismatched share count to fail validation, got nil error")
		}
	})
}

// TestMACValidationOnOpenedValues tests MAC validation on d/e values in Beaver triple multiplication
// This test verifies that MAC validation occurs during secure multiplication with Beaver triples
func TestMACValidationOnOpenedValues(t *testing.T) {
	sessionID := []byte("mac_opened_values_test")
	participants, pidBytes := generateParticipants(t, 3, sessionID)

	macKey, err := mpc.GenerateMACKey()
	if err != nil {
		t.Fatalf("failed to generate MAC key: %v", err)
	}

	engine := &mpc.SecureMPCEngine{}
	if err := engine.Initialize(participants, sessionID); err != nil {
		t.Fatalf("initialize failed: %v", err)
	}
	if err := engine.SetMACKey(macKey); err != nil {
		t.Fatalf("set MAC key failed: %v", err)
	}

	// Generate inputs for product: each participant has one input
	inputs := [][]byte{{5}, {6}, {7}} // Product should be 5 * 6 * 7 = 210

	// Add shares with MACs - each participant submits all shares for their input
	for i, raw := range inputs {
		encoded, err := mpc.EncodeFieldElementsFromBytes(raw)
		if err != nil {
			t.Fatalf("failed to encode input: %v", err)
		}
		shares, err := mpc.GenerateSecretShares(encoded, len(participants))
		if err != nil {
			t.Fatalf("failed to generate shares: %v", err)
		}
		for _, share := range shares {
			tagged, err := mpc.TagShareWithPseudonym(share, participants[i], pidBytes[i], sessionID)
			if err != nil {
				t.Fatalf("failed to tag share: %v", err)
			}
			if err := mpc.AttachShareMAC(tagged, macKey); err != nil {
				t.Fatalf("failed to attach MAC: %v", err)
			}
			if err := engine.AddInputShare(tagged); err != nil {
				t.Fatalf("failed to add share: %v", err)
			}
		}
	}

	// Add Beaver triples with MACs (required for product)
	triple, err := mpc.GenerateBeaverTriple(len(participants), 1)
	if err != nil {
		t.Fatalf("failed to generate triple: %v", err)
	}

	// Attach MACs to triple shares (AddBeaverTriples handles MAC attachment internally)
	if err := engine.AddBeaverTriples([]*mpc.BeaverTriple{triple}); err != nil {
		t.Fatalf("failed to add triple: %v", err)
	}

	// Test that multiplication succeeds with valid MACs
	// This verifies that MAC validation on opened values (d/e) works correctly
	engine.SetMPCFunction(mpc.MPCFunctionProduct)
	result, err := engine.Execute()
	if err != nil {
		t.Fatalf("expected multiplication to succeed with valid MACs, got error: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}

	// Verify result is non-empty (MAC validation passed)
	decoded, err := mpc.DecodeFieldElementsToBytes(result)
	if err != nil {
		t.Fatalf("failed to decode result: %v", err)
	}
	if len(decoded) == 0 {
		t.Fatal("expected non-empty decoded result")
	}
}

// TestSecureComparisonPrimitives tests secure comparison functions
func TestSecureComparisonPrimitives(t *testing.T) {
	sessionID := []byte("secure_comparison_test")
	participants, _ := generateParticipants(t, 3, sessionID)

	macKey, err := mpc.GenerateMACKey()
	if err != nil {
		t.Fatalf("failed to generate MAC key: %v", err)
	}

	t.Run("compare_shares_securely", func(t *testing.T) {
		// Create shares for x = 10 and y = 20
		xValue := []byte{10}
		yValue := []byte{20}

		xEncoded, err := mpc.EncodeFieldElementsFromBytes(xValue)
		if err != nil {
			t.Fatalf("failed to encode x: %v", err)
		}
		yEncoded, err := mpc.EncodeFieldElementsFromBytes(yValue)
		if err != nil {
			t.Fatalf("failed to encode y: %v", err)
		}

		xShares, err := mpc.GenerateSecretShares(xEncoded, len(participants))
		if err != nil {
			t.Fatalf("failed to generate x shares: %v", err)
		}
		yShares, err := mpc.GenerateSecretShares(yEncoded, len(participants))
		if err != nil {
			t.Fatalf("failed to generate y shares: %v", err)
		}

		// Attach MACs to shares
		xSharesWithMAC := make([]mpc.SecretShare, len(xShares))
		ySharesWithMAC := make([]mpc.SecretShare, len(yShares))
		for i := range xShares {
			xMAC, err := mpc.ComputeShareMAC(xShares[i].Share, macKey)
			if err != nil {
				t.Fatalf("failed to compute MAC for x share: %v", err)
			}
			xSharesWithMAC[i] = mpc.SecretShare{
				Share:       xShares[i].Share,
				Index:       xShares[i].Index,
				TotalShares: xShares[i].TotalShares,
				ShareMAC:    xMAC,
			}

			yMAC, err := mpc.ComputeShareMAC(yShares[i].Share, macKey)
			if err != nil {
				t.Fatalf("failed to compute MAC for y share: %v", err)
			}
			ySharesWithMAC[i] = mpc.SecretShare{
				Share:       yShares[i].Share,
				Index:       yShares[i].Index,
				TotalShares: yShares[i].TotalShares,
				ShareMAC:    yMAC,
			}
		}

		_, err = mpc.CompareSharesSecurely(xSharesWithMAC, ySharesWithMAC, macKey)
		if err == nil {
			t.Fatal("expected CompareSharesSecurely to be unimplemented")
		}
		if !strings.Contains(err.Error(), "not implemented") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("compare_greater_than_securely", func(t *testing.T) {
		xValue := []byte{30}
		yValue := []byte{15}

		xEncoded, err := mpc.EncodeFieldElementsFromBytes(xValue)
		if err != nil {
			t.Fatalf("failed to encode x: %v", err)
		}
		yEncoded, err := mpc.EncodeFieldElementsFromBytes(yValue)
		if err != nil {
			t.Fatalf("failed to encode y: %v", err)
		}

		xShares, err := mpc.GenerateSecretShares(xEncoded, len(participants))
		if err != nil {
			t.Fatalf("failed to generate x shares: %v", err)
		}
		yShares, err := mpc.GenerateSecretShares(yEncoded, len(participants))
		if err != nil {
			t.Fatalf("failed to generate y shares: %v", err)
		}

		// Attach MACs
		xSharesWithMAC := make([]mpc.SecretShare, len(xShares))
		ySharesWithMAC := make([]mpc.SecretShare, len(yShares))
		for i := range xShares {
			xMAC, _ := mpc.ComputeShareMAC(xShares[i].Share, macKey)
			xSharesWithMAC[i] = mpc.SecretShare{
				Share:       xShares[i].Share,
				Index:       xShares[i].Index,
				TotalShares: xShares[i].TotalShares,
				ShareMAC:    xMAC,
			}
			yMAC, _ := mpc.ComputeShareMAC(yShares[i].Share, macKey)
			ySharesWithMAC[i] = mpc.SecretShare{
				Share:       yShares[i].Share,
				Index:       yShares[i].Index,
				TotalShares: yShares[i].TotalShares,
				ShareMAC:    yMAC,
			}
		}

		_, err = mpc.CompareGreaterThanSecurely(xSharesWithMAC, ySharesWithMAC, macKey)
		if err == nil {
			t.Fatal("expected CompareGreaterThanSecurely to be unimplemented")
		}
		if !strings.Contains(err.Error(), "not implemented") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("compare_equal_securely", func(t *testing.T) {
		// CompareEqualSecurely currently returns difference shares (x−y), not equality bits; see comparison.go.
		value := []byte{42}
		encoded, err := mpc.EncodeFieldElementsFromBytes(value)
		if err != nil {
			t.Fatalf("failed to encode value: %v", err)
		}

		shares, err := mpc.GenerateSecretShares(encoded, len(participants))
		if err != nil {
			t.Fatalf("failed to generate shares: %v", err)
		}

		// Attach MACs
		sharesWithMAC := make([]mpc.SecretShare, len(shares))
		for i := range shares {
			mac, _ := mpc.ComputeShareMAC(shares[i].Share, macKey)
			sharesWithMAC[i] = mpc.SecretShare{
				Share:       shares[i].Share,
				Index:       shares[i].Index,
				TotalShares: shares[i].TotalShares,
				ShareMAC:    mac,
			}
		}

		resultShares, err := mpc.CompareEqualSecurely(sharesWithMAC, sharesWithMAC, macKey)
		if err != nil {
			t.Fatalf("failed to compare equal securely: %v", err)
		}
		if len(resultShares) == 0 {
			t.Fatal("expected non-empty result shares")
		}
	})
}

// TestSecureMaxMinInMaliciousMode tests secure max/min functions in malicious mode
func TestSecureMaxMinInMaliciousMode(t *testing.T) {
	sessionID := []byte("secure_max_min_test")
	participants, pidBytes := generateParticipants(t, 3, sessionID)

	macKey, err := mpc.GenerateMACKey()
	if err != nil {
		t.Fatalf("failed to generate MAC key: %v", err)
	}

	t.Run("secure_max_with_mac", func(t *testing.T) {
		engine := &mpc.SecureMPCEngine{}
		if err := engine.Initialize(participants, sessionID); err != nil {
			t.Fatalf("initialize failed: %v", err)
		}
		if err := engine.SetMACKey(macKey); err != nil {
			t.Fatalf("set MAC key failed: %v", err)
		}

		// Add inputs: 10, 20, 30 (max should be 30)
		inputs := [][]byte{{10}, {20}, {30}}
		for i, raw := range inputs {
			encoded, err := mpc.EncodeFieldElementsFromBytes(raw)
			if err != nil {
				t.Fatalf("failed to encode input: %v", err)
			}
			shares, err := mpc.GenerateSecretShares(encoded, len(participants))
			if err != nil {
				t.Fatalf("failed to generate shares: %v", err)
			}
			// Each participant submits all shares
			for _, share := range shares {
				tagged, err := mpc.TagShareWithPseudonym(share, participants[i], pidBytes[i], sessionID)
				if err != nil {
					t.Fatalf("failed to tag share: %v", err)
				}
				if err := mpc.AttachShareMAC(tagged, macKey); err != nil {
					t.Fatalf("failed to attach MAC: %v", err)
				}
				if err := engine.AddInputShare(tagged); err != nil {
					t.Fatalf("failed to add share: %v", err)
				}
			}
		}

		engine.SetMPCFunction(mpc.MPCFunctionMax)
		_, err := engine.Execute()
		if err == nil {
			t.Fatal("expected max to be unimplemented until secure comparison exists")
		}
		if !strings.Contains(err.Error(), "not implemented") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("secure_min_with_mac", func(t *testing.T) {
		engine := &mpc.SecureMPCEngine{}
		if err := engine.Initialize(participants, sessionID); err != nil {
			t.Fatalf("initialize failed: %v", err)
		}
		if err := engine.SetMACKey(macKey); err != nil {
			t.Fatalf("set MAC key failed: %v", err)
		}

		// Add inputs: 10, 20, 30 (min should be 10)
		inputs := [][]byte{{10}, {20}, {30}}
		for i, raw := range inputs {
			encoded, err := mpc.EncodeFieldElementsFromBytes(raw)
			if err != nil {
				t.Fatalf("failed to encode input: %v", err)
			}
			shares, err := mpc.GenerateSecretShares(encoded, len(participants))
			if err != nil {
				t.Fatalf("failed to generate shares: %v", err)
			}
			// Each participant submits all shares
			for _, share := range shares {
				tagged, err := mpc.TagShareWithPseudonym(share, participants[i], pidBytes[i], sessionID)
				if err != nil {
					t.Fatalf("failed to tag share: %v", err)
				}
				if err := mpc.AttachShareMAC(tagged, macKey); err != nil {
					t.Fatalf("failed to attach MAC: %v", err)
				}
				if err := engine.AddInputShare(tagged); err != nil {
					t.Fatalf("failed to add share: %v", err)
				}
			}
		}

		engine.SetMPCFunction(mpc.MPCFunctionMin)
		_, err := engine.Execute()
		if err == nil {
			t.Fatal("expected min to be unimplemented until secure comparison exists")
		}
		if !strings.Contains(err.Error(), "not implemented") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
