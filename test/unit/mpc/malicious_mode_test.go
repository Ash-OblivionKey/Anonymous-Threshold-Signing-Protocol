package mpc_test

import (
	"strings"
	"testing"

	"umpc/internal/protocol/mpc"
)

func TestSecureMPCEngineShareMACValidation(t *testing.T) {
	sessionID := []byte("mac_session")
	participants, pidBytes := generateParticipants(t, 2, sessionID)

	macKey, err := mpc.GenerateMACKey()
	if err != nil {
		t.Fatalf("failed to generate MAC key: %v", err)
	}

	encoded, err := mpc.EncodeFieldElementsFromBytes([]byte{5})
	if err != nil {
		t.Fatalf("failed to encode input: %v", err)
	}
	shares, err := mpc.GenerateSecretShares(encoded, len(participants))
	if err != nil {
		t.Fatalf("failed to generate shares: %v", err)
	}

	t.Run("missing_mac_rejected", func(t *testing.T) {
		engine := &mpc.SecureMPCEngine{}
		if err := engine.Initialize(participants, sessionID); err != nil {
			t.Fatalf("initialize failed: %v", err)
		}
		if err := engine.SetMACKey(macKey); err != nil {
			t.Fatalf("set MAC key failed: %v", err)
		}

		tagged, err := mpc.TagShareWithPseudonym(shares[0], participants[0], pidBytes[0], sessionID)
		if err != nil {
			t.Fatalf("failed to tag share: %v", err)
		}
		tagged.ShareMAC = nil

		if err := engine.AddInputShare(tagged); err == nil {
			t.Fatal("expected error for missing MAC, got nil")
		}
	})

	t.Run("bad_mac_rejected", func(t *testing.T) {
		engine := &mpc.SecureMPCEngine{}
		if err := engine.Initialize(participants, sessionID); err != nil {
			t.Fatalf("initialize failed: %v", err)
		}
		if err := engine.SetMACKey(macKey); err != nil {
			t.Fatalf("set MAC key failed: %v", err)
		}

		tagged, err := mpc.TagShareWithPseudonym(shares[0], participants[0], pidBytes[0], sessionID)
		if err != nil {
			t.Fatalf("failed to tag share: %v", err)
		}
		if err := mpc.AttachShareMAC(tagged, macKey); err != nil {
			t.Fatalf("failed to attach MAC: %v", err)
		}
		tagged.ShareMAC[0] ^= 0xFF

		if err := engine.AddInputShare(tagged); err == nil {
			t.Fatal("expected error for bad MAC, got nil")
		}
	})

	t.Run("good_mac_accepted", func(t *testing.T) {
		engine := &mpc.SecureMPCEngine{}
		if err := engine.Initialize(participants, sessionID); err != nil {
			t.Fatalf("initialize failed: %v", err)
		}
		if err := engine.SetMACKey(macKey); err != nil {
			t.Fatalf("set MAC key failed: %v", err)
		}

		tagged, err := mpc.TagShareWithPseudonym(shares[0], participants[0], pidBytes[0], sessionID)
		if err != nil {
			t.Fatalf("failed to tag share: %v", err)
		}
		if err := mpc.AttachShareMAC(tagged, macKey); err != nil {
			t.Fatalf("failed to attach MAC: %v", err)
		}

		if err := engine.AddInputShare(tagged); err != nil {
			t.Fatalf("expected share to be accepted, got error: %v", err)
		}
	})
}

func TestSecureMPCEngineMaxMinUnimplementedEvenWithMAC(t *testing.T) {
	// MAC mode authenticates shares; max/min still require a secure comparison circuit (comparison.go).
	sessionID := []byte("mac_max_min_session")
	participants, pidBytes := generateParticipants(t, 2, sessionID)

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

	inputs := [][]byte{
		{10},
		{20},
	}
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

	engine.SetMPCFunction(mpc.MPCFunctionMax)
	_, err = engine.Execute()
	if err == nil {
		t.Fatal("expected max to be unavailable until secure comparison is implemented")
	}
	if !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("unexpected error for max: %v", err)
	}

	if err := engine.Reset(); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	if err := engine.Initialize(participants, sessionID); err != nil {
		t.Fatalf("re-initialize failed: %v", err)
	}
	if err := engine.SetMACKey(macKey); err != nil {
		t.Fatalf("set MAC key failed: %v", err)
	}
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

	engine.SetMPCFunction(mpc.MPCFunctionMin)
	_, err = engine.Execute()
	if err == nil {
		t.Fatal("expected min to be unavailable until secure comparison is implemented")
	}
	if !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("unexpected error for min: %v", err)
	}
}
