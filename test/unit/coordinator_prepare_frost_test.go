package unit_test

import (
	"testing"

	"tsig/internal/protocol/coordinator"
	"tsig/internal/protocol/frost"
)

func TestPrepareFROSTKeysDistributesValidShares(t *testing.T) {
	sid := []byte("phase4-prepare-frost-session")
	sess, err := coordinator.NewSession(sid, 2, 4, "FROST-test", 0)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	var kb1, kb2 [48]byte
	kb1[0] = 1
	kb2[0] = 2
	p1 := &coordinator.Participant{PseudonymBytes: kb1}
	p2 := &coordinator.Participant{PseudonymBytes: kb2}

	if err := sess.AddParticipant(kb1, p1); err != nil {
		t.Fatalf("AddParticipant p1: %v", err)
	}
	if err := sess.AddParticipant(kb2, p2); err != nil {
		t.Fatalf("AddParticipant p2: %v", err)
	}

	if err := coordinator.PrepareFROSTKeys(sess, 2); err != nil {
		t.Fatalf("PrepareFROSTKeys: %v", err)
	}
	if sess.Status != coordinator.SessionStatusFROSTKeyDist {
		t.Fatalf("status: got %v want FROSTKeyDist", sess.Status)
	}
	if len(sess.FROSTKeyShares) != 2 {
		t.Fatalf("FROSTKeyShares: want 2 entries, got %d", len(sess.FROSTKeyShares))
	}

	gpk, err := frost.UnmarshalGroupPublicKeyWire(sess.FROSTGroupPK)
	if err != nil {
		t.Fatalf("UnmarshalGroupPublicKeyWire: %v", err)
	}

	for k, wire := range sess.FROSTKeyShares {
		ks, err := frost.UnmarshalKeyShareWire(wire)
		if err != nil {
			t.Fatalf("UnmarshalKeyShareWire(%q): %v", k, err)
		}
		if !frost.VerifyKeyShare(ks, gpk) {
			t.Fatalf("VerifyKeyShare failed for key %q", k)
		}
	}
}
