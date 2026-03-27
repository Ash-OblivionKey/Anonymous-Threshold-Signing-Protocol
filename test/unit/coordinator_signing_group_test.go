package unit_test

import (
	"fmt"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol/coordinator"
	"tsig/internal/protocol/messages"
)

// TestSigningGroupIDBinding verifies that PrepareFROSTKeys enforces consistent
// SigningGroupID across admitted participants (architecture.md §12 item 3).

// sgid builds a deterministic [32]byte from a single byte for test clarity.
func sgid(b byte) [32]byte {
	var id [32]byte
	id[0] = b
	return id
}

// admitWithGroupID directly inserts a Participant with a given SigningGroupID.
// Bypasses ZK proof generation so the test stays fast.
func admitWithGroupID(t *testing.T, sess *coordinator.Session, pidSeed byte, gid [32]byte) {
	t.Helper()
	var pid [48]byte
	pid[0] = pidSeed | 0x01
	p := &coordinator.Participant{
		PseudonymBytes: pid,
		AdmittedAt:     time.Now(),
		Verified:       true,
		SigningGroupID: gid,
	}
	if err := sess.AddParticipant(pid, p); err != nil {
		t.Fatalf("AddParticipant(seed=%x): %v", pidSeed, err)
	}
}

// TestPrepareFROSTKeys_MatchingGroupID verifies that PrepareFROSTKeys succeeds
// and stores FROSTSigningGroupID when all t signers share the same group ID.
func TestPrepareFROSTKeys_MatchingGroupID(t *testing.T) {
	const threshold = 2
	gid := sgid(0xAB)

	sess, err := coordinator.NewSession([]byte("test-matching-gid"), threshold, threshold+2, "FROST", 0)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	admitWithGroupID(t, sess, 0x01, gid)
	admitWithGroupID(t, sess, 0x02, gid)

	if err := coordinator.PrepareFROSTKeys(sess, threshold); err != nil {
		t.Fatalf("PrepareFROSTKeys: unexpected error: %v", err)
	}

	if sess.FROSTSigningGroupID != gid {
		t.Fatalf("FROSTSigningGroupID: want %x, got %x", gid[:8], sess.FROSTSigningGroupID[:8])
	}
	if sess.Status != coordinator.SessionStatusFROSTKeyDist {
		t.Fatalf("expected SessionStatusFROSTKeyDist, got %v", sess.Status)
	}
}

// TestPrepareFROSTKeys_MismatchedGroupID verifies that PrepareFROSTKeys returns
// an error when the t admitted signers have different SigningGroupIDs.
func TestPrepareFROSTKeys_MismatchedGroupID(t *testing.T) {
	const threshold = 2

	sess, err := coordinator.NewSession([]byte("test-mismatch-gid"), threshold, threshold+2, "FROST", 0)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	admitWithGroupID(t, sess, 0x01, sgid(0xAA))
	admitWithGroupID(t, sess, 0x02, sgid(0xBB)) // different group

	err = coordinator.PrepareFROSTKeys(sess, threshold)
	if err == nil {
		t.Fatal("PrepareFROSTKeys: expected error for mismatched SigningGroupID, got nil")
	}
}

// TestPrepareFROSTKeys_ZeroGroupID verifies legacy credentials (zero SigningGroupID)
// are accepted and PrepareFROSTKeys leaves FROSTSigningGroupID as zero.
func TestPrepareFROSTKeys_ZeroGroupID(t *testing.T) {
	const threshold = 2
	var zeroGID [32]byte

	sess, err := coordinator.NewSession([]byte("test-zero-gid"), threshold, threshold+2, "FROST", 0)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	admitWithGroupID(t, sess, 0x01, zeroGID)
	admitWithGroupID(t, sess, 0x02, zeroGID)

	if err := coordinator.PrepareFROSTKeys(sess, threshold); err != nil {
		t.Fatalf("PrepareFROSTKeys: unexpected error for zero group ID: %v", err)
	}

	if sess.FROSTSigningGroupID != zeroGID {
		t.Fatalf("FROSTSigningGroupID: want zero, got %x", sess.FROSTSigningGroupID[:8])
	}
}

// TestSigningGroupID_ExtractedAtAdmission verifies that when a signer is admitted
// through the full VerifyAdmissionRequest path, the SigningGroupID extracted from
// the credential attributes is stored and propagated to session.FROSTSigningGroupID
// after PrepareFROSTKeys (called automatically when threshold is reached).
func TestSigningGroupID_ExtractedAtAdmission(t *testing.T) {
	const threshold = 2
	gid := sgid(0xCC)

	issuerKP, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}

	flow := coordinator.NewProtocolFlow(issuerKP)
	sessionID := []byte("test-gid-admission")
	if err := flow.InitializeSession(sessionID, threshold, threshold+2, "FROST"); err != nil {
		t.Fatalf("InitializeSession: %v", err)
	}

	for i := 0; i < threshold; i++ {
		attrs := credential.EncodePolicyAttrs(uint32(i+1), gid, []byte("authorized"))
		cred, err := credential.IssueCredential(issuerKP, []byte(fmt.Sprintf("user-%d", i)), attrs,
			time.Now().Add(365*24*time.Hour).Unix(), uint32(i+1), gid)
		if err != nil {
			t.Fatalf("IssueCredential(%d): %v", i, err)
		}

		sub, err := buildSGIDPseudonymSubmission(t, cred, sessionID)
		if err != nil {
			t.Fatalf("buildPseudonymSubmission(%d): %v", i, err)
		}
		resp, err := flow.ProcessPseudonymSubmission(sub)
		if err != nil || !resp.Accepted {
			t.Fatalf("ProcessPseudonymSubmission(%d): err=%v reason=%s", i, err, resp.Reason)
		}
	}

	if flow.Coordinator.FROSTSigningGroupID != gid {
		t.Fatalf("FROSTSigningGroupID after full admission: want %x, got %x",
			gid[:8], flow.Coordinator.FROSTSigningGroupID[:8])
	}
}

// buildSGIDPseudonymSubmission builds a full PseudonymSubmission from a credential.
func buildSGIDPseudonymSubmission(t *testing.T, cred *credential.Credential, sessionID []byte) (*messages.PseudonymSubmission, error) {
	t.Helper()
	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		return nil, err
	}
	var pidBytes [48]byte
	b, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		return nil, err
	}
	copy(pidBytes[:], b[:48])

	credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		return nil, err
	}
	derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		return nil, err
	}
	uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		return nil, err
	}
	nonRev, err := zkproof.GenerateNonRevProof(cred, nil)
	if err != nil {
		return nil, err
	}
	zkProof := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
		NonRevProof: nonRev,
	}
	zkBytes, err := messages.SerializeZKProof(zkProof)
	if err != nil {
		return nil, err
	}
	return &messages.PseudonymSubmission{
		Pseudonym:      derivData.Pseudonym,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zkBytes,
	}, nil
}
