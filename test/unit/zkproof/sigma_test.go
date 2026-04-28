package zkproof_test

import (
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
	"tsig/internal/identity/zkproof"
)

// TestGenerateChallenge tests Fiat-Shamir challenge generation
func TestGenerateChallenge(t *testing.T) {
	// Create a test commitment (G1 point)
	commitment, err := classical.HashToG1([]byte("test_commitment"), []byte(common.DST_TSIG_HASH))
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}

	announcement := []byte("test_announcement")
	aux := []byte("test_auxiliary_data")
	dst := []byte(common.DST_CHALLENGE_CRED)

	// Test basic functionality
	challenge, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge: %v", err)
	}
	if challenge == nil {
		t.Fatal("GenerateChallenge returned nil")
	}

	// Test determinism - same inputs should produce same challenge
	challenge2, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (second call): %v", err)
	}

	challengeBytes1 := mustScalarBytes(t, challenge)
	challengeBytes2 := mustScalarBytes(t, challenge2)
	if challengeBytes1 != challengeBytes2 {
		t.Error("GenerateChallenge is not deterministic")
	}

	// Test different commitments produce different challenges
	commitment2, err := classical.HashToG1([]byte("different_commitment"), []byte(common.DST_TSIG_HASH))
	if err != nil {
		t.Fatalf("Failed to create different commitment: %v", err)
	}
	challenge3, err := zkproof.GenerateChallenge(commitment2, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (different commitment): %v", err)
	}
	challengeBytes3 := mustScalarBytes(t, challenge3)
	if challengeBytes1 == challengeBytes3 {
		t.Error("GenerateChallenge produces same output for different commitments")
	}

	// Test different announcements produce different challenges
	announcement2 := []byte("different_announcement")
	challenge4, err := zkproof.GenerateChallenge(commitment, announcement2, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (different announcement): %v", err)
	}
	challengeBytes4 := mustScalarBytes(t, challenge4)
	if challengeBytes1 == challengeBytes4 {
		t.Error("GenerateChallenge produces same output for different announcements")
	}

	// Test different auxiliary data produce different challenges
	aux2 := []byte("different_auxiliary_data")
	challenge5, err := zkproof.GenerateChallenge(commitment, announcement, aux2, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (different aux): %v", err)
	}
	challengeBytes5 := mustScalarBytes(t, challenge5)
	if challengeBytes1 == challengeBytes5 {
		t.Error("GenerateChallenge produces same output for different auxiliary data")
	}

	// Test different DST produce different challenges
	dst2 := []byte(common.DST_CHALLENGE_DERIV)
	challenge6, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst2)
	if err != nil {
		t.Fatalf("Failed to generate challenge (different DST): %v", err)
	}
	challengeBytes6 := mustScalarBytes(t, challenge6)
	if challengeBytes1 == challengeBytes6 {
		t.Error("GenerateChallenge produces same output for different DST")
	}
}

// TestGenerateChallengeWithEmptyInputs tests challenge generation with empty inputs
func TestGenerateChallengeWithEmptyInputs(t *testing.T) {
	// Create a test commitment
	commitment, err := classical.HashToG1([]byte("test"), []byte(common.DST_TSIG_HASH))
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}
	dst := []byte(common.DST_CHALLENGE_CRED)

	// Test with empty announcement
	challenge1, err := zkproof.GenerateChallenge(commitment, []byte{}, []byte("aux"), dst)
	if err != nil {
		t.Fatalf("Failed with empty announcement: %v", err)
	}
	if challenge1 == nil {
		t.Fatal("Challenge should not be nil with empty announcement")
	}

	// Test with empty auxiliary data
	challenge2, err := zkproof.GenerateChallenge(commitment, []byte("announcement"), []byte{}, dst)
	if err != nil {
		t.Fatalf("Failed with empty aux: %v", err)
	}
	if challenge2 == nil {
		t.Fatal("Challenge should not be nil with empty aux")
	}

	// Test with both empty
	challenge3, err := zkproof.GenerateChallenge(commitment, []byte{}, []byte{}, dst)
	if err != nil {
		t.Fatalf("Failed with both empty: %v", err)
	}
	if challenge3 == nil {
		t.Fatal("Challenge should not be nil with both empty")
	}

	// All should be different (or at least valid)
	challengeBytes1 := mustScalarBytes(t, challenge1)
	challengeBytes2 := mustScalarBytes(t, challenge2)
	challengeBytes3 := mustScalarBytes(t, challenge3)

	// At least challenge1 and challenge3 should be different
	if challengeBytes1 == challengeBytes3 {
		t.Error("Empty announcement vs both empty should produce different challenges")
	}
	// Verify challenge2 is also valid (different from challenge1)
	if challengeBytes1 == challengeBytes2 {
		t.Error("Empty announcement vs empty aux should produce different challenges")
	}
}

// TestGenerateChallengeWithNilCommitment tests error handling with nil commitment
func TestGenerateChallengeWithNilCommitment(t *testing.T) {
	announcement := []byte("test")
	aux := []byte("test")
	dst := []byte(common.DST_CHALLENGE_CRED)

	_, err := zkproof.GenerateChallenge(nil, announcement, aux, dst)
	if err == nil {
		t.Fatal("GenerateChallenge should reject nil commitment")
	}
}

// TestGenerateChallengeConsistency tests that challenge generation is consistent
// across multiple calls with same inputs
func TestGenerateChallengeConsistency(t *testing.T) {
	commitment, err := classical.HashToG1([]byte("consistency_test"), []byte(common.DST_TSIG_HASH))
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}

	announcement := []byte("test_announcement")
	aux := []byte("test_aux")
	dst := []byte(common.DST_CHALLENGE_CRED)

	// Generate challenge multiple times
	challenge1, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (first call): %v", err)
	}

	challenge2, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (second call): %v", err)
	}

	challenge3, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
	if err != nil {
		t.Fatalf("Failed to generate challenge (third call): %v", err)
	}

	// All should be identical
	challengeBytes1 := mustScalarBytes(t, challenge1)
	challengeBytes2 := mustScalarBytes(t, challenge2)
	challengeBytes3 := mustScalarBytes(t, challenge3)

	if challengeBytes1 != challengeBytes2 {
		t.Error("GenerateChallenge is not consistent: first != second")
	}
	if challengeBytes2 != challengeBytes3 {
		t.Error("GenerateChallenge is not consistent: second != third")
	}
}

// TestGenerateChallengeWithDifferentDSTs tests challenge generation with different DSTs
func TestGenerateChallengeWithDifferentDSTs(t *testing.T) {
	commitment, err := classical.HashToG1([]byte("dst_test"), []byte(common.DST_TSIG_HASH))
	if err != nil {
		t.Fatalf("Failed to create commitment: %v", err)
	}

	announcement := []byte("test")
	aux := []byte("test")

	// Test with different DSTs
	dsts := [][]byte{
		[]byte(common.DST_CHALLENGE_CRED),
		[]byte(common.DST_CHALLENGE_DERIV),
		[]byte(common.DST_CHALLENGE_UNIQUE),
	}

	challenges := make([]*classical.Scalar, len(dsts))
	for i, dst := range dsts {
		challenge, err := zkproof.GenerateChallenge(commitment, announcement, aux, dst)
		if err != nil {
			t.Fatalf("Failed to generate challenge with DST %d: %v", i, err)
		}
		challenges[i] = challenge
	}

	// All challenges should be different (different DSTs)
	for i := 0; i < len(challenges); i++ {
		for j := i + 1; j < len(challenges); j++ {
			bytesI := mustScalarBytes(t, challenges[i])
			bytesJ := mustScalarBytes(t, challenges[j])
			if bytesI == bytesJ {
				t.Errorf("Challenges with different DSTs should be different: DST %d vs %d", i, j)
			}
		}
	}
}

func mustScalarBytes(t *testing.T, s *classical.Scalar) [32]byte {
	t.Helper()
	b, err := classical.ScalarToBytes(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ============================================================================
// Tests for GenerateChallengeWithKeyCommitment
// (the function actually called by π_deriv and π_unique)
// ============================================================================

// makeG1 is a test helper that hashes a string to a G1 point.
func makeG1(t *testing.T, label string) *classical.G1 {
	t.Helper()
	pt, err := classical.HashToG1([]byte(label), []byte(common.DST_TSIG_HASH))
	if err != nil {
		t.Fatalf("makeG1(%q): %v", label, err)
	}
	return pt
}

// TestGenerateChallengeWithKeyCommitment_Determinism verifies that identical
// inputs always produce the same challenge scalar.
func TestGenerateChallengeWithKeyCommitment_Determinism(t *testing.T) {
	pid := makeG1(t, "pid")
	commitPid := makeG1(t, "commitPid")
	commitKey := makeG1(t, "commitKey")
	keyCommitment := makeG1(t, "keyCommitment")
	sessionID := []byte("test-session-001")
	dst := []byte(common.DST_CHALLENGE_DERIV)

	c1, err := zkproof.GenerateChallengeWithKeyCommitment(pid, commitPid, commitKey, keyCommitment, sessionID, dst)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	c2, err := zkproof.GenerateChallengeWithKeyCommitment(pid, commitPid, commitKey, keyCommitment, sessionID, dst)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}

	if mustScalarBytes(t, c1) != mustScalarBytes(t, c2) {
		t.Error("GenerateChallengeWithKeyCommitment is not deterministic")
	}
}

// TestGenerateChallengeWithKeyCommitment_InputSensitivity verifies that
// changing any single input changes the output challenge.
func TestGenerateChallengeWithKeyCommitment_InputSensitivity(t *testing.T) {
	pid := makeG1(t, "pid")
	commitPid := makeG1(t, "commitPid")
	commitKey := makeG1(t, "commitKey")
	keyCommitment := makeG1(t, "keyCommitment")
	sessionID := []byte("test-session-001")
	dst := []byte(common.DST_CHALLENGE_DERIV)

	base, err := zkproof.GenerateChallengeWithKeyCommitment(pid, commitPid, commitKey, keyCommitment, sessionID, dst)
	if err != nil {
		t.Fatalf("base call: %v", err)
	}
	baseBytes := mustScalarBytes(t, base)

	cases := []struct {
		name      string
		pid       *classical.G1
		commitPid *classical.G1
		commitKey *classical.G1
		keyCommit *classical.G1
		sid       []byte
		dst       []byte
	}{
		{"different pid", makeG1(t, "pid2"), commitPid, commitKey, keyCommitment, sessionID, dst},
		{"different commitPid", pid, makeG1(t, "commitPid2"), commitKey, keyCommitment, sessionID, dst},
		{"different commitKey", pid, commitPid, makeG1(t, "commitKey2"), keyCommitment, sessionID, dst},
		{"different keyCommitment", pid, commitPid, commitKey, makeG1(t, "keyCommitment2"), sessionID, dst},
		{"different sessionID", pid, commitPid, commitKey, keyCommitment, []byte("other-session"), dst},
		{"different DST (UNIQUE)", pid, commitPid, commitKey, keyCommitment, sessionID, []byte(common.DST_CHALLENGE_UNIQUE)},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			c, err := zkproof.GenerateChallengeWithKeyCommitment(tc.pid, tc.commitPid, tc.commitKey, tc.keyCommit, tc.sid, tc.dst)
			if err != nil {
				t.Fatalf("GenerateChallengeWithKeyCommitment: %v", err)
			}
			if mustScalarBytes(t, c) == baseBytes {
				t.Errorf("changing %q did not change the challenge", tc.name)
			}
		})
	}
}

// TestGenerateChallengeWithKeyCommitment_DSTIsolation verifies that the two
// DSTs used in production (DST_CHALLENGE_DERIV and DST_CHALLENGE_UNIQUE)
// produce distinct challenges on the same inputs — this is the only
// difference between π_deriv and π_unique.
func TestGenerateChallengeWithKeyCommitment_DSTIsolation(t *testing.T) {
	pid := makeG1(t, "pid")
	commitPid := makeG1(t, "commitPid")
	commitKey := makeG1(t, "commitKey")
	keyCommitment := makeG1(t, "keyCommitment")
	sessionID := []byte("test-session-001")

	cDeriv, err := zkproof.GenerateChallengeWithKeyCommitment(
		pid, commitPid, commitKey, keyCommitment, sessionID,
		[]byte(common.DST_CHALLENGE_DERIV),
	)
	if err != nil {
		t.Fatalf("DERIV: %v", err)
	}
	cUnique, err := zkproof.GenerateChallengeWithKeyCommitment(
		pid, commitPid, commitKey, keyCommitment, sessionID,
		[]byte(common.DST_CHALLENGE_UNIQUE),
	)
	if err != nil {
		t.Fatalf("UNIQUE: %v", err)
	}

	if mustScalarBytes(t, cDeriv) == mustScalarBytes(t, cUnique) {
		t.Error("DST_CHALLENGE_DERIV and DST_CHALLENGE_UNIQUE must produce distinct challenges")
	}
}

// TestGenerateChallengeWithKeyCommitment_NilInputs verifies that nil G1
// inputs produce an error rather than a panic or silent wrong output.
func TestGenerateChallengeWithKeyCommitment_NilInputs(t *testing.T) {
	pid := makeG1(t, "pid")
	commitPid := makeG1(t, "commitPid")
	commitKey := makeG1(t, "commitKey")
	keyCommitment := makeG1(t, "keyCommitment")
	sessionID := []byte("test-session")
	dst := []byte(common.DST_CHALLENGE_DERIV)

	nilCases := []struct {
		name string
		args [4]*classical.G1
	}{
		{"nil pid", [4]*classical.G1{nil, commitPid, commitKey, keyCommitment}},
		{"nil commitPid", [4]*classical.G1{pid, nil, commitKey, keyCommitment}},
		{"nil commitKey", [4]*classical.G1{pid, commitPid, nil, keyCommitment}},
		{"nil keyCommitment", [4]*classical.G1{pid, commitPid, commitKey, nil}},
	}

	for _, tc := range nilCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			_, err := zkproof.GenerateChallengeWithKeyCommitment(
				tc.args[0], tc.args[1], tc.args[2], tc.args[3],
				sessionID, dst,
			)
			if err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

// TestGenerateChallengeWithKeyCommitment_SessionIDLengthPrefix verifies
// that session IDs which are byte-prefixes of each other produce different
// challenges — confirming the canonical length prefix is working.
func TestGenerateChallengeWithKeyCommitment_SessionIDLengthPrefix(t *testing.T) {
	pid := makeG1(t, "pid")
	commitPid := makeG1(t, "commitPid")
	commitKey := makeG1(t, "commitKey")
	keyCommitment := makeG1(t, "keyCommitment")
	dst := []byte(common.DST_CHALLENGE_DERIV)

	// "ab" is a prefix of "abc"; without length encoding these could collide
	// if the field that follows were empty or identical.
	c1, err := zkproof.GenerateChallengeWithKeyCommitment(pid, commitPid, commitKey, keyCommitment, []byte("ab"), dst)
	if err != nil {
		t.Fatalf("sid=ab: %v", err)
	}
	c2, err := zkproof.GenerateChallengeWithKeyCommitment(pid, commitPid, commitKey, keyCommitment, []byte("abc"), dst)
	if err != nil {
		t.Fatalf("sid=abc: %v", err)
	}

	if mustScalarBytes(t, c1) == mustScalarBytes(t, c2) {
		t.Error("session IDs that are prefixes of each other must produce different challenges")
	}
}

func makeScalar(t *testing.T, label string) *classical.Scalar {
	t.Helper()
	s, err := classical.HashToScalar([]byte(label), []byte(common.DST_TSIG_HASH))
	if err != nil {
		t.Fatalf("makeScalar(%q): %v", label, err)
	}
	return s
}

func makeGTCommitment(t *testing.T, label string) *classical.GT {
	t.Helper()
	p := makeG1(t, "gt-"+label+"-g1")
	qSeed := makeScalar(t, "gt-"+label+"-q")
	q := classical.G2ScalarMult(qSeed, classical.G2Generator())
	return classical.Pairing(p, q)
}

func TestGenerateJointChallenge_DeterminismAndSensitivity(t *testing.T) {
	issuerKP, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair2: %v", err)
	}

	pid := makeG1(t, "joint-pid")
	commitPid := makeG1(t, "joint-commit-pid")
	commitGT := makeGTCommitment(t, "joint-commit-gt")
	sig1 := makeG1(t, "joint-sig1")
	sig2 := makeG1(t, "joint-sig2")
	m2 := makeScalar(t, "joint-m2")
	expiry := int64(1735689600)
	attrs := []byte("authorized|group=alpha")
	hSid := makeG1(t, "joint-hsid")
	sid := []byte("session-joint-01")
	dst := []byte(common.DST_CHALLENGE_DERIV)

	c1, err := zkproof.GenerateJointChallenge(pid, commitPid, commitGT, issuerKP.Public(), sig1, sig2, m2, expiry, attrs, hSid, sid, dst)
	if err != nil {
		t.Fatalf("GenerateJointChallenge(1): %v", err)
	}
	c2, err := zkproof.GenerateJointChallenge(pid, commitPid, commitGT, issuerKP.Public(), sig1, sig2, m2, expiry, attrs, hSid, sid, dst)
	if err != nil {
		t.Fatalf("GenerateJointChallenge(2): %v", err)
	}
	if mustScalarBytes(t, c1) != mustScalarBytes(t, c2) {
		t.Fatal("GenerateJointChallenge is not deterministic")
	}

	changedAttrs := []byte("authorized|group=beta")
	c3, err := zkproof.GenerateJointChallenge(pid, commitPid, commitGT, issuerKP.Public(), sig1, sig2, m2, expiry, changedAttrs, hSid, sid, dst)
	if err != nil {
		t.Fatalf("GenerateJointChallenge(attrs): %v", err)
	}
	if mustScalarBytes(t, c1) == mustScalarBytes(t, c3) {
		t.Fatal("changing attrs should change joint challenge")
	}

	c4, err := zkproof.GenerateJointChallenge(pid, commitPid, commitGT, issuerKP.Public(), sig1, sig2, m2, expiry, attrs, hSid, []byte("session-joint-02"), dst)
	if err != nil {
		t.Fatalf("GenerateJointChallenge(session): %v", err)
	}
	if mustScalarBytes(t, c1) == mustScalarBytes(t, c4) {
		t.Fatal("changing session should change joint challenge")
	}
}

func TestGenerateJointChallenge_NilInputs(t *testing.T) {
	issuerKP, err := classical.GeneratePSKeyPair2()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair2: %v", err)
	}
	pid := makeG1(t, "joint-nil-pid")
	commitPid := makeG1(t, "joint-nil-commit-pid")
	commitGT := makeGTCommitment(t, "joint-nil-gt")
	sig1 := makeG1(t, "joint-nil-sig1")
	sig2 := makeG1(t, "joint-nil-sig2")
	m2 := makeScalar(t, "joint-nil-m2")
	hSid := makeG1(t, "joint-nil-hsid")

	_, err = zkproof.GenerateJointChallenge(nil, commitPid, commitGT, issuerKP.Public(), sig1, sig2, m2, 1, []byte("a"), hSid, []byte("sid"), []byte(common.DST_CHALLENGE_DERIV))
	if err == nil {
		t.Fatal("expected nil pid to fail")
	}
	_, err = zkproof.GenerateJointChallenge(pid, commitPid, nil, issuerKP.Public(), sig1, sig2, m2, 1, []byte("a"), hSid, []byte("sid"), []byte(common.DST_CHALLENGE_DERIV))
	if err == nil {
		t.Fatal("expected nil GT commitment to fail")
	}
}
