package integration_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol/coordinator"
	"tsig/internal/protocol/frost"
	"tsig/internal/protocol/messages"
)

// TestProcessInputSubmissionDeprecated reports ErrInputSubmissionDeprecated for
// admitted participants (coordinator-side FROST execution was removed).
func TestProcessInputSubmissionDeprecated(t *testing.T) {
	const threshold = 2

	issuerKP, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}

	flow := coordinator.NewProtocolFlow(issuerKP)
	sessionID := []byte("frost-e2e-test-session")
	if err := flow.InitializeSession(sessionID, threshold, threshold+2, "FROST-test"); err != nil {
		t.Fatalf("InitializeSession: %v", err)
	}

	sess := flow.Coordinator

	p1 := makeTestParticipant(t, issuerKP, sessionID, "user1")
	if err := sess.AddParticipant(p1.pidBytes, p1.participant); err != nil {
		t.Fatalf("AddParticipant p1: %v", err)
	}

	sub := &messages.InputSubmission{
		PseudonymBytes: p1.pidBytes,
		SessionID:      sessionID,
		ShareValue:     []byte("entropy"),
	}
	if err := flow.ProcessInputSubmission(sub); !errors.Is(err, coordinator.ErrInputSubmissionDeprecated) {
		t.Fatalf("ProcessInputSubmission: want ErrInputSubmissionDeprecated, got %v", err)
	}

	// Not admitted: invalid pseudonym, not the deprecation sentinel.
	err = flow.ProcessInputSubmission(&messages.InputSubmission{
		PseudonymBytes: [48]byte{1},
		SessionID:      sessionID,
	})
	if err == nil {
		t.Fatal("expected error for non-admitted participant")
	}
	if errors.Is(err, coordinator.ErrInputSubmissionDeprecated) {
		t.Fatal("unexpected ErrInputSubmissionDeprecated for non-admitted participant")
	}
}

// TestFROSTDistributedE2E runs admission → key distribution → Round 1 → Round 2 → aggregate
// (in-process, no HTTP). Uses empty revocation list so non-revocation proof is nil (works with -tags no_zk_snark).
func TestFROSTDistributedE2E(t *testing.T) {
	for _, threshold := range []int{2, 5} {
		threshold := threshold
		t.Run(fmt.Sprintf("t=%d", threshold), func(t *testing.T) {
			testFROSTDistributedE2E(t, threshold)
		})
	}
}

func testFROSTDistributedE2E(t *testing.T, threshold int) {
	t.Helper()
	issuerKP, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}

	flow := coordinator.NewProtocolFlow(issuerKP)
	sessionID := []byte(fmt.Sprintf("dist-frost-e2e-t%d-%d", threshold, time.Now().UnixNano()))
	if err := flow.InitializeSession(sessionID, threshold, threshold+2, "FROST-dist"); err != nil {
		t.Fatalf("InitializeSession: %v", err)
	}
	sess := flow.Coordinator

	for i := 0; i < threshold; i++ {
		userID := fmt.Sprintf("dist-user-%d-%d", threshold, i)
		cred, err := credential.IssueCredential(issuerKP, []byte(userID), []byte("authorized"),
			time.Now().Add(365*24*time.Hour).Unix(), 0, [32]byte{})
		if err != nil {
			t.Fatalf("IssueCredential: %v", err)
		}
		sub, err := buildPseudonymSubmission(t, cred, sessionID)
		if err != nil {
			t.Fatalf("buildPseudonymSubmission: %v", err)
		}
		admissionResp, err := flow.ProcessPseudonymSubmission(sub)
		if err != nil {
			t.Fatalf("ProcessPseudonymSubmission %d: %v", i, err)
		}
		if !admissionResp.Accepted {
			t.Fatalf("admission rejected: %s", admissionResp.Reason)
		}
	}

	if sess.Status != coordinator.SessionStatusFROSTKeyDist {
		t.Fatalf("want SessionStatusFROSTKeyDist, got %v", sess.Status)
	}
	sess.FROSTMu.Lock()
	nShares := len(sess.FROSTKeyShares)
	sess.FROSTMu.Unlock()
	if nShares != threshold {
		t.Fatalf("FROSTKeyShares: want %d, got %d", threshold, nShares)
	}

	if err := simulateDistributedFROSTSigning(t, sess); err != nil {
		t.Fatal(err)
	}

	sess.ResultMutex.RLock()
	res := sess.LastResult
	sess.ResultMutex.RUnlock()
	if res == nil || !res.Success {
		t.Fatal("expected successful LastResult")
	}

	var sigMap map[string]json.RawMessage
	if err := json.Unmarshal(res.Result, &sigMap); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	var rRaw, zRaw []byte
	_ = json.Unmarshal(sigMap["R"], &rRaw)
	_ = json.Unmarshal(sigMap["Z"], &zRaw)

	gpk, err := frost.UnmarshalGroupPublicKeyWire(sess.FROSTGroupPK)
	if err != nil {
		t.Fatalf("UnmarshalGroupPublicKeyWire: %v", err)
	}
	sig, err := frost.SignatureFromWire(rRaw, zRaw)
	if err != nil {
		t.Fatalf("SignatureFromWire: %v", err)
	}

	msg := sess.FROSTMessageToSign
	ok, err := frost.Verify(msg, sig, gpk)
	if err != nil || !ok {
		t.Fatalf("frost.Verify: ok=%v err=%v", ok, err)
	}
}

// TestFROSTDistributedRejectsWrongPartialSig checks aggregation fails when one z_i is corrupted.
func TestFROSTDistributedRejectsWrongPartialSig(t *testing.T) {
	const threshold = 2
	issuerKP, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}
	flow2 := coordinator.NewProtocolFlow(issuerKP)
	sessionID2 := []byte("dist-frost-bad-partial-2")
	if err := flow2.InitializeSession(sessionID2, threshold, 4, "FROST-dist"); err != nil {
		t.Fatalf("InitializeSession: %v", err)
	}
	s2 := flow2.Coordinator
	for i := 0; i < threshold; i++ {
		cred, err := credential.IssueCredential(issuerKP, []byte(fmt.Sprintf("bad-partial-b-%d", i)), []byte("authorized"),
			time.Now().Add(365*24*time.Hour).Unix(), 0, [32]byte{})
		if err != nil {
			t.Fatalf("IssueCredential: %v", err)
		}
		sub, err := buildPseudonymSubmission(t, cred, sessionID2)
		if err != nil {
			t.Fatalf("buildPseudonymSubmission: %v", err)
		}
		if _, err := flow2.ProcessPseudonymSubmission(sub); err != nil {
			t.Fatalf("ProcessPseudonymSubmission: %v", err)
		}
	}
	if err := simulateDistributedFROSTSigningUntilPartials(t, s2); err != nil {
		t.Fatal(err)
	}
	s2.FROSTMu.Lock()
	for _, ps := range s2.FROSTPartialSigs {
		if len(ps.ZI) > 0 {
			ps.ZI[0] ^= 0xff
			break
		}
	}
	s2.FROSTMu.Unlock()

	if err := coordinator.FinalizeDistributedFROSTSigning(s2); err == nil {
		t.Fatal("expected aggregation or verify failure for corrupted partial")
	}
}

// ---- helpers ----

type testParticipantData struct {
	pidBytes    [48]byte
	participant *coordinator.Participant
}

func makeTestParticipant(t *testing.T, issuerKP *classical.PSKeyPair, sessionID []byte, userID string) testParticipantData {
	t.Helper()

	cred, err := credential.IssueCredential(issuerKP, []byte(userID), []byte("authorized"),
		time.Now().Add(365*24*time.Hour).Unix(), 0, [32]byte{})
	if err != nil {
		t.Fatalf("IssueCredential(%s): %v", userID, err)
	}

	// Derive a distinct pseudonym per user by hashing userID into the secret key.
	var pidBytes [48]byte
	// Use credential ID (unique per issuance) as pseudonym bytes for test purposes.
	copy(pidBytes[:], cred.CredentialID[:])
	// Ensure non-zero.
	pidBytes[0] |= 0x01

	p := &coordinator.Participant{
		PseudonymBytes: pidBytes,
		AdmittedAt:     time.Now(),
		Verified:       true,
	}
	return testParticipantData{pidBytes: pidBytes, participant: p}
}

func buildPseudonymSubmission(t *testing.T, cred *credential.Credential, sessionID []byte) (*messages.PseudonymSubmission, error) {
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

// simulateDistributedFROSTSigning runs Round 1–2 and aggregation in-process (mirrors HTTP handlers).
func simulateDistributedFROSTSigning(t *testing.T, sess *coordinator.Session) error {
	t.Helper()
	if err := simulateDistributedFROSTSigningUntilPartials(t, sess); err != nil {
		return err
	}
	return coordinator.FinalizeDistributedFROSTSigning(sess)
}

func simulateDistributedFROSTSigningUntilPartials(t *testing.T, sess *coordinator.Session) error {
	t.Helper()

	sess.ParticipantMutex.Lock()
	sess.FROSTMu.Lock()
	keys := make([]string, 0, len(sess.FROSTKeyShares))
	for k := range sess.FROSTKeyShares {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var signers []*frost.KeyShare
	for _, k := range keys {
		wire := sess.FROSTKeyShares[k]
		delete(sess.FROSTKeyShares, k)
		ks, err := frost.UnmarshalKeyShareWire(wire)
		if err != nil {
			sess.FROSTMu.Unlock()
			sess.ParticipantMutex.Unlock()
			return err
		}
		signers = append(signers, ks)
	}
	sess.Status = coordinator.SessionStatusFROSTRound1
	if sess.FROSTCommitments == nil {
		sess.FROSTCommitments = make(map[uint16]*messages.FROSTCommitment)
	}
	sess.FROSTMu.Unlock()
	sess.ParticipantMutex.Unlock()

	gpk, err := frost.UnmarshalGroupPublicKeyWire(sess.FROSTGroupPK)
	if err != nil {
		return err
	}
	msg := sess.FROSTMessageToSign

	sess.FROSTMu.Lock()
	nonces := make([]*frost.Nonce, len(signers))
	for i, ks := range signers {
		nonce, comm, err := frost.Commit(ks.Index, ks, rand.Reader)
		if err != nil {
			sess.FROSTMu.Unlock()
			return err
		}
		nonces[i] = nonce
		hiding, err := comm.Hiding.MarshalBinary()
		if err != nil {
			sess.FROSTMu.Unlock()
			return err
		}
		binding, err := comm.Binding.MarshalBinary()
		if err != nil {
			sess.FROSTMu.Unlock()
			return err
		}
		sess.FROSTCommitments[comm.Index] = &messages.FROSTCommitment{
			SessionID: sess.SessionID,
			Index:     comm.Index,
			Hiding:    hiding,
			Binding:   binding,
		}
	}
	indices := make([]uint16, 0, len(sess.FROSTCommitments))
	for idx := range sess.FROSTCommitments {
		indices = append(indices, idx)
	}
	sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })
	comms := make([]messages.FROSTCommitment, len(indices))
	for i, idx := range indices {
		comms[i] = *sess.FROSTCommitments[idx]
	}
	sess.FROSTCommitmentListReady = &messages.FROSTCommitmentList{
		SessionID:   append([]byte(nil), sess.SessionID...),
		Commitments: comms,
	}
	if sess.FROSTPartialSigs == nil {
		sess.FROSTPartialSigs = make(map[uint16]*messages.FROSTPartialSig)
	}
	sess.FROSTMu.Unlock()
	sess.ParticipantMutex.Lock()
	sess.Status = coordinator.SessionStatusFROSTRound2
	sess.ParticipantMutex.Unlock()

	nComm := make([]frost.NonceCommitment, len(sess.FROSTCommitmentListReady.Commitments))
	for i, c := range sess.FROSTCommitmentListReady.Commitments {
		nc, err := frost.NonceCommitmentFromBytes(c.Index, c.Hiding, c.Binding)
		if err != nil {
			return err
		}
		nComm[i] = nc
	}

	sess.FROSTMu.Lock()
	for i, ks := range signers {
		ps, err := frost.Sign(msg, ks, gpk, nonces[i], nComm)
		if err != nil {
			sess.FROSTMu.Unlock()
			return err
		}
		zb, err := ps.ZI.MarshalBinary()
		if err != nil {
			sess.FROSTMu.Unlock()
			return err
		}
		sess.FROSTPartialSigs[ps.Index] = &messages.FROSTPartialSig{
			SessionID: sess.SessionID,
			Index:     ps.Index,
			ZI:        zb,
		}
	}
	sess.FROSTMu.Unlock()
	return nil
}
