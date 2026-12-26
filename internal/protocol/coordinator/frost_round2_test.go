package coordinator

import (
	"bytes"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/protocol/frost"
	"tsig/internal/protocol/messages"
)

func TestFinalizeDistributedFROSTSigning(t *testing.T) {
	issuerKP, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}
	flow := NewProtocolFlow(issuerKP)
	sessionID := []byte("finalize-dist-frost")
	if err := flow.InitializeSession(sessionID, 2, 4, "FROST"); err != nil {
		t.Fatalf("InitializeSession: %v", err)
	}
	s := flow.Coordinator

	gpk, shares, err := frost.TrustedDealerKeyGen(2, 2, rand.Reader)
	if err != nil {
		t.Fatalf("TrustedDealerKeyGen: %v", err)
	}
	gpkWire, err := frost.MarshalGroupPublicKeyWire(gpk)
	if err != nil {
		t.Fatalf("MarshalGroupPublicKeyWire: %v", err)
	}

	nonce1, nc1, err := frost.Commit(shares[0].Index, shares[0], rand.Reader)
	if err != nil {
		t.Fatalf("Commit 1: %v", err)
	}
	nonce2, nc2, err := frost.Commit(shares[1].Index, shares[1], rand.Reader)
	if err != nil {
		t.Fatalf("Commit 2: %v", err)
	}

	var list []frost.NonceCommitment
	if nc1.Index < nc2.Index {
		list = []frost.NonceCommitment{*nc1, *nc2}
	} else {
		list = []frost.NonceCommitment{*nc2, *nc1}
	}

	ps1, err := frost.Sign(sessionID, shares[0], gpk, nonce1, list)
	if err != nil {
		t.Fatalf("Sign 1: %v", err)
	}
	ps2, err := frost.Sign(sessionID, shares[1], gpk, nonce2, list)
	if err != nil {
		t.Fatalf("Sign 2: %v", err)
	}

	z1, err := ps1.ZI.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	z2, err := ps2.ZI.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	wireComm := func(nc frost.NonceCommitment) messages.FROSTCommitment {
		hb, _ := nc.Hiding.MarshalBinary()
		bb, _ := nc.Binding.MarshalBinary()
		return messages.FROSTCommitment{
			SessionID: sessionID,
			Index:     nc.Index,
			Hiding:    hb,
			Binding:   bb,
		}
	}
	comms := []messages.FROSTCommitment{wireComm(list[0]), wireComm(list[1])}

	s.FROSTMu.Lock()
	s.FROSTGroupPK = gpkWire
	s.FROSTMessageToSign = append([]byte(nil), sessionID...)
	s.FROSTCommitmentListReady = &messages.FROSTCommitmentList{
		SessionID:   append([]byte(nil), sessionID...),
		Commitments: comms,
	}
	s.FROSTPartialSigs = map[uint16]*messages.FROSTPartialSig{
		ps1.Index: {SessionID: sessionID, Index: ps1.Index, ZI: z1},
		ps2.Index: {SessionID: sessionID, Index: ps2.Index, ZI: z2},
	}
	s.FROSTMu.Unlock()

	var kb1, kb2 [48]byte
	kb1[0] = 1
	kb2[0] = 2
	_ = s.AddParticipant(kb1, &Participant{PseudonymBytes: kb1, AssignedFROSTIndex: ps1.Index})
	_ = s.AddParticipant(kb2, &Participant{PseudonymBytes: kb2, AssignedFROSTIndex: ps2.Index})

	if err := FinalizeDistributedFROSTSigning(s); err != nil {
		t.Fatalf("FinalizeDistributedFROSTSigning: %v", err)
	}
	if s.Status != SessionStatusCompleted {
		t.Fatalf("status: %v", s.Status)
	}
	s.ResultMutex.RLock()
	res := s.LastResult
	s.ResultMutex.RUnlock()
	if res == nil || !res.Success {
		t.Fatal("missing or failed result")
	}
}

func TestPartialSigHTTP(t *testing.T) {
	issuerKP, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}
	flow := NewProtocolFlow(issuerKP)
	sessionID := []byte("partial-sig-http")
	if err := flow.InitializeSession(sessionID, 2, 4, "FROST"); err != nil {
		t.Fatalf("InitializeSession: %v", err)
	}
	s := flow.Coordinator

	gpk, shares, err := frost.TrustedDealerKeyGen(2, 2, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gpkWire, _ := frost.MarshalGroupPublicKeyWire(gpk)

	nonce1, nc1, _ := frost.Commit(shares[0].Index, shares[0], rand.Reader)
	nonce2, nc2, _ := frost.Commit(shares[1].Index, shares[1], rand.Reader)
	var list []frost.NonceCommitment
	if nc1.Index < nc2.Index {
		list = []frost.NonceCommitment{*nc1, *nc2}
	} else {
		list = []frost.NonceCommitment{*nc2, *nc1}
	}
	ps1, _ := frost.Sign(sessionID, shares[0], gpk, nonce1, list)
	ps2, _ := frost.Sign(sessionID, shares[1], gpk, nonce2, list)
	z1, _ := ps1.ZI.MarshalBinary()
	z2, _ := ps2.ZI.MarshalBinary()

	wireComm := func(nc frost.NonceCommitment) messages.FROSTCommitment {
		hb, _ := nc.Hiding.MarshalBinary()
		bb, _ := nc.Binding.MarshalBinary()
		return messages.FROSTCommitment{SessionID: sessionID, Index: nc.Index, Hiding: hb, Binding: bb}
	}
	comms := []messages.FROSTCommitment{wireComm(list[0]), wireComm(list[1])}

	// Assign pseudonym bytes to each signer. kb1/kb2 are distinct 48-byte keys;
	// AssignedFROSTIndex ties each pseudonym to a specific FROST signer index.
	var kb1, kb2 [48]byte
	kb1[0] = 0xAA
	kb2[0] = 0xBB

	s.FROSTMu.Lock()
	s.FROSTGroupPK = gpkWire
	s.FROSTMessageToSign = append([]byte(nil), sessionID...)
	s.FROSTCommitmentListReady = &messages.FROSTCommitmentList{SessionID: sessionID, Commitments: comms}
	s.FROSTPartialSigs = make(map[uint16]*messages.FROSTPartialSig)
	s.FROSTMu.Unlock()
	s.ParticipantMutex.Lock()
	s.Status = SessionStatusFROSTRound2
	s.Participants[string(kb1[:])] = &Participant{PseudonymBytes: kb1, AssignedFROSTIndex: ps1.Index}
	s.Participants[string(kb2[:])] = &Participant{PseudonymBytes: kb2, AssignedFROSTIndex: ps2.Index}
	s.ParticipantMutex.Unlock()

	h := NewMessageHandlers(flow)

	p1 := &messages.FROSTPartialSig{SessionID: sessionID, Index: ps1.Index, ZI: z1, PseudonymBytes: kb1[:]}
	p2 := &messages.FROSTPartialSig{SessionID: sessionID, Index: ps2.Index, ZI: z2, PseudonymBytes: kb2[:]}
	b1, _ := messages.SerializeFROSTPartialSig(p1)
	b2, _ := messages.SerializeFROSTPartialSig(p2)

	req1 := httptest.NewRequest(http.MethodPost, "/frost/partial-sig", bytes.NewReader(b1))
	rec1 := httptest.NewRecorder()
	h.handleFrostPartialSigHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("partial 1: %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/frost/partial-sig", bytes.NewReader(b2))
	rec2 := httptest.NewRecorder()
	h.handleFrostPartialSigHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("partial 2: %d %s", rec2.Code, rec2.Body.String())
	}

	if s.Status != SessionStatusCompleted {
		t.Fatalf("status %v", s.Status)
	}
	s.ResultMutex.RLock()
	res := s.LastResult
	s.ResultMutex.RUnlock()
	if res == nil || !res.Success {
		t.Fatal("expected LastResult")
	}
}
