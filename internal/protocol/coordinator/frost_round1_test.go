package coordinator

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/protocol/messages"
)

func TestFROSTRound1CommitmentAndListHTTP(t *testing.T) {
	issuerKP, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}
	flow := NewProtocolFlow(issuerKP)
	sessionID := []byte("round1-test-session")
	if err := flow.InitializeSession(sessionID, 2, 4, "FROST"); err != nil {
		t.Fatalf("InitializeSession: %v", err)
	}
	s := flow.Coordinator

	var kb1, kb2 [48]byte
	kb1[0] = 0x10
	kb2[0] = 0x20
	_ = s.AddParticipant(kb1, &Participant{PseudonymBytes: kb1})
	_ = s.AddParticipant(kb2, &Participant{PseudonymBytes: kb2})

	if err := PrepareFROSTKeys(s, 2); err != nil {
		t.Fatalf("PrepareFROSTKeys: %v", err)
	}

	// PrepareFROSTKeys sets AssignedFROSTIndex on each participant. Read back the
	// assigned indices so the test can submit correct pseudonym_bytes per index.
	s.ParticipantMutex.RLock()
	p1 := s.Participants[string(kb1[:])]
	p2 := s.Participants[string(kb2[:])]
	idx1 := p1.AssignedFROSTIndex
	idx2 := p2.AssignedFROSTIndex
	s.ParticipantMutex.RUnlock()

	s.FROSTMu.Lock()
	s.FROSTKeyShares = nil
	s.FROSTMu.Unlock()
	s.ParticipantMutex.Lock()
	s.Status = SessionStatusFROSTRound1
	s.FROSTCommitments = make(map[uint16]*messages.FROSTCommitment)
	s.ParticipantMutex.Unlock()

	h := NewMessageHandlers(flow)

	c1 := &messages.FROSTCommitment{
		SessionID:      sessionID,
		Index:          idx1,
		Hiding:         []byte{1, 2, 3},
		Binding:        []byte{4, 5, 6},
		PseudonymBytes: kb1[:],
	}
	c2 := &messages.FROSTCommitment{
		SessionID:      sessionID,
		Index:          idx2,
		Hiding:         []byte{7, 8, 9},
		Binding:        []byte{10, 11, 12},
		PseudonymBytes: kb2[:],
	}
	body1, _ := messages.SerializeFROSTCommitment(c1)
	body2, _ := messages.SerializeFROSTCommitment(c2)

	req1 := httptest.NewRequest(http.MethodPost, "/frost/commitment", bytes.NewReader(body1))
	rec1 := httptest.NewRecorder()
	h.handleFrostCommitmentHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("commitment 1: status %d", rec1.Code)
	}

	reqL := httptest.NewRequest(http.MethodGet, "/frost/commitment-list?session_id="+base64.StdEncoding.EncodeToString(sessionID), nil)
	recL := httptest.NewRecorder()
	h.handleFrostCommitmentListHTTP(recL, reqL)
	b, _ := io.ReadAll(recL.Body)
	if !strings.Contains(string(b), `"waiting"`) {
		t.Fatalf("expected waiting, got %s", b)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/frost/commitment", bytes.NewReader(body2))
	rec2 := httptest.NewRecorder()
	h.handleFrostCommitmentHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("commitment 2: status %d", rec2.Code)
	}

	if s.Status != SessionStatusFROSTRound2 {
		t.Fatalf("status: got %v want FROSTRound2", s.Status)
	}
	if s.FROSTCommitmentListReady == nil || len(s.FROSTCommitmentListReady.Commitments) != 2 {
		t.Fatalf("commitment list: %+v", s.FROSTCommitmentListReady)
	}
	// Indices are 1 and 2 because kb1 (0x10…) < kb2 (0x20…) lexicographically.
	if s.FROSTCommitmentListReady.Commitments[0].Index != idx1 || s.FROSTCommitmentListReady.Commitments[1].Index != idx2 {
		t.Fatal("commitments not sorted by index")
	}

	reqL2 := httptest.NewRequest(http.MethodGet, "/frost/commitment-list?session_id="+base64.StdEncoding.EncodeToString(sessionID), nil)
	recL2 := httptest.NewRecorder()
	h.handleFrostCommitmentListHTTP(recL2, reqL2)
	if recL2.Code != http.StatusOK {
		t.Fatalf("commitment-list: %d", recL2.Code)
	}
	listBody, _ := io.ReadAll(recL2.Body)
	list, err := messages.DeserializeFROSTCommitmentList(listBody)
	if err != nil {
		t.Fatalf("DeserializeFROSTCommitmentList: %v", err)
	}
	if len(list.Commitments) != 2 {
		t.Fatalf("list len %d", len(list.Commitments))
	}
}
