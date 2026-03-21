package integration_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/identity/zkproof"
	"umpc/internal/protocol"
	"umpc/internal/protocol/mpc"
)

func admitParticipant(t *testing.T, transport *protocol.Transport, baseURL string, sessionID []byte, issuerKeyPair *classical.PSKeyPair, userID string) (*credential.Credential, *pseudonym.DerivationData, [48]byte) {
	t.Helper()

	cred, err := credential.IssueCredential(issuerKeyPair, []byte(userID), []byte("authorized"), time.Now().Add(365*24*time.Hour).Unix())
	if err != nil {
		t.Fatalf("failed to issue credential: %v", err)
	}

	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatalf("failed to derive pseudonym: %v", err)
	}

	pidBytes, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("failed to serialize pseudonym: %v", err)
	}
	var pidBytesArray [48]byte
	copy(pidBytesArray[:], pidBytes[:48])

	credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("failed to generate cred proof: %v", err)
	}
	derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("failed to generate deriv proof: %v", err)
	}
	uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("failed to generate unique proof: %v", err)
	}

	zkProof := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
	}
	zkProofBytes, err := protocol.SerializeZKProof(zkProof)
	if err != nil {
		t.Fatalf("failed to serialize ZK proof: %v", err)
	}

	submission := &protocol.PseudonymSubmission{
		Pseudonym:         derivData.Pseudonym,
		PseudonymBytes:    pidBytesArray,
		SessionID:         sessionID,
		Attributes:        cred.Attributes,
		ExpiryTime:        cred.ExpiryTime,
		ZKProof:           zkProofBytes,
		CryptographicMode: protocol.CryptographicModeClassical,
	}
	subData, err := protocol.SerializePseudonymSubmission(submission)
	if err != nil {
		t.Fatalf("failed to serialize pseudonym submission: %v", err)
	}

	subMsg := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: sessionID,
		Payload:   subData,
		Timestamp: time.Now().UnixNano(),
	}
	respMsg, err := transport.SendMessage(fmt.Sprintf("%s/message", baseURL), subMsg)
	if err != nil {
		t.Fatalf("failed to send pseudonym submission: %v", err)
	}
	if respMsg == nil {
		t.Fatalf("nil response for pseudonym submission")
	}
	if respMsg.Type == protocol.MessageTypeAdmissionResponse {
		var admissionResp protocol.AdmissionResponse
		if err := json.Unmarshal(respMsg.Payload, &admissionResp); err == nil && !admissionResp.Accepted {
			t.Fatalf("admission rejected: %s", admissionResp.Reason)
		}
	}

	return cred, derivData, pidBytesArray
}

func TestMaliciousMPCRejectsMissingMAC(t *testing.T) {
	macKey, err := mpc.GenerateMACKey()
	if err != nil {
		t.Fatalf("failed to generate MAC key: %v", err)
	}
	t.Setenv(mpc.EnvMaliciousMPC, "1")
	t.Setenv(mpc.EnvMaliciousMPCKey, hex.EncodeToString(macKey))

	issuerKeyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("failed to generate issuer key pair: %v", err)
	}

	flow := protocol.NewProtocolFlow(issuerKeyPair)
	handlers := protocol.NewMessageHandlers(flow)
	transport := protocol.NewTransport()
	handlers.RegisterAllHandlers(transport)

	if err := transport.StartServer(0); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	defer transport.StopServer()

	time.Sleep(200 * time.Millisecond)
	baseURL := fmt.Sprintf("http://localhost:%d", transport.GetPort())
	transport.SetBaseURL(baseURL)

	sessionID := []byte("malicious_mac_session")
	announcement := &protocol.SessionAnnouncement{
		SessionID:       sessionID,
		MPCFunction:     string(mpc.MPCFunctionSum),
		MinParticipants: 2,
		MaxParticipants: 5,
		Deadline:        time.Now().Add(1 * time.Hour).Unix(),
	}
	annData, err := protocol.SerializeSessionAnnouncement(announcement)
	if err != nil {
		t.Fatalf("failed to serialize announcement: %v", err)
	}
	annMsg := &protocol.Message{
		Type:      protocol.MessageTypeSessionAnnouncement,
		SessionID: sessionID,
		Payload:   annData,
		Timestamp: time.Now().UnixNano(),
	}
	if _, err := transport.SendMessage(fmt.Sprintf("%s/message", baseURL), annMsg); err != nil {
		t.Fatalf("failed to send announcement: %v", err)
	}

	time.Sleep(200 * time.Millisecond)

	_, derivData1, pidBytes1 := admitParticipant(t, transport, baseURL, sessionID, issuerKeyPair, "malicious_user_1")
	_, _, _ = admitParticipant(t, transport, baseURL, sessionID, issuerKeyPair, "malicious_user_2")

	if flow.Coordinator.GetParticipantCount() < 2 {
		t.Fatalf("expected at least 2 participants, got %d", flow.Coordinator.GetParticipantCount())
	}

	input := encodeFieldBytes(t, []byte{10})
	shares, err := mpc.GenerateSecretShares(input, 2)
	if err != nil {
		t.Fatalf("failed to generate shares: %v", err)
	}

	inputShare, err := mpc.TagShareWithPseudonym(shares[0], derivData1.Pseudonym, pidBytes1, sessionID)
	if err != nil {
		t.Fatalf("failed to tag share: %v", err)
	}

	for _, tc := range []struct {
		name     string
		shareMAC []byte
	}{
		{"missing_mac", nil},
		{"bad_mac", append([]byte{}, inputShare.ShareMAC...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shareMAC := tc.shareMAC
			if tc.name == "bad_mac" && len(shareMAC) > 0 {
				shareMAC[0] ^= 0xFF
			}

			sub := &protocol.InputSubmission{
				PseudonymBytes:    pidBytes1,
				SessionID:         sessionID,
				ShareIndex:        inputShare.ShareIndex,
				ShareValue:        inputShare.ShareValue,
				ShareMAC:          shareMAC,
				CryptographicMode: protocol.CryptographicModeClassical,
			}

			subData, err := json.Marshal(sub)
			if err != nil {
				t.Fatalf("failed to serialize input: %v", err)
			}

			subMsg := &protocol.Message{
				Type:      protocol.MessageTypeInputSubmission,
				SessionID: sessionID,
				Payload:   subData,
				Timestamp: time.Now().UnixNano(),
			}

			respMsg, err := transport.SendMessage(fmt.Sprintf("%s/message", baseURL), subMsg)
			if err != nil {
				t.Fatalf("failed to send input submission: %v", err)
			}
			if respMsg == nil {
				t.Fatalf("nil response for input submission")
			}
			if respMsg.Type != protocol.MessageTypeError {
				t.Fatalf("expected error for %s, got type %v", tc.name, respMsg.Type)
			}
		})
	}
}
