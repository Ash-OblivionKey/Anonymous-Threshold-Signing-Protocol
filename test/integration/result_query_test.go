package integration_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/pseudonym"
	"umpc/internal/protocol"
	"umpc/internal/protocol/mpc"
)

func TestResultQueryFlow(t *testing.T) {
	flow, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
	defer transport.StopServer()

	participantPIDs := addParticipants(t, flow, transport, baseURL, sessionID, issuerKeyPair, 2)

	query := &protocol.ResultQuery{
		SessionID:         sessionID,
		PseudonymBytes:    participantPIDs[0],
		CryptographicMode: protocol.CryptographicModeClassical,
	}

	queryData, err := protocol.SerializeResultQuery(query)
	if err != nil {
		t.Fatalf("Failed to serialize result query: %v", err)
	}

	queryMsg := &protocol.Message{
		Type:      protocol.MessageTypeResultQuery,
		SessionID: sessionID,
		Payload:   queryData,
		Timestamp: time.Now().UnixNano(),
	}

	resp, err := transport.SendMessage(fmt.Sprintf("%s/message", baseURL), queryMsg)
	if err != nil {
		t.Fatalf("Failed to send result query: %v", err)
	}
	if resp.Type != protocol.MessageTypeResultDistribution {
		t.Fatalf("Unexpected response type: %v", resp.Type)
	}

	var result protocol.ResultDistribution
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		t.Fatalf("Failed to parse result distribution: %v", err)
	}
	if result.Success {
		t.Fatalf("Expected result query to fail before execution")
	}
	if result.Error == "" {
		t.Fatalf("Expected error message for missing result")
	}

	inputs := [][]byte{{10}, {20}}
	submitInputs(t, transport, baseURL, sessionID, participantPIDs, inputs)

	dist, err := flow.ExecuteMPC()
	if err != nil {
		t.Fatalf("Failed to execute MPC: %v", err)
	}
	if !dist.Success {
		t.Fatalf("MPC execution failed: %s", dist.Error)
	}

	resp, err = transport.SendMessage(fmt.Sprintf("%s/message", baseURL), queryMsg)
	if err != nil {
		t.Fatalf("Failed to send result query after execution: %v", err)
	}
	if resp.Type != protocol.MessageTypeResultDistribution {
		t.Fatalf("Unexpected response type after execution: %v", resp.Type)
	}

	var resultAfter protocol.ResultDistribution
	if err := json.Unmarshal(resp.Payload, &resultAfter); err != nil {
		t.Fatalf("Failed to parse result distribution after execution: %v", err)
	}
	if !resultAfter.Success {
		t.Fatalf("Expected result query to succeed after execution: %s", resultAfter.Error)
	}

	decoded := decodeFieldBytes(t, resultAfter.Result)
	if len(decoded) != 1 {
		t.Fatalf("Unexpected result length: %d", len(decoded))
	}
	expected := byte(10 + 20)
	if decoded[0] != expected {
		t.Fatalf("Result mismatch: expected %d, got %d", expected, decoded[0])
	}
}

func TestResultQueryUnauthorized(t *testing.T) {
	_, transport, baseURL, sessionID, issuerKeyPair := setupMPCSession(t, mpc.MPCFunctionSum)
	defer transport.StopServer()

	addParticipants(t, nil, transport, baseURL, sessionID, issuerKeyPair, 2)

	scalar, err := classical.GenerateRandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret scalar: %v", err)
	}
	secretKeyBytes := classical.ScalarToBytes(scalar)
	var secretKey [32]byte
	copy(secretKey[:], secretKeyBytes[:])

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}
	pidBytesSlice, err := classical.G1ToBytes(derivData.Pseudonym)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	var pidBytes [48]byte
	copy(pidBytes[:], pidBytesSlice[:48])

	query := &protocol.ResultQuery{
		SessionID:         sessionID,
		PseudonymBytes:    pidBytes,
		CryptographicMode: protocol.CryptographicModeClassical,
	}

	queryData, err := protocol.SerializeResultQuery(query)
	if err != nil {
		t.Fatalf("Failed to serialize result query: %v", err)
	}

	queryMsg := &protocol.Message{
		Type:      protocol.MessageTypeResultQuery,
		SessionID: sessionID,
		Payload:   queryData,
		Timestamp: time.Now().UnixNano(),
	}

	resp, err := transport.SendMessage(fmt.Sprintf("%s/message", baseURL), queryMsg)
	if err != nil {
		t.Fatalf("Failed to send unauthorized result query: %v", err)
	}
	if resp.Type != protocol.MessageTypeError {
		t.Fatalf("Expected error response, got %v", resp.Type)
	}

	var errMsg protocol.ErrorMessage
	if err := json.Unmarshal(resp.Payload, &errMsg); err != nil {
		t.Fatalf("Failed to parse error message: %v", err)
	}
	if !strings.Contains(errMsg.Message, "Participant not admitted") {
		t.Fatalf("Unexpected error message: %s", errMsg.Message)
	}
}

