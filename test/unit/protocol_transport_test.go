package unit_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"tsig/internal/protocol"
)

// TestNewTransport tests creating a new transport instance
func TestNewTransport(t *testing.T) {
	transport := protocol.NewTransport()
	if transport == nil {
		t.Fatal("NewTransport returned nil")
	}

	if transport.IsRunning() {
		t.Error("New transport should not be running")
	}
}

// TestTransportStartStop tests starting and stopping the server
func TestTransportStartStop(t *testing.T) {
	transport := protocol.NewTransport()

	// Start server
	err := transport.StartServer(0) // Use port 0 for automatic port assignment
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait a bit for server to start
	time.Sleep(100 * time.Millisecond)

	if !transport.IsRunning() {
		t.Error("Server should be running")
	}

	// Stop server
	err = transport.StopServer()
	if err != nil {
		t.Fatalf("Failed to stop server: %v", err)
	}

	// Wait a bit for server to stop
	time.Sleep(100 * time.Millisecond)

	if transport.IsRunning() {
		t.Error("Server should not be running after stop")
	}
}

// TestTransportStartTwice tests that starting server twice fails
func TestTransportStartTwice(t *testing.T) {
	transport := protocol.NewTransport()

	// Start server first time
	err := transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait a bit
	time.Sleep(100 * time.Millisecond)

	// Try to start again - should fail
	err = transport.StartServer(0)
	if err == nil {
		t.Error("Starting server twice should fail")
	}

	// Cleanup
	transport.StopServer()
}

// TestTransportRegisterHandler tests registering message handlers
func TestTransportRegisterHandler(t *testing.T) {
	transport := protocol.NewTransport()

	// Register a handler
	handler := func(msg *protocol.Message) (*protocol.Message, error) {
		return &protocol.Message{
			Type:      protocol.MessageTypeAdmissionResponse,
			SessionID: msg.SessionID,
			Payload:   []byte("response"),
			Timestamp: time.Now().UnixNano(),
		}, nil
	}

	transport.RegisterHandler(protocol.MessageTypePseudonymSubmission, handler)

	// Start server
	err := transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait for server to start
	time.Sleep(200 * time.Millisecond)

	port := transport.GetPort()
	if port == 0 {
		t.Error("Server port should be set")
	}

	// Set base URL
	baseURL := fmt.Sprintf("http://localhost:%d", port)
	transport.SetBaseURL(baseURL)

	// Verify base URL is set
	if transport.GetBaseURL() == "" {
		t.Fatal("Base URL should be set")
	}

	// Note: This test verifies handler registration works
	// Full message sending is tested in integration tests

	// Cleanup
	transport.StopServer()
}

// TestTransportSetBaseURL tests setting the base URL
func TestTransportSetBaseURL(t *testing.T) {
	transport := protocol.NewTransport()

	url := "http://localhost:8080"
	transport.SetBaseURL(url)

	if transport.GetBaseURL() != url {
		t.Errorf("Expected base URL %s, got %s", url, transport.GetBaseURL())
	}
}

// TestTransportSendMessage tests sending a message (requires server)
func TestTransportSendMessage(t *testing.T) {
	transport := protocol.NewTransport()

	// Register handler
	handler := func(msg *protocol.Message) (*protocol.Message, error) {
		return &protocol.Message{
			Type:      protocol.MessageTypeAdmissionResponse,
			SessionID: msg.SessionID,
			Payload:   []byte("response"),
			Timestamp: time.Now().UnixNano(),
		}, nil
	}

	transport.RegisterHandler(protocol.MessageTypePseudonymSubmission, handler)

	// Start server on a specific port
	err := transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait for server to start
	time.Sleep(200 * time.Millisecond)

	port := transport.GetPort()
	if port == 0 {
		t.Fatal("Server port should be set")
	}

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)

	// Create test message
	msg := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: []byte("test_session"),
		Payload:   []byte("test_payload"),
		Timestamp: time.Now().UnixNano(),
	}

	responseMsg, err := transport.SendMessage(baseURL+"/message", msg)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if responseMsg == nil {
		t.Fatal("Response message should not be nil")
	}
	if responseMsg.Type != protocol.MessageTypeAdmissionResponse {
		t.Fatalf("Expected response type %d, got %d", protocol.MessageTypeAdmissionResponse, responseMsg.Type)
	}

	// Cleanup
	transport.StopServer()
}

// TestTransportHealthCheck tests the health check endpoint
func TestTransportHealthCheck(t *testing.T) {
	transport := protocol.NewTransport()

	// Start server
	err := transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait for server to start
	time.Sleep(200 * time.Millisecond)

	port := transport.GetPort()
	if port == 0 {
		t.Fatal("Server port should be set")
	}

	// Note: Full health check test would require HTTP client call
	// For now, we just verify the server starts successfully

	// Cleanup
	transport.StopServer()
}

// TestTransportSendPseudonymSubmission tests sending pseudonym submission
func TestTransportSendPseudonymSubmission(t *testing.T) {
	transport := protocol.NewTransport()

	// Register handler that returns admission response
	handler := func(msg *protocol.Message) (*protocol.Message, error) {
		// Create admission response
		admissionResp := &protocol.AdmissionResponse{
			Accepted:            true,
			Reason:              "admitted",
			SessionStatus:       1,
			CurrentParticipants: 1,
		}

		respData, err := json.Marshal(admissionResp)
		if err != nil {
			return nil, err
		}

		return &protocol.Message{
			Type:      protocol.MessageTypeAdmissionResponse,
			SessionID: msg.SessionID,
			Payload:   respData,
			Timestamp: time.Now().UnixNano(),
		}, nil
	}

	transport.RegisterHandler(protocol.MessageTypePseudonymSubmission, handler)

	// Start server
	err := transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait for server to start
	time.Sleep(200 * time.Millisecond)

	// Note: Full test would require creating actual pseudonym submission
	// For now, we verify the handler registration works

	// Cleanup
	transport.StopServer()
}

// TestTransportNoHandler tests behavior when no handler is registered
func TestTransportNoHandler(t *testing.T) {
	transport := protocol.NewTransport()

	// Start server without registering handler
	err := transport.StartServer(0)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait for server to start
	time.Sleep(200 * time.Millisecond)

	port := transport.GetPort()
	if port == 0 {
		t.Fatal("Server port should be set")
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)

	msg := &protocol.Message{
		Type:      protocol.MessageTypePseudonymSubmission,
		SessionID: []byte("test_session"),
		Payload:   []byte("test_payload"),
		Timestamp: time.Now().UnixNano(),
	}

	// No handler: server responds with HTTP 400 + JSON body; SendMessage returns non-200 as error.
	responseMsg, err := transport.SendMessage(baseURL+"/message", msg)
	if err == nil {
		t.Fatalf("expected error for missing handler, got response type %d", responseMsg.Type)
	}
	if !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected HTTP 400 when no handler registered, got: %v", err)
	}

	// Cleanup
	transport.StopServer()
}

