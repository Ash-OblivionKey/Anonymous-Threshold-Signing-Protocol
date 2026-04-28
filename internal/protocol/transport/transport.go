// Package transport provides the network transport layer for TSIG,
// implementing HTTP-based message delivery and routing.
//
// TLS: Optional HTTPS for the coordinator server ([Transport.SetServerTLS] before
// [Transport.StartServer]) and TLS client config for participants ([Transport.ConfigureClientTLS],
// [Transport.ConfigureClientTLSFromEnv]). Environment variables: TSIG_TLS_CERT_FILE,
// TSIG_TLS_KEY_FILE (server); TSIG_TLS_CA_FILE, TSIG_TLS_INSECURE_SKIP_VERIFY (client).
// Without TLS, traffic is plaintext (research / lab only).
//
// RATE LIMITING NOTE: This transport layer does NOT implement rate limiting.
// For production use, rate limiting should be added to prevent DoS attacks.
// Consider using middleware or a reverse proxy for rate limiting.
package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"tsig/internal/protocol/messages"
)

const (
	// MaxRequestSize is the maximum size (in bytes) for HTTP request bodies
	// This limit prevents resource exhaustion from large requests
	// Set to 50MB to allow for large ZK proofs and payloads
	MaxRequestSize = 50 * 1024 * 1024

	// MaxResponseSize is the maximum size (in bytes) for HTTP response bodies
	// This limit prevents resource exhaustion from large responses
	MaxResponseSize = 50 * 1024 * 1024
)

// Transport represents the network transport layer
type Transport struct {
	// Server configuration
	server      *http.Server
	handlers    map[messages.MessageType]MessageHandler
	tlsCertFile string // if set with tlsKeyFile, StartServer uses HTTPS
	tlsKeyFile  string

	// Client configuration
	client  *http.Client
	baseURL string

	// State
	mu      sync.RWMutex
	running bool
	port    int

	// httpExtra holds additional routes registered via RegisterHTTPHandler (before StartServer).
	httpExtra []struct {
		pattern string
		handler http.HandlerFunc
	}
}

// MessageHandler is a function that handles incoming messages
type MessageHandler func(*messages.Message) (*messages.Message, error)

// NewTransport creates a new transport instance
func NewTransport() *Transport {
	return &Transport{
		handlers: make(map[messages.MessageType]MessageHandler),
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// SetServerTLS configures PEM certificate and key paths for HTTPS. Call before StartServer.
// If either path is empty, the server listens in cleartext HTTP (default).
func (t *Transport) SetServerTLS(certFile, keyFile string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tlsCertFile = certFile
	t.tlsKeyFile = keyFile
}

// ConfigureClientTLS sets TLS for outgoing https requests (custom CA or insecure dev mode).
func (t *Transport) ConfigureClientTLS(caFile string, insecureSkipVerify bool) error {
	cfg, err := LoadClientTLSConfig(caFile, insecureSkipVerify)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.client = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: cfg,
		},
	}
	return nil
}

// ConfigureClientTLSFromEnv applies TSIG_TLS_CA_FILE and TSIG_TLS_INSECURE_SKIP_VERIFY.
func (t *Transport) ConfigureClientTLSFromEnv() error {
	ca, insecure := ClientTLSOptionsFromEnv()
	return t.ConfigureClientTLS(ca, insecure)
}

// RegisterHandler registers a message handler for a specific message type
func (t *Transport) RegisterHandler(msgType messages.MessageType, handler MessageHandler) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.handlers[msgType] = handler
}

// RegisterHTTPHandler registers an extra HTTP route. Call before StartServer.
func (t *Transport) RegisterHTTPHandler(pattern string, h http.HandlerFunc) {
	if pattern == "" || h == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.httpExtra = append(t.httpExtra, struct {
		pattern string
		handler http.HandlerFunc
	}{pattern, h})
}

// StartServer starts the HTTP server on the specified port
// If port is 0, an available port will be automatically assigned
func (t *Transport) StartServer(port int) error {
	t.mu.Lock()
	if t.running {
		t.mu.Unlock()
		return errors.New("server is already running")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/message", t.handleMessage)
	mux.HandleFunc("/health", t.handleHealth)
	// Read extra routes while holding Lock — do not call RLock here (would deadlock:
	// the mutex is already locked for writing).
	extras := t.httpExtra
	for _, e := range extras {
		mux.HandleFunc(e.pattern, e.handler)
	}

	t.server = &http.Server{
		Addr:         fmt.Sprintf(":%d", port),
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	t.running = true
	certFile := t.tlsCertFile
	keyFile := t.tlsKeyFile
	t.mu.Unlock()

	useTLS := certFile != "" && keyFile != ""
	if useTLS {
		if err := ValidateServerTLSFiles(certFile, keyFile); err != nil {
			t.mu.Lock()
			t.running = false
			t.mu.Unlock()
			return err
		}
	}

	// Listen synchronously so failures surface to the caller and t.port is set before return
	// (avoids races where GetPort()==0 while the accept goroutine hasn't run yet).
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.mu.Lock()
		t.running = false
		t.mu.Unlock()
		return fmt.Errorf("transport listen on %d: %w", port, err)
	}

	addr := listener.Addr().(*net.TCPAddr)
	t.mu.Lock()
	t.port = addr.Port
	t.mu.Unlock()

	go func() {
		var serveErr error
		if useTLS {
			serveErr = t.server.ServeTLS(listener, certFile, keyFile)
		} else {
			serveErr = t.server.Serve(listener)
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			t.mu.Lock()
			t.running = false
			t.mu.Unlock()
		}
	}()

	return nil
}

// StopServer stops the HTTP server
func (t *Transport) StopServer() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.running || t.server == nil {
		return errors.New("server is not running")
	}

	t.running = false
	return t.server.Close()
}

// IsRunning returns whether the server is running
func (t *Transport) IsRunning() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.running
}

// GetPort returns the port the server is running on
func (t *Transport) GetPort() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.port
}

// SetBaseURL sets the base URL for client requests
func (t *Transport) SetBaseURL(url string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.baseURL = url
}

// GetBaseURL returns the base URL
func (t *Transport) GetBaseURL() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.baseURL
}

// SendMessage sends a message to the specified URL
func (t *Transport) SendMessage(url string, msg *messages.Message) (*messages.Message, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}

	// Serialize message
	data, err := messages.SerializeMessage(msg)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize message: %w", err)
	}

	// Create HTTP request
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(data))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")

	// Send request
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	// Check status code
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("server returned status %d: %s", resp.StatusCode, string(body))
	}

	// Read response (bounded to MaxRequestSize to prevent memory exhaustion)
	responseData, err := io.ReadAll(io.LimitReader(resp.Body, MaxRequestSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	// Deserialize response
	responseMsg, err := messages.DeserializeMessage(responseData)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize response: %w", err)
	}

	return responseMsg, nil
}

// SendMessageToBaseURL sends a message to the base URL
func (t *Transport) SendMessageToBaseURL(msg *messages.Message) (*messages.Message, error) {
	t.mu.RLock()
	baseURL := t.baseURL
	t.mu.RUnlock()

	if baseURL == "" {
		return nil, errors.New("base URL not set")
	}

	return t.SendMessage(baseURL+"/message", msg)
}

// handleMessage handles incoming HTTP messages
func (t *Transport) handleMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Read request body with size limit to prevent resource exhaustion.
	// Read one byte beyond the limit so we can distinguish "exactly at limit"
	// from "over limit" without accepting an oversized body.
	limitedReader := io.LimitReader(r.Body, MaxRequestSize+1)
	data, err := io.ReadAll(limitedReader)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to read request: %v", err), http.StatusBadRequest)
		return
	}

	// Check if request body was truncated (indicates request too large)
	if len(data) > MaxRequestSize {
		http.Error(w, fmt.Sprintf("Request body too large: maximum %d bytes allowed", MaxRequestSize), http.StatusRequestEntityTooLarge)
		return
	}

	// Deserialize message
	msg, err := messages.DeserializeMessage(data)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to deserialize message: %v", err), http.StatusBadRequest)
		return
	}

	// Get handler for message type
	t.mu.RLock()
	handler, exists := t.handlers[msg.Type]
	t.mu.RUnlock()

	if !exists {
		// No handler registered, return error message
		errorMsg := &messages.Message{
			Type:      messages.MessageTypeError,
			SessionID: msg.SessionID,
			Payload:   []byte(fmt.Sprintf("No handler registered for message type %d", msg.Type)),
			Timestamp: time.Now().UnixNano(),
		}
		responseData, err := messages.SerializeMessage(errorMsg)
		if err != nil {
			// If serialization fails, return plain HTTP error
			// Log the error for debugging but don't expose internal details to client
			http.Error(w, fmt.Sprintf("Internal error: failed to serialize error response (serialization error: %v)", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		w.Write(responseData)
		return
	}

	// Call handler
	responseMsg, err := handler(msg)
	if err != nil {
		// Return error message
		errorMsg := &messages.Message{
			Type:      messages.MessageTypeError,
			SessionID: msg.SessionID,
			Payload:   []byte(fmt.Sprintf("Handler error: %v", err)),
			Timestamp: time.Now().UnixNano(),
		}
		responseData, serErr := messages.SerializeMessage(errorMsg)
		if serErr != nil {
			// If serialization fails, return plain HTTP error
			// Log the error for debugging but don't expose internal details to client
			http.Error(w, fmt.Sprintf("Internal error: failed to serialize error response (handler error: %v, serialization error: %v)", err, serErr), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write(responseData)
		return
	}

	// Serialize and send response
	responseData, err := messages.SerializeMessage(responseMsg)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to serialize response: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(responseData)
}

// handleHealth handles health check requests
func (t *Transport) handleHealth(w http.ResponseWriter, r *http.Request) {
	status := map[string]interface{}{
		"status":  "ok",
		"running": t.IsRunning(),
		"port":    t.GetPort(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// SendPseudonymSubmission sends a pseudonym submission message
func (t *Transport) SendPseudonymSubmission(url string, sub *messages.PseudonymSubmission) (*messages.AdmissionResponse, error) {
	// Serialize submission
	subData, err := messages.SerializePseudonymSubmission(sub)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize submission: %w", err)
	}

	// Create message
	msg := &messages.Message{
		Type:      messages.MessageTypePseudonymSubmission,
		SessionID: sub.SessionID,
		Payload:   subData,
		Timestamp: time.Now().UnixNano(),
	}

	// Send message
	responseMsg, err := t.SendMessage(url, msg)
	if err != nil {
		return nil, err
	}

	// Deserialize admission response from payload
	var resp messages.AdmissionResponse
	if err := json.Unmarshal(responseMsg.Payload, &resp); err != nil {
		return nil, fmt.Errorf("failed to deserialize admission response: %w", err)
	}

	return &resp, nil
}

// SendInputSubmission sends an input submission message
func (t *Transport) SendInputSubmission(url string, sub *messages.InputSubmission) (*messages.Message, error) {
	// Serialize submission
	subData, err := json.Marshal(sub)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize submission: %w", err)
	}

	// Create message
	msg := &messages.Message{
		Type:      messages.MessageTypeInputSubmission,
		SessionID: sub.SessionID,
		Payload:   subData,
		Timestamp: time.Now().UnixNano(),
	}

	// Send message
	return t.SendMessage(url, msg)
}

// SendSessionAnnouncement sends a session announcement message
func (t *Transport) SendSessionAnnouncement(url string, ann *messages.SessionAnnouncement) error {
	// Serialize announcement
	annData, err := messages.SerializeSessionAnnouncement(ann)
	if err != nil {
		return fmt.Errorf("failed to serialize announcement: %w", err)
	}

	// Create message
	msg := &messages.Message{
		Type:      messages.MessageTypeSessionAnnouncement,
		SessionID: ann.SessionID,
		Payload:   annData,
		Timestamp: time.Now().UnixNano(),
	}

	// Send message
	_, err = t.SendMessage(url, msg)
	return err
}
