package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/protocol/coordinator"
	"tsig/internal/protocol/messages"
	"tsig/internal/protocol/transport"
)

var (
	port               = flag.Int("port", 8080, "Port to listen on")
	tlsCertFile        = flag.String("tls-cert", "", "PEM certificate for HTTPS (requires -tls-key; or set "+transport.EnvTLSCertFile+")")
	tlsKeyFile         = flag.String("tls-key", "", "PEM private key for HTTPS (requires -tls-cert; or set "+transport.EnvTLSKeyFile+")")
	issuerPKFile       = flag.String("issuer-pk", "", "Path to issuer public key file")
	sessionID          = flag.String("session", "", "Session ID to create")
	mpcFunction        = flag.String("function", "sum", "MPC function: sum, average, product")
	minParticipants    = flag.Int("min-participants", 2, "Minimum number of participants")
	maxParticipants    = flag.Int("max-participants", 10, "Maximum number of participants")
	command            = flag.String("command", "start", "Command: start, execute, status")
	revocationFile     = flag.String("revocation-list", "", "Path to signed revocation snapshot file")
	revocationRefresh  = flag.Duration("revocation-refresh", 0, "Refresh interval for revocation snapshot (e.g., 30s, 5m)")
	requiredAttributes = flag.String("required-attributes", "", "Required attributes for admission (optional)")
	verbose            = flag.Bool("verbose", false, "Verbose output")
)

func main() {
	flag.Parse()

	if *verbose {
		log.SetFlags(log.LstdFlags | log.Lshortfile)
	} else {
		log.SetOutput(io.Discard)
	}

	switch *command {
	case "start":
		if err := startCoordinator(); err != nil {
			fmt.Fprintf(os.Stderr, "Error starting coordinator: %v\n", err)
			os.Exit(1)
		}
	case "execute":
		if err := executeMPC(); err != nil {
			fmt.Fprintf(os.Stderr, "Error executing MPC: %v\n", err)
			os.Exit(1)
		}
	case "status":
		if err := showStatus(); err != nil {
			fmt.Fprintf(os.Stderr, "Error getting status: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", *command)
		fmt.Fprintf(os.Stderr, "Available commands: start, execute, status\n")
		os.Exit(1)
	}
}

// startCoordinator starts the coordinator service
func startCoordinator() error {
	// Load issuer public key pair
	issuerKeyPair, err := loadIssuerPublicKey(*issuerPKFile)
	if err != nil {
		return fmt.Errorf("failed to load issuer public key: %w", err)
	}

	// Create protocol flow
	flow := coordinator.NewProtocolFlow(issuerKeyPair)
	handlers := coordinator.NewMessageHandlers(flow)
	tr := transport.NewTransport()

	if *revocationFile != "" {
		revocationList, err := loadRevocationSnapshot(*revocationFile, issuerKeyPair)
		if err != nil {
			return err
		}
		flow.RevocationList = revocationList
		if *verbose {
			fmt.Printf("Loaded revocation snapshot: %s (tags=%d)\n", *revocationFile, revocationList.Size())
		}

		if *revocationRefresh > 0 {
			startRevocationRefresh(context.Background(), flow, issuerKeyPair, *revocationFile, *revocationRefresh)
		}
	}

	// Register all message handlers with the transport layer
	// This enables the coordinator to process incoming messages from participants
	handlers.RegisterAllHandlers(tr)

	// Optional HTTPS: -tls-cert/-tls-key or TSIG_TLS_CERT_FILE / TSIG_TLS_KEY_FILE
	cert := *tlsCertFile
	key := *tlsKeyFile
	if cert == "" && key == "" {
		if c, k, ok := transport.ServerTLSPathsFromEnv(); ok {
			cert, key = c, k
		}
	}
	if (cert != "") != (key != "") {
		return fmt.Errorf("TLS requires both -tls-cert and -tls-key (or both %s and %s)", transport.EnvTLSCertFile, transport.EnvTLSKeyFile)
	}
	if cert != "" {
		tr.SetServerTLS(cert, key)
	}

	// Start server
	if err := tr.StartServer(*port); err != nil {
		return fmt.Errorf("failed to start server: %w", err)
	}

	actualPort := tr.GetPort()
	if actualPort == 0 {
		return fmt.Errorf("internal error: server port not set after StartServer")
	}

	scheme := "http"
	if cert != "" {
		scheme = "https"
	}
	fmt.Printf("Coordinator service started on port %d (%s)\n", actualPort, scheme)
	fmt.Printf("   Coordinator URL: %s://localhost:%d\n", scheme, actualPort)

	// Create session if session ID provided
	if *sessionID != "" {
		sessionIDBytes := []byte(*sessionID)

		mpcName := *mpcFunction
		if mpcName == "" {
			mpcName = "sum"
		}

		announcement := &messages.SessionAnnouncement{
			SessionID:       sessionIDBytes,
			MPCFunction:     mpcName,
			MinParticipants: *minParticipants,
			MaxParticipants: *maxParticipants,
			Deadline:        time.Now().Add(1 * time.Hour).Unix(),
		}
		if *requiredAttributes != "" {
			announcement.RequiredAttributes = []byte(*requiredAttributes)
		}

		annData, err := messages.SerializeSessionAnnouncement(announcement)
		if err != nil {
			return fmt.Errorf("failed to serialize announcement: %w", err)
		}

		annMsg := &messages.Message{
			Type:      messages.MessageTypeSessionAnnouncement,
			SessionID: sessionIDBytes,
			Payload:   annData,
			Timestamp: time.Now().UnixNano(),
		}

		baseURL := fmt.Sprintf("%s://localhost:%d", scheme, actualPort)
		tr.SetBaseURL(baseURL)

		// Loopback HTTPS to the same process often uses a self-signed cert; allow verify skip for this path only.
		if cert != "" {
			if err := tr.ConfigureClientTLS("", true); err != nil {
				return fmt.Errorf("TLS client for self-announcement: %w", err)
			}
		}

		_, err = tr.SendMessage(fmt.Sprintf("%s/message", baseURL), annMsg)
		if err != nil {
			return fmt.Errorf("failed to create session: %w", err)
		}

		fmt.Printf("Session created: %s\n", *sessionID)
		fmt.Printf("   MPC Function: %s\n", *mpcFunction)
		fmt.Printf("   Min Participants: %d\n", *minParticipants)
		fmt.Printf("   Max Participants: %d\n", *maxParticipants)
	}

	// Keep server running
	fmt.Println("\nCoordinator service running. Press Ctrl+C to stop.")
	select {} // Block forever
}

// executeMPC executes MPC computation (for testing/demo)
func executeMPC() error {
	fmt.Println("WARNING: Execute command requires coordinator to be running")
	fmt.Println("   Use 'start' command to start coordinator service")
	return nil
}

// showStatus shows coordinator status (for testing/demo)
func showStatus() error {
	fmt.Println("WARNING: Status command requires coordinator to be running")
	fmt.Println("   Use 'start' command to start coordinator service")
	return nil
}

func loadRevocationSnapshot(filename string, issuerKeyPair *classical.PSKeyPair) (*credential.RevocationList, error) {
	if issuerKeyPair == nil {
		return nil, fmt.Errorf("issuer key pair is required to verify revocation snapshot")
	}
	_, rl, err := credential.LoadSignedRevocationSnapshot(filename, issuerKeyPair)
	if err != nil {
		return nil, fmt.Errorf("failed to load revocation snapshot: %w", err)
	}
	return rl, nil
}

// startRevocationRefresh periodically reloads the revocation snapshot and
// updates the in-memory list in place via ReplaceAll (which is internally
// locked).  ctx governs shutdown: cancel it to stop the goroutine cleanly.
//
// Precondition: flow.RevocationList must be non-nil before this is called.
// session.RevocationList is the same pointer, so ReplaceAll updates both.
func startRevocationRefresh(ctx context.Context, flow *coordinator.ProtocolFlow, issuerKeyPair *classical.PSKeyPair, filename string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, rl, err := credential.LoadSignedRevocationSnapshot(filename, issuerKeyPair)
				if err != nil {
					log.Printf("WARN: failed to refresh revocation snapshot: %v", err)
					continue
				}
				// ReplaceAll holds the list's internal lock; no pointer
				// reassignment needed because session.RevocationList
				// already points to the same object as flow.RevocationList.
				flow.RevocationList.ReplaceAll(rl.GetAll())
				if log.Default().Writer() != io.Discard {
					log.Printf("Revocation snapshot refreshed (tags=%d)", flow.RevocationList.Size())
				}
			}
		}
	}()
}

// loadIssuerPublicKey loads issuer public key from file, returning a PSKeyPair with public keys set.
func loadIssuerPublicKey(filename string) (*classical.PSKeyPair, error) {
	if filename == "" {
		keyPair, err := classical.GeneratePSKeyPair()
		if err != nil {
			return nil, fmt.Errorf("failed to generate issuer key pair: %w", err)
		}
		fmt.Println("WARNING: No issuer public key file provided - using generated key (for testing only)")
		return &classical.PSKeyPair{PublicX: keyPair.PublicX, PublicY: keyPair.PublicY}, nil
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read issuer public key file: %w", err)
	}

	var keyData map[string]interface{}
	if err := json.Unmarshal(data, &keyData); err != nil {
		return nil, fmt.Errorf("failed to parse key file: %w", err)
	}

	// Try new format with separate X/Y public keys
	if publicXB64, ok := keyData["public_x"].(string); ok {
		publicYB64, okY := keyData["public_y"].(string)
		if !okY {
			return nil, fmt.Errorf("key file has public_x but missing public_y")
		}
		publicXBytes, err := base64.StdEncoding.DecodeString(publicXB64)
		if err != nil {
			return nil, fmt.Errorf("failed to decode public_x: %w", err)
		}
		publicYBytes, err := base64.StdEncoding.DecodeString(publicYB64)
		if err != nil {
			return nil, fmt.Errorf("failed to decode public_y: %w", err)
		}
		publicX, err := classical.G2FromBytes(publicXBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize public_x: %w", err)
		}
		publicY, err := classical.G2FromBytes(publicYBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize public_y: %w", err)
		}
		return &classical.PSKeyPair{PublicX: publicX, PublicY: publicY}, nil
	}

	// Try standalone format with separate X/Y public keys
	if publicXB64, ok := keyData["public_x_standalone"].(string); ok {
		publicYB64, okY := keyData["public_y_standalone"].(string)
		if !okY {
			return nil, fmt.Errorf("key file has public_x_standalone but missing public_y_standalone")
		}
		publicXBytes, err := base64.StdEncoding.DecodeString(publicXB64)
		if err != nil {
			return nil, fmt.Errorf("failed to decode public_x_standalone: %w", err)
		}
		publicYBytes, err := base64.StdEncoding.DecodeString(publicYB64)
		if err != nil {
			return nil, fmt.Errorf("failed to decode public_y_standalone: %w", err)
		}
		publicX, err := classical.G2FromBytes(publicXBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize public_x_standalone: %w", err)
		}
		publicY, err := classical.G2FromBytes(publicYBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize public_y_standalone: %w", err)
		}
		return &classical.PSKeyPair{PublicX: publicX, PublicY: publicY}, nil
	}

	// Fallback: generate a new key pair (for backward compatibility)
	keyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate issuer key pair: %w", err)
	}

	fmt.Printf("WARNING: Key file format not recognized - using generated key (for testing only)\n")
	fmt.Printf("   Expected key pair file with 'public_x' and 'public_y' fields\n")
	return &classical.PSKeyPair{PublicX: keyPair.PublicX, PublicY: keyPair.PublicY}, nil
}
