package mpc

// Phase 5 Step 3b — TLS-authenticated channel for the Gilboa protocol.
//
// This file provides two production-facing helpers that wrap a TCP listener /
// dialer with TLS and return the typed Gilboa connection interfaces from
// ot_conn.go.  The binary wire encoding (ot_conn.go) and protocol execution
// (ot_run.go) are unchanged — only the transport changes from plain TCP to TLS.
//
// # Why TLS is required
//
// The DDH-based ROT (ot.go) is secure against semi-honest adversaries.
// A semi-honest adversary follows the protocol but may inspect messages.
// An active adversary who controls the channel can:
//   - Replace GilboaRound1 (A's public key A = a·G) with a chosen value,
//     allowing it to recover B's choice bits.
//   - Replay or reorder round messages to break the OT binding.
//
// Mutual TLS prevents both attacks: the channel is authenticated (neither
// side can impersonate the other) and encrypted (an eavesdropper learns
// nothing from the ciphertexts on the wire).
//
// # Recommended TLS configuration
//
//   - TLS 1.3 minimum (removes negotiation of broken cipher suites).
//   - Both sides present certificates (mutual / client-authenticated TLS).
//   - Each party's certificate is pre-shared or certified by a common CA
//     established during the session admission phase (Phase 1.5).
//
// # Deployment pattern
//
//  Party B (listener / receiver):
//    l, _ := net.Listen("tcp", ":port")
//    rc, _ := mpc.GilboaTLSAccept(l, serverTLSConfig)
//    receiverShare, _ := mpc.RunGilboaReceiver(y, rc)
//
//  Party A (dialer / sender):
//    sc, _ := mpc.GilboaTLSDial("host:port", clientTLSConfig)
//    senderShare, _ := mpc.RunGilboaSender(x, sc)
//
// See phase5-future-work.md §OT Steps 1–3a — What is still needed.

import (
	"crypto/tls"
	"fmt"
	"net"
)

// GilboaTLSDial dials addr over TLS and returns a GilboaSenderConn for Party A.
//
// tlsConfig must include:
//   - At least one Certificate for client authentication (mutual TLS).
//   - A RootCAs pool or ServerName that matches the listener's certificate.
//   - MinVersion: tls.VersionTLS13 (recommended).
//
// The returned connection must be passed to RunGilboaSender and closed
// (via Close) when the protocol completes or errors.
func GilboaTLSDial(addr string, tlsConfig *tls.Config) (GilboaSenderConn, error) {
	conn, err := tls.Dial("tcp", addr, tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("GilboaTLSDial %s: %w", addr, err)
	}
	return NewGilboaTCPSenderConn(conn), nil
}

// GilboaTLSAccept accepts the next connection from l, upgrades it to TLS as
// the server, and returns a GilboaReceiverConn for Party B.
//
// tlsConfig must include:
//   - A Certificate (the server's TLS certificate and private key).
//   - ClientAuth: tls.RequireAndVerifyClientCert for mutual authentication.
//   - ClientCAs: the CA pool that issued Party A's client certificate.
//   - MinVersion: tls.VersionTLS13 (recommended).
//
// The TLS handshake is performed synchronously before returning.  If the
// handshake fails (e.g. client presents no certificate, or an unknown CA),
// GilboaTLSAccept returns an error and closes the raw connection.
//
// The returned connection must be passed to RunGilboaReceiver and closed
// (via Close) when the protocol completes or errors.
func GilboaTLSAccept(l net.Listener, tlsConfig *tls.Config) (GilboaReceiverConn, error) {
	raw, err := l.Accept()
	if err != nil {
		return nil, fmt.Errorf("GilboaTLSAccept: accept: %w", err)
	}

	tlsConn := tls.Server(raw, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("GilboaTLSAccept: TLS handshake: %w", err)
	}

	return NewGilboaTCPReceiverConn(tlsConn), nil
}
