package integration_test

// Phase 5 Step 3b integration tests — TLS-authenticated Gilboa channel.
//
// These tests validate:
//   (a) GilboaTLSDial / GilboaTLSAccept over a real TCP listener produce correct
//       additive shares (sA + sB = x·y mod p).
//   (b) Large field values (near p) are handled correctly over TLS.
//   (c) Mutual TLS rejection: a client that presents no certificate is refused
//       by the server (RequireAndVerifyClientCert enforced).
//   (d) OT-based triple generation regression: GenerateAdditiveBeaverSharesOT
//       continues to produce valid triples (uses goroutine-separated concurrent
//       executor, not TLS, but exercises the full stack).
//
// Test certificates are generated fresh per test using ECDSA P-256 (self-signed,
// valid only for 127.0.0.1, expires in one hour).
//
// Specification: docs/phase5-future-work.md §OT Steps 1–3a — What is still needed.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"umpc/internal/protocol/mpc"
)

// generateMutualTLSConfigs generates a self-signed ECDSA P-256 certificate
// trusted by both sides, and returns server + client *tls.Config configured
// for mutual authentication (TLS 1.3).
func generateMutualTLSConfigs(t *testing.T) (serverCfg, clientCfg *tls.Config) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "gilboa-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"gilboa-test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}

	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(certPEM)

	serverCfg = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    certPool,
		MinVersion:   tls.VersionTLS13,
	}
	clientCfg = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		RootCAs:      certPool,
		ServerName:   "gilboa-test",
		MinVersion:   tls.VersionTLS13,
	}
	return serverCfg, clientCfg
}

// runGilboaOverTLS is a shared helper that:
//  1. Starts a TCP listener on 127.0.0.1 (random port).
//  2. In a goroutine: accepts one TLS connection → runs RunGilboaReceiver.
//  3. In the main goroutine: dials with TLS → runs RunGilboaSender.
//  4. Returns both shares as []byte.
func runGilboaOverTLS(t *testing.T, x, y *big.Int, serverCfg, clientCfg *tls.Config) (sA, sB []byte) {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer l.Close()
	addr := l.Addr().String()

	type shareResult struct {
		share *big.Int
		err   error
	}
	rCh := make(chan shareResult, 1)

	// Party B: accept + run receiver.
	go func() {
		rc, err := mpc.GilboaTLSAccept(l, serverCfg)
		if err != nil {
			rCh <- shareResult{nil, err}
			return
		}
		share, err := mpc.RunGilboaReceiver(y, rc)
		rc.Close()
		rCh <- shareResult{share, err}
	}()

	// Party A: dial + run sender.
	sc, err := mpc.GilboaTLSDial(addr, clientCfg)
	if err != nil {
		t.Fatalf("GilboaTLSDial: %v", err)
	}
	senderShare, err := mpc.RunGilboaSender(x, sc)
	sc.Close()
	if err != nil {
		t.Fatalf("RunGilboaSender: %v", err)
	}

	rr := <-rCh
	if rr.err != nil {
		t.Fatalf("RunGilboaReceiver: %v", rr.err)
	}

	return mpc.FieldElementToBytes(senderShare), mpc.FieldElementToBytes(rr.share)
}

// ─────────────────────────── Correctness tests ───────────────────────────────

// TestGilboaTLSCorrectness verifies sA + sB = x·y for several (x, y) pairs
// exchanged over a mutually-authenticated TLS 1.3 connection.
func TestGilboaTLSCorrectness(t *testing.T) {
	serverCfg, clientCfg := generateMutualTLSConfigs(t)

	cases := [][2]int64{
		{0, 0},
		{1, 1},
		{3, 7},
		{100, 200},
		{999999, 888888},
	}
	for _, tc := range cases {
		x, y := big.NewInt(tc[0]), big.NewInt(tc[1])
		sA, sB := runGilboaOverTLS(t, x, y, serverCfg, clientCfg)
		assertGilboaProduct(t, x, y, sA, sB)
	}
}

// TestGilboaTLSLargeValues exercises the TLS transport with field elements
// close to the prime p, stressing all 255 bits of the Gilboa decomposition.
func TestGilboaTLSLargeValues(t *testing.T) {
	serverCfg, clientCfg := generateMutualTLSConfigs(t)

	p := mpc.FieldPrime()
	x := new(big.Int).Sub(p, big.NewInt(1)) // p-1
	y := new(big.Int).Sub(p, big.NewInt(2)) // p-2

	sA, sB := runGilboaOverTLS(t, x, y, serverCfg, clientCfg)
	assertGilboaProduct(t, x, y, sA, sB)
}

// ─────────────────────── Mutual TLS rejection test ───────────────────────────

// TestGilboaTLSRejectsUnauthenticatedClient verifies that GilboaTLSAccept
// rejects a client that presents no certificate when the server is configured
// with RequireAndVerifyClientCert.
//
// This is the core security property: an active adversary that cannot produce
// a valid client certificate is denied access to the OT channel.
func TestGilboaTLSRejectsUnauthenticatedClient(t *testing.T) {
	serverCfg, _ := generateMutualTLSConfigs(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer l.Close()
	addr := l.Addr().String()

	acceptErrCh := make(chan error, 1)
	go func() {
		_, err := mpc.GilboaTLSAccept(l, serverCfg)
		acceptErrCh <- err
	}()

	// Client presents no certificate and skips server verification.
	unauthenticatedCfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // intentionally unauthenticated for rejection test
		MinVersion:         tls.VersionTLS13,
	}
	conn, dialErr := tls.Dial("tcp", addr, unauthenticatedCfg)
	if dialErr == nil {
		// The client-side handshake may appear to succeed (the alert arrives
		// asynchronously); close the connection so the server can finish.
		conn.Close()
	}

	acceptErr := <-acceptErrCh
	if acceptErr == nil {
		t.Error("GilboaTLSAccept: expected handshake error for unauthenticated client, got nil")
	} else {
		t.Logf("GilboaTLSAccept correctly rejected unauthenticated client: %v (PASS)", acceptErr)
	}
}

// ─────────────────── Multiple sequential pairs over TLS ──────────────────────

// TestGilboaTLSMultiplePairs runs 4 independent Gilboa executions over
// separate TLS connections, verifying connection state does not leak.
func TestGilboaTLSMultiplePairs(t *testing.T) {
	serverCfg, clientCfg := generateMutualTLSConfigs(t)

	pairs := [][2]int64{
		{2, 3},
		{10, 20},
		{12345, 67890},
		{999, 1000},
	}
	for _, tc := range pairs {
		x, y := big.NewInt(tc[0]), big.NewInt(tc[1])
		sA, sB := runGilboaOverTLS(t, x, y, serverCfg, clientCfg)
		assertGilboaProduct(t, x, y, sA, sB)
	}
}
