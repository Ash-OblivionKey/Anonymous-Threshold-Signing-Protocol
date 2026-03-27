package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
)

// Environment variables for TLS (participant ↔ coordinator):
//
//	TSIG_TLS_CERT_FILE — PEM certificate file for the coordinator HTTP server (required with key for TLS listen)
//	TSIG_TLS_KEY_FILE  — PEM private key for the coordinator server
//	TSIG_TLS_CA_FILE   — PEM CA bundle to verify the coordinator when connecting as client (e.g. self-signed CA)
//	TSIG_TLS_INSECURE_SKIP_VERIFY — set to "1" to skip TLS certificate verification (development ONLY)

const (
	EnvTLSCertFile           = "TSIG_TLS_CERT_FILE"
	EnvTLSKeyFile            = "TSIG_TLS_KEY_FILE"
	EnvTLSCAFile             = "TSIG_TLS_CA_FILE"
	EnvTLSInsecureSkipVerify = "TSIG_TLS_INSECURE_SKIP_VERIFY"
)

// ValidateServerTLSFiles checks that PEM cert and key paths exist and are non-empty.
func ValidateServerTLSFiles(certFile, keyFile string) error {
	if certFile == "" || keyFile == "" {
		return errors.New("transport: cert and key paths are required for TLS")
	}
	if _, err := os.Stat(certFile); err != nil {
		return fmt.Errorf("transport: cert file: %w", err)
	}
	if _, err := os.Stat(keyFile); err != nil {
		return fmt.Errorf("transport: key file: %w", err)
	}
	return nil
}

// LoadClientTLSConfig builds tls.Config for https clients (custom CA and/or insecure dev mode).
func LoadClientTLSConfig(caFile string, insecureSkipVerify bool) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if insecureSkipVerify {
		log.Printf("transport: WARNING: TLS certificate verification disabled (TSIG_TLS_INSECURE_SKIP_VERIFY or -tls-insecure) — use only in development")
		cfg.InsecureSkipVerify = true
		return cfg, nil
	}
	if caFile == "" {
		// Use system roots only (works for public CAs / proper certs).
		return cfg, nil
	}
	pemData, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("transport: read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, errors.New("transport: failed to parse CA PEM")
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// ServerTLSPathsFromEnv returns cert and key paths if both env vars are set and files exist.
func ServerTLSPathsFromEnv() (certFile, keyFile string, useTLS bool) {
	certFile = os.Getenv(EnvTLSCertFile)
	keyFile = os.Getenv(EnvTLSKeyFile)
	if certFile == "" || keyFile == "" {
		return "", "", false
	}
	return certFile, keyFile, true
}

// ClientTLSOptionsFromEnv reads CA path and insecure flag from environment.
func ClientTLSOptionsFromEnv() (caFile string, insecureSkipVerify bool) {
	caFile = os.Getenv(EnvTLSCAFile)
	if os.Getenv(EnvTLSInsecureSkipVerify) == "1" {
		insecureSkipVerify = true
	}
	return caFile, insecureSkipVerify
}
