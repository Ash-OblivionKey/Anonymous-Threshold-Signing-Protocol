package unit_test

import (
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/protocol/coordinator"
)

// TestNewIssuerService tests IssuerService creation
func TestNewIssuerService(t *testing.T) {
	service := coordinator.NewIssuerService()
	if service == nil {
		t.Fatal("NewIssuerService returned nil")
	}

	if service.RevocationList == nil {
		t.Error("RevocationList should be initialized")
	}
}

// TestIssuerServiceSetClassicalKeyPair tests setting classical key pair
func TestIssuerServiceSetClassicalKeyPair(t *testing.T) {
	service := coordinator.NewIssuerService()

	// Generate key pair
	keyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Set key pair
	service.SetClassicalKeyPair(keyPair)

	// Verify it was set
	if !service.HasClassicalKeyPair() {
		t.Error("HasClassicalKeyPair should return true after setting")
	}

	if service.ClassicalKeyPair != keyPair {
		t.Error("ClassicalKeyPair should match set value")
	}
}

// TestIssuerServiceHasClassicalKeyPair tests HasClassicalKeyPair
func TestIssuerServiceHasClassicalKeyPair(t *testing.T) {
	service := coordinator.NewIssuerService()

	// Initially should be false
	if service.HasClassicalKeyPair() {
		t.Error("HasClassicalKeyPair should return false initially")
	}

	// Set key pair
	keyPair, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("GeneratePSKeyPair: %v", err)
	}
	service.SetClassicalKeyPair(keyPair)

	// Should be true after setting
	if !service.HasClassicalKeyPair() {
		t.Error("HasClassicalKeyPair should return true after setting")
	}
}

// TestIssuerServiceRevocationList tests revocation list initialization
func TestIssuerServiceRevocationList(t *testing.T) {
	service := coordinator.NewIssuerService()

	if service.RevocationList == nil {
		t.Fatal("RevocationList should be initialized")
	}

	// Verify it's a valid revocation list
	// (RevocationList should have methods like Add, Contains, etc.)
	// This is a structural test
}

