package mpc

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

const (
	// EnvMaliciousMPCKey provides the hex-encoded MAC key for malicious-mode share authentication.
	EnvMaliciousMPCKey = "UMPC_MALICIOUS_MPC_KEY"
)

// MaliciousModeEnabled reports whether authenticated-share handling is enabled.
func MaliciousModeEnabled() bool {
	return os.Getenv(EnvMaliciousMPC) == "1"
}

// LoadMACKeyFromEnv reads and validates the MAC key from the environment.
func LoadMACKeyFromEnv() ([]byte, error) {
	raw := os.Getenv(EnvMaliciousMPCKey)
	if raw == "" {
		return nil, errors.New("MAC key environment variable is empty")
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to decode MAC key hex: %w", err)
	}
	if len(key) != FieldElementSize {
		return nil, fmt.Errorf("MAC key must be %d bytes, got %d", FieldElementSize, len(key))
	}
	if _, err := fieldElementFromBytes(key); err != nil {
		return nil, err
	}
	return key, nil
}

// AttachShareMAC computes and sets the MAC for an input share.
func AttachShareMAC(share *InputShare, macKey []byte) error {
	if share == nil {
		return errors.New("share cannot be nil")
	}
	if len(macKey) == 0 {
		return errors.New("MAC key cannot be empty")
	}
	mac, err := ComputeShareMAC(share.ShareValue, macKey)
	if err != nil {
		return err
	}
	share.ShareMAC = mac
	return nil
}

// MaybeAttachShareMAC attaches a MAC when malicious mode is enabled.
func MaybeAttachShareMAC(share *InputShare) error {
	if !MaliciousModeEnabled() {
		return nil
	}
	key, err := LoadMACKeyFromEnv()
	if err != nil {
		return err
	}
	return AttachShareMAC(share, key)
}

// MaybeComputeShareMAC computes a MAC when malicious mode is enabled.
func MaybeComputeShareMAC(share []byte) ([]byte, error) {
	if !MaliciousModeEnabled() {
		return nil, nil
	}
	key, err := LoadMACKeyFromEnv()
	if err != nil {
		return nil, err
	}
	return ComputeShareMAC(share, key)
}
