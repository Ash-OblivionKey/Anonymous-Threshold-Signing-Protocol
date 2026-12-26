// Package pseudonym provides pseudonym generation and derivation functionality
// for the classical cryptographic mode (BLS12-381).
// Pseudonyms enable participant unlinkability across MPC sessions.
package pseudonym

import (
	"errors"
	"fmt"

	"github.com/cloudflare/circl/ecc/bls12381"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
)

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

// Pseudonym represents a session-specific pseudonym (classical).
// pid_{i,sid} is a point on BLS12-381 G1 curve (48 bytes compressed).
//
// Replay prevention is implemented at the protocol layer: the coordinator
// rejects duplicate pseudonyms within a session. This struct carries no
// timestamp or nonce because no such field can be authenticated — it would
// not appear in any ZK proof and could be freely forged or replayed.
type Pseudonym struct {
	// Value is the compressed G1 point (48 bytes)
	Value [48]byte

	// SessionID is the session identifier (variable length, 1-256 bytes)
	SessionID []byte
}

// DerivationData contains intermediate values from pseudonym derivation
// Used for ZK proof generation
type DerivationData struct {
	// KDerived is the derived scalar: k_derived = k_i
	KDerived *bls12381.Scalar

	// HSid is the session-specific G1 point: H_sid = HashToG1(msg=sid, DST=DST_TSIG_PSEUDONYM) per RFC 9380
	HSid *bls12381.G1

	// Pseudonym is the final pseudonym point
	Pseudonym *bls12381.G1
}

// ============================================================================
// PSEUDONYM DERIVATION
// ============================================================================

// DerivePseudonym generates a pseudonym for a given session using a credential secret key.
//
// The scalar k_i is the same one used at issuance: K = k_i·G1 in the PS credential and
// in π_cred / π_deriv / π_unique (single discrete-log Schnorr statements). Session
// unlinkability comes from H_sid = HashToG1(sessionID, DST), which varies per session.
//
//	pid_{i,sid} = k_i · HashToG1(sessionID, DST_TSIG_PSEUDONYM)
func DerivePseudonym(secretKey [32]byte, sessionID []byte) (*Pseudonym, *DerivationData, error) {
	if len(sessionID) == 0 {
		return nil, nil, errors.New("session ID cannot be empty")
	}
	if len(sessionID) > common.MaxSessionIDSize {
		return nil, nil, fmt.Errorf("session ID too long (max %d bytes)", common.MaxSessionIDSize)
	}

	kDerived, err := classical.ScalarFromBytes(secretKey[:])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid credential secret key: %w", err)
	}

	hSid, err := classical.HashToG1(sessionID, []byte(common.DST_TSIG_PSEUDONYM))
	if err != nil {
		return nil, nil, err
	}

	pid := classical.ScalarMult(kDerived, hSid)

	// Serialize pseudonym to bytes
	pidBytes, err := classical.G1ToBytes(pid)
	if err != nil {
		return nil, nil, err
	}

	// circl G1 compressed serialization must be exactly 48 bytes (ZCash form).
	if len(pidBytes) != 48 {
		return nil, nil, fmt.Errorf("pseudonym serialization: expected 48-byte compressed G1, got %d", len(pidBytes))
	}
	var pidValue [48]byte
	copy(pidValue[:], pidBytes)

	// Create pseudonym structure
	pseudonym := &Pseudonym{
		Value:     pidValue,
		SessionID: sessionID,
	}

	// Create derivation data for ZK proofs
	derivationData := &DerivationData{
		KDerived:  kDerived,
		HSid:      hSid,
		Pseudonym: pid,
	}

	return pseudonym, derivationData, nil
}

// ValidatePseudonym validates that a pseudonym is correctly formatted
func ValidatePseudonym(pid *Pseudonym) bool {
	if pid == nil {
		return false
	}

	if len(pid.SessionID) == 0 || len(pid.SessionID) > common.MaxSessionIDSize {
		return false
	}

	if len(pid.Value) != 48 {
		return false
	}

	g1, err := classical.G1FromBytes(pid.Value[:])
	if err != nil {
		// Reject malformed/invalid encodings to prevent accepting bad pseudonyms
		return false
	}

	// Verify the point is valid (not nil)
	return g1 != nil
}

// PseudonymFromBytes creates a Pseudonym from serialized bytes
func PseudonymFromBytes(value [48]byte, sessionID []byte) (*Pseudonym, error) {
	pid := &Pseudonym{
		Value:     value,
		SessionID: sessionID,
	}

	if !ValidatePseudonym(pid) {
		return nil, errors.New("invalid pseudonym format")
	}

	return pid, nil
}

