package frost

import "github.com/cloudflare/circl/group"

// Ciphersuite: FROST(ristretto255, SHA-512) per RFC 9591 §6.3.
const contextString = "FROST-RISTRETTO255-SHA512-v1"

// g is the prime-order group used throughout.
var g = group.Ristretto255

// KeyShare holds participant i's secret key share produced by key generation.
// The Secret MUST be kept private and never transmitted.
// RFC 9591 §2.
type KeyShare struct {
	Index     uint16        // Participant identifier i ∈ {1, …, n}
	Secret    group.Scalar  // s_i = f(i), the secret share
	PublicKey group.Element // PK_i = s_i·G, the verification share
}

// GroupPublicKey is the threshold group's aggregate public key and VSS
// commitments used to verify individual shares.
// RFC 9591 §2.
type GroupPublicKey struct {
	PublicKey      group.Element   // PK = s·G
	VSSCommitments []group.Element // C_j = a_j·G for j = 0…t−1
}

// SignerPublicKey is the public portion of a key share — safe to distribute.
type SignerPublicKey struct {
	Index     uint16
	PublicKey group.Element
}

// Nonce holds participant i's ephemeral nonce pair for one signing round.
// The Nonce MUST be discarded after Round 2 completes (RFC 9591 §4.1).
// Each Nonce MUST only be used for a single signing operation.
type Nonce struct {
	Hiding  group.Scalar // d_i — hiding nonce
	Binding group.Scalar // e_i — binding nonce
}

// NonceCommitment is the public commitment to a participant's nonce pair,
// broadcast at the end of Round 1 (RFC 9591 §4.1).
type NonceCommitment struct {
	Index   uint16        // Participant identifier
	Hiding  group.Element // D_i = d_i·G
	Binding group.Element // E_i = e_i·G
}

// PartialSignature is participant i's output from Round 2 of FROST.
// RFC 9591 §5.2.
type PartialSignature struct {
	Index uint16       // Participant identifier
	ZI    group.Scalar // z_i
}

// Signature is the final aggregated FROST threshold signature (R, z).
// RFC 9591 §5.3.
type Signature struct {
	R group.Element // Group commitment R = Σ (D_j + ρ_j·E_j)
	Z group.Scalar  // Aggregate response z = Σ z_i
}
