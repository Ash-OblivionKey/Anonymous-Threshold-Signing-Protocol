// Package common provides shared constants and utilities used across
// cryptographic implementations, including domain separation tags (DST)
// for hash operations.
package common

// Domain Separation Tags (DST) for UMPC protocol
// Following RFC 9380 format: "UMPC_BLS12381_XMD:SHA-256_<PURPOSE>_"

const (
	// DST_UMPC_PSEUDONYM is the RFC 9380 DST for H_sid = HashToG1(sid, DST) in pseudonym derivation
	DST_UMPC_PSEUDONYM = "UMPC_BLS12381_XMD:SHA-256_PSEUDONYM_"

	// DST_UMPC_KDF is used for key derivation function
	DST_UMPC_KDF = "UMPC_BLS12381_XMD:SHA-256_KDF_"

	// DST_UMPC_HASH is used for ad hoc hash-to-curve / tests (not session pseudonym base)
	DST_UMPC_HASH = "UMPC_BLS12381_XMD:SHA-256_HASH_"

	// DST_UMPC_CRED is used for credential message hashing
	DST_UMPC_CRED = "UMPC_BLS12381_XMD:SHA-256_CRED_"

	// DST_UMPC_KEY_COMMIT is used for key commitment derivation
	DST_UMPC_KEY_COMMIT = "UMPC_BLS12381_XMD:SHA-256_KEY_COMMIT_"

	// DST_UMPC_REVOKE is used for credential revocation ID
	DST_UMPC_REVOKE = "UMPC_BLS12381_XMD:SHA-256_REVOKE_"

	// DST_UMPC_REVOKE_SNAPSHOT is used for revocation snapshot signing
	DST_UMPC_REVOKE_SNAPSHOT = "UMPC_BLS12381_XMD:SHA-256_REVOKE_SNAPSHOT_"

	// DST_CHALLENGE_CRED is used for credential proof challenge
	DST_CHALLENGE_CRED = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_CRED_"

	// DST_CHALLENGE_DERIV is used for derivation proof challenge
	DST_CHALLENGE_DERIV = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_DERIV_"

	// DST_CHALLENGE_UNIQUE is used for uniqueness proof challenge
	DST_CHALLENGE_UNIQUE = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_UNIQUE_"

	// DST_MSG is used for message hashing in proofs
	DST_MSG = "UMPC_BLS12381_XMD:SHA-256_MSG_"
)
